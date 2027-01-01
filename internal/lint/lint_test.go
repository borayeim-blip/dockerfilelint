package lint

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func run(t *testing.T, source string) Report {
	t.Helper()
	result, err := Analyze([]byte(source))
	if err != nil {
		t.Fatal(err)
	}
	return result
}
func has(report Report, code string) bool {
	for _, f := range report.Findings {
		if f.Code == code {
			return true
		}
	}
	return false
}

func TestBaseTagAndDigest(t *testing.T) {
	r := run(t, "FROM registry.example:5000/team/demo:tag AS build\nFROM alpine\nFROM example.invalid/base@sha256:"+strings.Repeat("a", 64)+"\nUSER 1000\n")
	if !r.Complete || r.Stages != 3 || !has(r, "BASE_MUTABLE_TAG") || !has(r, "BASE_IMPLICIT_TAG") || r.FinalUser != numericUser || len(r.Findings) != 2 {
		t.Fatalf("unexpected report: %+v", r)
	}
}
func TestRegistryPortNotTag(t *testing.T) {
	r := run(t, "FROM registry.example:5000/base\nUSER 1000\n")
	if !has(r, "BASE_IMPLICIT_TAG") || has(r, "BASE_MUTABLE_TAG") {
		t.Fatalf("wrong pinning finding: %+v", r)
	}
}
func TestDynamicAndUnknownDigest(t *testing.T) {
	r := run(t, "ARG BASE\nFROM --platform=$BUILDPLATFORM ${BASE}\nFROM foo@sha512:123\nUSER $RUN_AS\n")
	if !has(r, "BASE_DYNAMIC") || !has(r, "BASE_DIGEST_UNVERIFIED") || r.FinalUser != unknownUser {
		t.Fatalf("unexpected report: %+v", r)
	}
}
func TestScratchAndFinalRoot(t *testing.T) {
	r := run(t, "FROM scratch\nUSER 000:100\n")
	if r.FinalUser != rootUser || !has(r, "FINAL_USER_ROOT") || len(r.Findings) != 1 {
		t.Fatalf("unexpected report: %+v", r)
	}
}
func TestMultiStageFinalOnly(t *testing.T) {
	r := run(t, "FROM alpine AS build\nUSER root\nFROM scratch\nUSER 1234:1234\n")
	if r.FinalUser != numericUser || has(r, "FINAL_USER_ROOT") {
		t.Fatalf("wrong final user: %+v", r)
	}
}
func TestNamedStageInheritance(t *testing.T) {
	r := run(t, "FROM scratch AS base\nUSER 0\nFROM BASE AS final\n")
	if r.Stages != 2 || r.FinalUser != rootUser || !has(r, "FINAL_USER_ROOT") || has(r, "BASE_IMPLICIT_TAG") {
		t.Fatalf("unexpected inheritance: %+v", r)
	}
}
func TestNamedInheritanceOnbuildUnknown(t *testing.T) {
	r := run(t, "FROM scratch AS base\nUSER 1000\nONBUILD USER root\nFROM base\n")
	if r.FinalUser != unknownUser || !has(r, "ONBUILD_UNMODELED") {
		t.Fatalf("unexpected ONBUILD report: %+v", r)
	}
	r = run(t, "FROM scratch AS base\nONBUILD USER root\nFROM base\nUSER 1000\n")
	if r.FinalUser != numericUser {
		t.Fatal("explicit USER should replace unknown")
	}
}
func TestUserContext(t *testing.T) {
	for _, test := range []struct{ src, want, code string }{
		{"FROM alpine\n", unspecified, "FINAL_USER_DEFAULT_UNKNOWN"},
		{"FROM scratch\nUSER app:app\n", namedUser, "FINAL_USER_NAMED_UNVERIFIED"},
		{"FROM scratch\nUSER $APP_USER\n", unknownUser, "FINAL_USER_UNRESOLVED"},
		{"FROM scratch\nUSER root:root\nUSER 42\n", numericUser, ""},
	} {
		r := run(t, test.src)
		if r.FinalUser != test.want || test.code != "" && !has(r, test.code) {
			t.Fatalf("unexpected USER: %+v", r)
		}
	}
}
func TestSecretHeuristicAndRedaction(t *testing.T) {
	r := run(t, "ARG COMPANY_API_KEY=TOP_SECRET\nFROM PRIVATE_IMAGE:latest\nENV NORMAL=\"SECRET_LITERAL inside value\" PRIVATE_PASSWORD=SUPER_SECRET\nENV LEGACY_TOKEN hidden-value\nENV TOKENIZER=ordinary\nUSER PRIVATE_USERNAME\n")
	count := 0
	for _, f := range r.Findings {
		if f.Code == "SECRET_LIKE_VARIABLE" {
			count++
		}
	}
	if count != 3 {
		t.Fatalf("got %d secret findings", count)
	}
	raw, _ := json.Marshal(r)
	for _, s := range []string{"TOP_SECRET", "SUPER_SECRET", "SECRET_LITERAL", "PRIVATE_IMAGE", "COMPANY_API_KEY", "PRIVATE_PASSWORD", "LEGACY_TOKEN", "hidden-value", "PRIVATE_USERNAME"} {
		if strings.Contains(string(raw), s) {
			t.Fatalf("raw value leaked: %s", s)
		}
	}
}
func TestQuotesAndContinuations(t *testing.T) {
	src := "\ufeff# syntax=docker/dockerfile:1\r\nfrom scratch AS demo\r\nENV NORMAL=\"foo TOKEN=not-a-key\" \\\r\n # ignored comment\r\n MY_API_KEY=\"demo with spaces\"\r\nuser 1000\r\n"
	r := run(t, src)
	if !r.Complete || r.Instructions != 3 || r.FinalUser != numericUser || !has(r, "SECRET_LIKE_VARIABLE") {
		t.Fatalf("unexpected report: %+v", r)
	}
}
func TestHeredocCannotCreateFakeStage(t *testing.T) {
	r := run(t, "FROM scratch\nRUN <<EOF\nFROM malicious\nUSER root\nEOF\n")
	if r.Complete || r.Stages != 1 || r.FinalUser != unknownUser || has(r, "FINAL_USER_ROOT") || !has(r, "HEREDOC_OR_SHIFT_UNSUPPORTED") {
		t.Fatalf("unsafe inference: %+v", r)
	}
}
func TestIncompleteSyntax(t *testing.T) {
	for _, test := range []struct{ src, code string }{
		{"# escape=`\nFROM scratch\n", "ALTERNATE_ESCAPE_UNSUPPORTED"},
		{"# syntax=custom/frontend\nFROM scratch\n", "CUSTOM_FRONTEND_UNSUPPORTED"},
		{"FROM --unknown=1 image\n", "FROM_UNRECOGNIZED"},
		{"FROM\n", "FROM_UNRECOGNIZED"},
		{"FROM scratch \\", "UNFINISHED_CONTINUATION"},
		{"USER root\nFROM scratch\n", "USER_BEFORE_STAGE"},
		{"FROM scratch AS x\nFROM scratch AS x\n", "DUPLICATE_STAGE_ALIAS"},
		{"# empty\n", "NO_STAGE"},
	} {
		r := run(t, test.src)
		if r.Complete || r.FinalUser != unknownUser || !has(r, test.code) {
			t.Fatalf("expected %s: %+v", test.code, r)
		}
	}
}
func TestLimitsAndEncoding(t *testing.T) {
	for _, data := range [][]byte{make([]byte, MaxBytes+1), []byte(strings.Repeat("a", MaxLineBytes+1)), []byte(strings.Repeat("#\n", MaxLines+1)), []byte("FROM scratch\n" + strings.Repeat("RUN true\n", MaxInstructions)), []byte(strings.Repeat(strings.Repeat("a", 16000)+"\\\n", 5) + "RUN x\n")} {
		_, err := Analyze(data)
		if !errors.Is(err, ErrLimit) {
			t.Fatalf("wanted limit error: %v", err)
		}
	}
	for _, data := range [][]byte{{0xff}, {0}, []byte("FROM\r scratch")} {
		_, err := Analyze(data)
		if !errors.Is(err, ErrEncoding) {
			t.Fatalf("wanted encoding error: %v", err)
		}
	}
}
