package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func invoke(args []string, data string) (int, string, string) {
	var out, err bytes.Buffer
	code := run(args, strings.NewReader(data), &out, &err)
	return code, out.String(), err.String()
}
func TestCLIReports(t *testing.T) {
	code, out, err := invoke([]string{"--version"}, "")
	if code != 0 || strings.TrimSpace(out) != version || err != "" {
		t.Fatal(code, out, err)
	}
	code, out, err = invoke([]string{"--format", "json", "--fail-on-review", "-"}, "FROM SECRET_IMAGE:latest\nARG API_TOKEN=VALUE_SECRET\nUSER root\n")
	if code != 1 || err != "" || strings.Contains(out, "SECRET_IMAGE") || strings.Contains(out, "VALUE_SECRET") {
		t.Fatal(code, out, err)
	}
	var report map[string]any
	if json.Unmarshal([]byte(out), &report) != nil || report["format"] != "dockerfilelint/v1" {
		t.Fatal("invalid report")
	}
	code, _, _ = invoke([]string{"-"}, "FROM scratch\nUSER 1000\n")
	if code != 0 {
		t.Fatal(code)
	}
}
func TestCLIIncompleteAndInvalid(t *testing.T) {
	code, out, err := invoke([]string{"-"}, "FROM scratch\nRUN <<EOF\nUSER root\n")
	if code != 1 || !strings.Contains(out, "HEREDOC_OR_SHIFT_UNSUPPORTED") || err != "" {
		t.Fatal(code, out, err)
	}
	for _, args := range [][]string{{}, {"--format", "bad", "-"}, {"--unknown"}, {"a", "b"}, {"//server/share"}} {
		code, _, _ = invoke(args, "")
		if code != 2 {
			t.Fatal(args, code)
		}
	}
}
func TestCLILocalFileAndNoRawPath(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "PRIVATE_FILE.Dockerfile")
	if err := os.WriteFile(path, []byte("FROM scratch\nUSER 1000\n"), 0600); err != nil {
		t.Fatal(err)
	}
	code, out, err := invoke([]string{path}, "")
	if code != 0 || strings.Contains(out+err, "PRIVATE_FILE") {
		t.Fatal(code, out, err)
	}
	code, out, err = invoke([]string{filepath.Join(root, "MISSING_SECRET")}, "")
	if code != 2 || strings.Contains(out+err, "MISSING_SECRET") {
		t.Fatal(code, out, err)
	}
	alias := filepath.Join(root, "link")
	if os.Symlink(path, alias) == nil {
		code, _, _ = invoke([]string{alias}, "")
		if code != 2 {
			t.Fatal("symlink accepted")
		}
	}
}
