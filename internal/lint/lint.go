// Package lint reviews a bounded, deliberately limited Dockerfile syntax subset.
package lint

import (
	"bytes"
	"errors"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	MaxBytes        = 512 * 1024
	MaxLineBytes    = 16 * 1024
	MaxLogicalBytes = 64 * 1024
	MaxLines        = 5000
	MaxInstructions = 1000
)

var (
	ErrLimit      = errors.New("Dockerfile input exceeded a resource limit")
	ErrEncoding   = errors.New("Dockerfile input is not valid UTF-8 text")
	digestPattern = regexp.MustCompile(`(?i)^.+@sha256:[a-f0-9]{64}$`)
	namePattern   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	stagePattern  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]*$`)
)

// Finding deliberately contains only fixed identifiers and numeric positions.
type Finding struct {
	Line     int    `json:"line"`
	Stage    int    `json:"stage"`
	Severity string `json:"severity"`
	Code     string `json:"code"`
	Message  string `json:"message"`
}

type Report struct {
	Format       string    `json:"format"`
	Complete     bool      `json:"analysis_complete"`
	Instructions int       `json:"instructions"`
	Stages       int       `json:"stages"`
	FinalUser    string    `json:"final_user"`
	Findings     []Finding `json:"findings"`
}

const (
	review      = "review"
	context     = "context_dependent"
	unspecified = "base_default_unknown"
	rootUser    = "explicit_or_inherited_root"
	numericUser = "explicit_or_inherited_nonzero_numeric"
	namedUser   = "explicit_or_inherited_named_unverified"
	unknownUser = "unresolved_user"
)

type stage struct {
	user     string
	userLine int
	fromLine int
	onbuild  bool
}

type analyzer struct {
	report  Report
	stages  []stage
	aliases map[string]int
}

func (a *analyzer) finding(line int, stageNum int, severity, code, message string) {
	a.report.Findings = append(a.report.Findings, Finding{line, stageNum, severity, code, message})
}

func (a *analyzer) incomplete(line int, code, message string) {
	a.report.Complete = false
	a.finding(line, len(a.stages), review, code, message)
}

// fields splits simple Dockerfile words with quote grouping and backslash
// escaping. It never expands variables, executes shell, or reads a file.
func fields(text string) ([]string, bool) {
	tokens := []string{}
	var b strings.Builder
	var quote rune
	escaped := false
	active := false
	flush := func() {
		if active {
			tokens = append(tokens, b.String())
			b.Reset()
			active = false
		}
	}
	for _, r := range text {
		if escaped {
			b.WriteRune(r)
			escaped = false
			active = true
			continue
		}
		if r == '\\' && quote != '\'' {
			escaped = true
			active = true
			continue
		}
		if quote != 0 {
			if r == quote {
				quote = 0
			} else {
				b.WriteRune(r)
			}
			active = true
			continue
		}
		if r == '\'' || r == '"' {
			quote = r
			active = true
			continue
		}
		if unicode.IsSpace(r) {
			flush()
			continue
		}
		b.WriteRune(r)
		active = true
	}
	if escaped || quote != 0 {
		return nil, false
	}
	flush()
	return tokens, true
}

func secretName(key string) bool {
	if !namePattern.MatchString(key) {
		return false
	}
	upper := strings.ToUpper(key)
	parts := strings.Split(upper, "_")
	for i, part := range parts {
		switch part {
		case "PASSWORD", "PASSWD", "SECRET", "SECRETS", "TOKEN", "CREDENTIAL", "CREDENTIALS", "APIKEY", "PRIVATEKEY", "ACCESSKEY", "AUTHKEY":
			return true
		}
		if i+1 < len(parts) && parts[i+1] == "KEY" && (part == "API" || part == "PRIVATE" || part == "ACCESS" || part == "AUTH") {
			return true
		}
	}
	return false
}

func userKind(text string) string {
	words, ok := fields(text)
	if !ok || len(words) != 1 || words[0] == "" || strings.ContainsAny(words[0], "$\\") {
		return unknownUser
	}
	parts := strings.Split(words[0], ":")
	if len(parts) > 2 || parts[0] == "" || len(parts) == 2 && parts[1] == "" {
		return unknownUser
	}
	user := parts[0]
	if strings.EqualFold(user, "root") {
		return rootUser
	}
	allDigits := true
	nonzero := false
	for _, ch := range user {
		if ch < '0' || ch > '9' {
			allDigits = false
			break
		}
		if ch != '0' {
			nonzero = true
		}
	}
	if allDigits {
		if nonzero {
			return numericUser
		}
		return rootUser
	}
	if strings.HasPrefix(user, "-") || strings.ContainsAny(user, " /\t") {
		return unknownUser
	}
	return namedUser
}

func (a *analyzer) from(line int, args string) bool {
	words, ok := fields(args)
	if !ok {
		a.incomplete(line, "FROM_UNRECOGNIZED", "FROM arguments could not be interpreted by this limited parser")
		return false
	}
	if len(words) > 0 && strings.HasPrefix(words[0], "--platform=") && len(words[0]) > len("--platform=") {
		words = words[1:]
	}
	if len(words) != 1 && len(words) != 3 || len(words) > 0 && strings.HasPrefix(words[0], "--") || len(words) == 3 && (!strings.EqualFold(words[1], "AS") || !stagePattern.MatchString(words[2])) {
		a.incomplete(line, "FROM_UNRECOGNIZED", "FROM syntax is outside the supported subset")
		return false
	}
	image := words[0]
	if image == "" {
		a.incomplete(line, "FROM_UNRECOGNIZED", "FROM image could not be interpreted")
		return false
	}
	s := stage{user: unspecified, fromLine: line, userLine: line}
	stageNumber := len(a.stages) + 1
	aliasKey := strings.ToLower(image)
	if previous, exists := a.aliases[aliasKey]; exists {
		s.user = a.stages[previous].user
		s.userLine = a.stages[previous].userLine
		if a.stages[previous].onbuild {
			s.user = unknownUser
			s.userLine = line
		}
	} else if strings.ContainsAny(image, "$\\") {
		a.finding(line, stageNumber, context, "BASE_DYNAMIC", "Base image uses an unresolved variable or escape; pinning cannot be determined")
	} else if strings.EqualFold(image, "scratch") {
		// Special empty base, not a remotely tagged image.
	} else if digestPattern.MatchString(image) {
		// Digest shape recognized; no registry or digest verification.
	} else if strings.Contains(image, "@") {
		a.finding(line, stageNumber, context, "BASE_DIGEST_UNVERIFIED", "Base image digest format is not recognized; review pinning manually")
	} else {
		lastComponent := image[strings.LastIndex(image, "/")+1:]
		if strings.Contains(lastComponent, ":") {
			a.finding(line, stageNumber, review, "BASE_MUTABLE_TAG", "Base image tag is mutable; consider a verified immutable digest")
		} else {
			a.finding(line, stageNumber, review, "BASE_IMPLICIT_TAG", "Base image has no observed tag or digest; review implicit tag selection")
		}
	}
	a.stages = append(a.stages, s)
	if len(words) == 3 {
		name := strings.ToLower(words[2])
		if _, exists := a.aliases[name]; exists {
			a.incomplete(line, "DUPLICATE_STAGE_ALIAS", "Repeated stage alias makes stage inheritance uncertain")
			return false
		}
		a.aliases[name] = len(a.stages) - 1
	}
	return true
}

func (a *analyzer) variables(line int, command, args string) {
	words, ok := fields(args)
	if !ok || len(words) == 0 {
		a.finding(line, len(a.stages), context, "VARIABLE_SYNTAX_UNRECOGNIZED", "Variable declaration was not fully understood")
		return
	}
	// ARG NAME[=value] and ENV NAME=value pairs, or legacy ENV NAME value.
	keys := []string{}
	if command == "ARG" {
		key, _, _ := strings.Cut(words[0], "=")
		keys = append(keys, key)
	} else if strings.Contains(words[0], "=") {
		for _, word := range words {
			key, _, found := strings.Cut(word, "=")
			if !found {
				a.finding(line, len(a.stages), context, "VARIABLE_SYNTAX_UNRECOGNIZED", "Variable declaration was not fully understood")
				break
			}
			keys = append(keys, key)
		}
	} else {
		keys = append(keys, words[0])
	}
	for _, key := range keys {
		if secretName(key) {
			a.finding(line, len(a.stages), review, "SECRET_LIKE_VARIABLE", "A secret-like ARG or ENV key was observed; review build-secret handling. No value or key is reported")
			return
		}
	}
}

func (a *analyzer) instruction(line int, logical string) bool {
	a.report.Instructions++
	trimmed := strings.TrimSpace(logical)
	firstSpace := strings.IndexFunc(trimmed, unicode.IsSpace)
	command, args := trimmed, ""
	if firstSpace >= 0 {
		command, args = trimmed[:firstSpace], strings.TrimSpace(trimmed[firstSpace:])
	}
	command = strings.ToUpper(command)
	// Heredoc bodies may contain fake instructions. Stop instead of making
	// incorrect stage/user conclusions from their contents.
	if strings.Contains(args, "<<") {
		a.incomplete(line, "HEREDOC_OR_SHIFT_UNSUPPORTED", "Possible heredoc or shift operator is outside the supported subset; analysis stopped")
		return false
	}
	switch command {
	case "FROM":
		return a.from(line, args)
	case "ARG", "ENV":
		a.variables(line, command, args)
	case "USER":
		if len(a.stages) == 0 {
			a.incomplete(line, "USER_BEFORE_STAGE", "USER appeared before a recognized FROM stage")
			return false
		}
		s := &a.stages[len(a.stages)-1]
		s.user, s.userLine = userKind(args), line
	case "ONBUILD":
		if len(a.stages) > 0 {
			a.stages[len(a.stages)-1].onbuild = true
		}
		a.finding(line, len(a.stages), context, "ONBUILD_UNMODELED", "ONBUILD triggers are not interpreted; inherited image behavior is unknown")
	}
	return true
}

func trailingContinuation(line string) bool {
	count := 0
	for i := len(line) - 1; i >= 0 && line[i] == '\\'; i-- {
		count++
	}
	return count%2 == 1
}

// Analyze never executes or reads a referenced Dockerfile instruction.
func Analyze(data []byte) (Report, error) {
	a := analyzer{report: Report{Format: "dockerfilelint/v1", Complete: true, FinalUser: unknownUser, Findings: []Finding{}}, aliases: map[string]int{}}
	if len(data) > MaxBytes {
		return a.report, ErrLimit
	}
	if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return a.report, ErrEncoding
	}
	data = bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
	lines := strings.Split(string(data), "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) > MaxLines {
		return a.report, ErrLimit
	}
	var logical strings.Builder
	startLine := 0
	continuation := false
	for idx, raw := range lines {
		line := idx + 1
		if len(raw) > MaxLineBytes {
			return a.report, ErrLimit
		}
		raw = strings.TrimSuffix(raw, "\r")
		if strings.ContainsRune(raw, '\r') {
			return a.report, ErrEncoding
		}
		text := strings.TrimSpace(raw)
		if text == "" {
			continue
		}
		if strings.HasPrefix(text, "#") {
			if a.report.Instructions == 0 && !continuation {
				directive := strings.TrimSpace(strings.TrimPrefix(text, "#"))
				key, value, found := strings.Cut(directive, "=")
				if found && strings.EqualFold(strings.TrimSpace(key), "escape") && strings.TrimSpace(value) != "\\" {
					a.incomplete(line, "ALTERNATE_ESCAPE_UNSUPPORTED", "Non-default parser escape directive is unsupported; analysis stopped")
					break
				}
				if found && strings.EqualFold(strings.TrimSpace(key), "syntax") && !strings.HasPrefix(strings.TrimSpace(value), "docker/dockerfile:") && strings.TrimSpace(value) != "docker/dockerfile" {
					a.incomplete(line, "CUSTOM_FRONTEND_UNSUPPORTED", "Custom Dockerfile frontend is outside the supported subset; analysis stopped")
					break
				}
			}
			continue
		}
		if !continuation {
			startLine = line
		}
		continuation = trailingContinuation(text)
		if continuation {
			text = strings.TrimSuffix(text, "\\")
		}
		if logical.Len() > 0 {
			logical.WriteByte(' ')
		}
		logical.WriteString(text)
		if logical.Len() > MaxLogicalBytes {
			return a.report, ErrLimit
		}
		if continuation {
			continue
		}
		if a.report.Instructions >= MaxInstructions {
			return a.report, ErrLimit
		}
		if !a.instruction(startLine, logical.String()) {
			break
		}
		logical.Reset()
	}
	if continuation && a.report.Complete {
		a.incomplete(startLine, "UNFINISHED_CONTINUATION", "Unfinished instruction continuation; analysis stopped")
	}
	a.report.Stages = len(a.stages)
	if a.report.Complete && len(a.stages) == 0 {
		a.incomplete(0, "NO_STAGE", "No supported FROM stage was observed")
	}
	if !a.report.Complete {
		return a.report, nil
	}
	s := a.stages[len(a.stages)-1]
	a.report.FinalUser = s.user
	switch s.user {
	case rootUser:
		a.finding(s.userLine, len(a.stages), review, "FINAL_USER_ROOT", "Final stage has an observed root or zero user selection; review runtime requirements")
	case unspecified:
		a.finding(s.fromLine, len(a.stages), context, "FINAL_USER_DEFAULT_UNKNOWN", "Final stage has no observed effective USER selection; base image defaults were not inspected")
	case namedUser:
		a.finding(s.userLine, len(a.stages), context, "FINAL_USER_NAMED_UNVERIFIED", "Final stage uses a named user; UID and runtime identity were not verified")
	case unknownUser:
		a.finding(s.userLine, len(a.stages), context, "FINAL_USER_UNRESOLVED", "Final stage USER could not be resolved statically")
	}
	return a.report, nil
}
