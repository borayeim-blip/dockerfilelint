package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/borayeim-blip/dockerfilelint/internal/lint"
)

const version = "0.1.0"

func readInput(path string, stdin io.Reader) ([]byte, error) {
	if path == "-" {
		return io.ReadAll(io.LimitReader(stdin, lint.MaxBytes+1))
	}
	if strings.HasPrefix(path, "//") || strings.HasPrefix(path, `\\`) {
		return nil, errors.New("network-style input paths are not supported")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("input must be a readable regular local file, not a link or special device")
	}
	if info.Size() > lint.MaxBytes {
		return nil, lint.ErrLimit
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, errors.New("could not open local input")
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return nil, errors.New("input changed during opening")
	}
	data, err := io.ReadAll(io.LimitReader(file, lint.MaxBytes+1))
	if err != nil {
		return nil, errors.New("could not read local input")
	}
	return data, nil
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("dockerfilelint", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	format := flags.String("format", "text", "text or json report")
	fail := flags.Bool("fail-on-review", false, "exit 1 when review findings appear")
	ver := flags.Bool("version", false, "print version")
	err := flags.Parse(args)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(stdout, "Usage: dockerfilelint [--format text|json] [--fail-on-review] <Dockerfile|->\nOffline static hygiene review; no builds or network calls.")
		return 0
	}
	if err != nil {
		fmt.Fprintln(stderr, "dockerfilelint: invalid options; use --help")
		return 2
	}
	if *ver {
		fmt.Fprintln(stdout, version)
		return 0
	}
	if flags.NArg() != 1 || (*format != "text" && *format != "json") {
		fmt.Fprintln(stderr, "dockerfilelint: supply one local Dockerfile or -; format must be text or json")
		return 2
	}
	data, err := readInput(flags.Arg(0), stdin)
	if err != nil {
		fmt.Fprintln(stderr, "dockerfilelint: input could not be read safely or exceeds the size limit")
		return 2
	}
	report, err := lint.Analyze(data)
	if err != nil {
		fmt.Fprintln(stderr, "dockerfilelint:", err)
		return 2
	}
	var output strings.Builder
	if *format == "json" {
		encoder := json.NewEncoder(&output)
		encoder.SetIndent("", "  ")
		if encoder.Encode(report) != nil {
			fmt.Fprintln(stderr, "dockerfilelint: report encoding failed")
			return 2
		}
	} else {
		fmt.Fprintln(&output, "Offline Dockerfile hygiene review (not a full parser or security audit)")
		fmt.Fprintf(&output, "Stages: %d | Instructions: %d | Analysis complete for supported subset: %t | Final USER: %s\n", report.Stages, report.Instructions, report.Complete, report.FinalUser)
		for _, finding := range report.Findings {
			fmt.Fprintf(&output, "Line %d | Stage %d | %s | %s: %s\n", finding.Line, finding.Stage, finding.Severity, finding.Code, finding.Message)
		}
		if len(report.Findings) == 0 {
			fmt.Fprintln(&output, "No findings in the supported subset; other risks were not assessed.")
		}
	}
	if _, err := io.WriteString(stdout, output.String()); err != nil {
		fmt.Fprintln(stderr, "dockerfilelint: could not write report")
		return 2
	}
	if !report.Complete {
		return 1
	}
	if *fail {
		for _, finding := range report.Findings {
			if finding.Severity == "review" {
				return 1
			}
		}
	}
	return 0
}

func main() { os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }
