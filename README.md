# DockerfileLint

**Review common Dockerfile security-hygiene choices locally, without building containers or contacting a registry.**

DockerfileLint is a Go command-line tool for a deliberately limited Dockerfile syntax subset. It provides defensive, redacted static review findings, not a complete Docker parser, vulnerability scanner or runtime security audit.

## Install

Go 1.26+ is required. Clone the public repository and install from its source:

```sh
git clone https://github.com/borayeim-blip/dockerfilelint.git
cd dockerfilelint
go install ./cmd/dockerfilelint
dockerfilelint --version
```

Ensure your Go binary directory is on PATH (`go env GOPATH`, usually its `bin` subdirectory). The command uses only Go's standard library; no external runtime dependencies or Docker installation are required.

## Usage

Flags precede the input path. The tool reads one explicitly selected local Dockerfile or `-` for stdin.

```sh
dockerfilelint examples/Dockerfile.review
dockerfilelint --format json examples/Dockerfile.review
dockerfilelint --fail-on-review examples/Dockerfile.review
```

Text is the default. JSON returns a `dockerfilelint/v1` report. Source filenames, original instructions, base image names, user names, argument keys and values are **never echoed**; findings use fixed codes, explanations, line and stage numbers. Stage 0 means before the first `FROM`; final USER findings can refer to a line inherited from an earlier named stage.

### Checks

| Finding | Meaning |
| --- | --- |
| `BASE_IMPLICIT_TAG`, `BASE_MUTABLE_TAG` | A base image has no recognized immutable SHA-256 digest. Tags, including version tags, can change. Consider a verified pinned digest. |
| `BASE_DYNAMIC`, `BASE_DIGEST_UNVERIFIED` | Pinning could not be established from source text. A syntactically recognized digest isn't checked against any registry. |
| `FINAL_USER_ROOT` | Final observed `USER` selects `root` or a numeric zero, directly or from a recognized previous stage. |
| `FINAL_USER_DEFAULT_UNKNOWN` | No observed final `USER` override; the base image's configured user is not inspected. This does **not** prove the container runs as root. |
| `FINAL_USER_NAMED_UNVERIFIED`, `FINAL_USER_UNRESOLVED` | Named UID or dynamic/unsupported USER cannot be resolved statically. A nonzero numeric USER is recorded as an observed selection only, not proof of runtime isolation. |
| `SECRET_LIKE_VARIABLE` | An ARG/ENV variable name resembles a secret or credential key. Key and value are never printed. This heuristic is not proof of embedded credentials; use appropriate build-secret handling. |
| Parser limitation / ONBUILD notice | Unsupported or potentially ambiguous syntax and inherited behavior deserve manual review. |

Syntax subset: case-insensitive `FROM [--platform=...] image [AS name]`, named previous-stage inheritance, `USER`, simple `ARG NAME[=value]`, modern `ENV KEY=value ...` or legacy `ENV KEY value`, simple quote grouping and backslash continuations, whitespace/comment lines. External image metadata, actual UIDs, variable expansion, shell commands, mounts, COPY/ADD semantics, registry digests, generated Dockerfiles, CLI `--target`, runtime `--user`, and ONBUILD trigger effects are not evaluated. A previous named stage with observed ONBUILD triggers has its inherited USER treated as unknown until explicitly overridden. The final stage means the last recognized `FROM` in the input, not a selected build target.

Dockerfiles containing a possible heredoc (`<<` even inside shell commands/strings), alternate escape directives, custom frontends or malformed `FROM`/unfinished continuations stop with an incomplete report to avoid treating heredoc content as real instructions. This is intentionally conservative; false positives and missed findings are possible. `# syntax=docker/dockerfile...` is recognized as standard-front-end text only, not fetched or validated. Unknown ordinary instructions are counted without interpretation. The checks do not claim full Dockerfile validity.

Exit codes:

- `0`: report generated for supported subset; review/context findings can still be present.
- `1`: incomplete analysis; or, with `--fail-on-review`, at least one review-level finding.
- `2`: invalid arguments, unsafe/unreadable file, invalid UTF-8, a resource limit exceeded, or report output error.

## Safety and limits

No container build, shell execution, process invocation, image fetch, registry queries, external source reads, Docker daemon access, credential handling or network client. The tool reads only a selected regular local file or stdin. It refuses final symlinks/special files and network-style UNC paths; file identity is checked again after opening. Portable metadata checks cannot guarantee safety against hostile concurrent filesystem substitution; inspect trusted, stable local files and avoid network-mounted paths. Reports contain only fixed messages and position/count metadata, but review them before sharing.

Limits: 512 KiB input, 16 KiB physical line, 64 KiB logical instruction, 5,000 physical lines, 1,000 parsed instructions. Size/encoding failures emit no partial report. An unsupported syntax boundary emits a deliberately incomplete report, never a positive security conclusion. A clean report does not mean a container is secure.

## Development

```sh
go test ./...
go vet ./...
go build ./cmd/dockerfilelint
```

CI runs tests and builds on Linux, macOS, Windows with Go 1.26 and 1.27. MIT license, YEIM BORA.
