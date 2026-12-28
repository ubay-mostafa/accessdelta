# Contributing

Thanks for helping improve `accessdelta`! Bug reports, false-positive feedback, and PRs are all welcome.

## Rules to keep in mind
- **Stdlib only:** No third-party Go dependencies unless discussed in an Issue first.
- **Zero secrets stored or printed:** Never store raw credentials, tokens, API keys, URLs with query strings, or raw hook commands in snapshots or output. Add a redaction test for any new parser.
- **Read-only by default:** Collectors inspect state without modifying user files.
- **Platform isolation:** Use Go build tags (`//go:build darwin`, `//go:build windows`, `//go:build linux`) when adding OS-specific code.

## Before opening a PR
Run:
```bash
gofmt -w .
go vet ./...
go test -race ./...
