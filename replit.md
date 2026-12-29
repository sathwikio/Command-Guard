# Command-Guard

A Go CLI tool (`digest`) — a TUI-based review layer for shell commands using Bubble Tea + Lip Gloss. It is a pedagogical guardrail, not a sandbox, firewall, or security boundary.

## Module

```
github.com/youwantitdarker28/Command-Guard
```

## Repository Layout

```
/                              ← Go project root (go.mod lives here)
├── cmd/digest/main.go         ← Entry point: parse → analyze → TUI → exec → exit code
├── internal/
│   ├── analyzer/
│   │   ├── analyzer.go        ← Risk classification + dangerous pattern scan + package detection
│   │   └── analyzer_test.go   ← Parallel unit tests (race-safe)
│   ├── policy/
│   │   ├── policy.go          ← Strict policy parsing, trust validation, evaluation
│   │   ├── audit.go           ← Redacted audit records, safe file access
│   │   └── audit_*.go         ← Platform-specific ownership/link protections
│   ├── ui/
│   │   ├── ui.go              ← Bubble Tea model, WindowSizeMsg, dynamic card width, Abort default
│   │   ├── reason.go          ← Required approval reason prompt
│   │   └── stderr.go          ← Stderr accessor
│   └── exec/
│       └── exec.go            ← Streaming os/exec wrapper, returns (int, error)
├── scripts/
│   └── smoke_test.sh          ← End-to-end smoke test using explicit allow policy
├── legacy-web/                ← Archived Node/TypeScript workspace (not active)
│   ├── artifacts/             ← Former api-server + mockup-sandbox artifacts
│   ├── lib/                   ← Former shared TS libraries
│   ├── scripts-ts/            ← Former TS-based scripts
│   ├── package.json
│   ├── pnpm-workspace.yaml
│   └── tsconfig*.json
├── go.mod
├── go.sum
├── Makefile
├── LICENSE
└── README.md
```

## Key Design Decisions

- **exec.Run returns `(int, error)`** — no `os.Exit` inside library code; exit code is propagated by `main`.
- **No approval bypass** — `DIGEST_AUTO_APPROVE` is ignored; non-interactive approval-required commands abort.
- **Explicit policy trust** — `--policy <path>` or `~/.digest/policy.yaml`; repository-local policy is never implicit.
- **Dynamic card width** — `tea.WindowSizeMsg` drives `clamp(termWidth − 12, 36, 80)` content width.
- **Case-insensitive pattern scan** — full command is lowercased before matching `dangerousPatterns`.
- **Output suppression detection** — `>/dev/null`, `2>/dev/null`, `&>/dev/null` flagged as HIGH risk.

## Makefile Targets

| Target | Description |
|--------|-------------|
| `make build` | Compile `./cmd/digest` → `./digest` |
| `make test` | `go test -race -count=1 ./...` |
| `make vet` | `go vet ./...` |
| `make tidy` | `go mod tidy` |
| `make install` | Install to `/usr/local/bin` (override with `PREFIX=`) |
| `make smoke-test` | Build + run `scripts/smoke_test.sh` |
| `make clean` | Remove compiled binary |

## Running

```bash
make build
./digest rm -rf ./tmp
./digest npm install express

cat > /tmp/digest-allow.yaml <<'YAML'
version: 1
rules:
  - match: "echo"
    action: allow
YAML
chmod 0644 /tmp/digest-allow.yaml
./digest --policy /tmp/digest-allow.yaml echo success
```

Non-interactive commands requiring approval are denied; use a narrowly scoped explicit policy with `--policy` for scripted workflows. Audit records omit raw arguments by default, include a per-invocation `invocation_id`, and use `0600` files. New audit directories are created `0700`; existing directories are never chmodded automatically and must be owned by the current user and not group- or world-writable, otherwise Digest rejects them with an actionable error. Approval reasons are stored in audit records and may contain sensitive information.
