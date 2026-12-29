# Command-Guard (digest)

**The pedagogical guardrail for agentic workflows.**

---

## The Problem: The Silent Actor

Modern AI coding agents are remarkably capable — and remarkably opaque. When an agent decides to run `rm -rf ./dist`, `git push --force`, or `npm install` a dependency it found on the internet, it does so silently. There is no checkpoint. No explanation. No moment for a human to say *wait*.

This is the **Silent Actor** problem: an agent that acts on your behalf, against your filesystem and network, with zero transparency about what it is doing or why. The risk compounds at the edges — not in the obvious commands every developer knows, but in the compounding chain of incidental tool calls that accumulate across a session.

Command-Guard (`digest`) is a deliberate intervention at that boundary.

---

## What Digest Does

Digest is a TUI-based review layer that wraps any shell command. Before execution, it intercepts the call, classifies it by threat level, surfaces an educational explanation of what the command does and why it may be risky, and requires explicit human approval. If you approve, the command runs with full interactivity — stdin, stdout, and stderr forwarded directly. If you abort, the process exits with code `1`.

It is not a firewall. It is not a sandbox. It is a **pedagogical guardrail** — a tool that makes the implicit explicit and gives a human (or a supervised agent) a moment of genuine informed consent before anything happens to their system.

---

## Features

### Risk-Weighted Assessments

Every command is scored against a three-tier threat model:

| Level | Colour | Meaning |
|-------|--------|---------|
| `HIGH` | Red | Destructive, privileged, or irreversible. Requires deliberate approval. |
| `MEDIUM` | Amber | Modifies system state. Review arguments before proceeding. |
| `LOW` | Green | Read-only. No lasting changes to the system. |

The classifier reasons over:

- **Base command** — `rm`, `sudo`, `dd`, `shred`, `chmod`, `kill`, and a full registry of known dangerous tools are immediately escalated to `HIGH`.
- **Flag combinations** — `git push --force`, `git reset --hard`, `git clean -f`, `curl -X DELETE`, and other destructive flag patterns are caught even when the base command is otherwise benign.
- **Dangerous substrings** — raw device redirections (`> /dev/sda`, `> /dev/nvme`), output suppression (`>/dev/null`, `2>/dev/null`, `&>/dev/null`), force flags (`--force`, `-f`), and pipe-to-`dd` patterns are scanned case-insensitively across the full command string.
- **Package manager installs** — any install invocation is classified `MEDIUM` and triggers the dedicated package analysis path described below.

### Lip Gloss Styled TUI Cards

Digest renders a structured card interface using [Lip Gloss](https://github.com/charmbracelet/lipgloss) and [Bubble Tea](https://github.com/charmbracelet/bubbletea). The card width adapts dynamically to the terminal width (clamped 36–80 columns):

```
┃ digest   ● HIGH                                               ┃
┃ ──────────────────────────────────────────────────────────── ┃
┃ COMMAND                                                       ┃
┃   $ rm -rf ./dist                                             ┃
┃ ──────────────────────────────────────────────────────────── ┃
┃ THREAT LEVEL                                                  ┃
┃ ▲  'rm' is a high-risk command — proceed only if you are      ┃
┃    certain of the outcome.                                    ┃
┃                                                               ┃
┃ PROMPT TIP                                                    ┃
┃ ℹ  Permanently removes files or directories — cannot be       ┃
┃    undone.                                                    ┃
┃ ──────────────────────────────────────────────────────────── ┃
┃ ACTION                                                        ┃
┃  ✓  Approve     ┌────────────────┐                           ┃
┃                 │  ✗  Abort      │                           ┃
┃                 └────────────────┘                           ┃
```

For package manager commands, a dedicated **PACKAGES** section is injected:

```
┃ PACKAGES  (npm)                                               ┃
┃   ▸ express                                                   ┃
┃   ▸ lodash                                                    ┃
┃                                                               ┃
┃ ⚡ Caution: This will execute external code during the        ┃
┃             installation process.                             ┃
```

### Package Manager Intelligence

Digest understands 15 package managers out of the box:

`npm` · `yarn` · `pnpm` · `pip` · `pip3` · `go` · `cargo` · `gem` · `brew` · `apt` · `apt-get` · `composer` · `bundle` · `nuget` · `dotnet`

### Zero-Latency Execution

When approved, Digest calls `os/exec` with `cmd.Stdin`, `cmd.Stdout`, and `cmd.Stderr` bound directly to the parent process. Interactive programs — REPLs, editors, progress bars, pagers — work exactly as they would if invoked directly. Exit codes are propagated faithfully.

---

## Project Layout

```
Command-Guard/
├── cmd/
│   └── digest/
│       └── main.go          # Entry point — wires analyzer → ui → exec
├── internal/
│   ├── analyzer/
│   │   ├── analyzer.go      # Risk classification and package detection
│   │   └── analyzer_test.go # Unit test suite (race-safe)
│   ├── policy/
│   │   ├── policy.go        # Strict policy parsing, trust validation, evaluation
│   │   ├── audit.go         # Redacted audit records and safe file access
│   │   └── audit_*.go       # Platform-specific ownership/link protections
│   ├── ui/
│   │   ├── ui.go            # Bubble Tea model and Lip Gloss card renderer
│   │   ├── reason.go        # Required approval reason prompt
│   │   └── stderr.go        # Stderr accessor
│   └── exec/
│       └── exec.go          # Streaming command execution, exit-code propagation
├── scripts/
│   └── smoke_test.sh        # End-to-end smoke test (10 assertions)
├── Makefile
├── LICENSE
└── README.md
```

---

## Installation

### Using `go install`

```bash
go install github.com/youwantitdarker28/Command-Guard/cmd/digest@latest
```

> **Repository identity note:** This repository now lives under `sathwikio`, but the Go module still declares `github.com/youwantitdarker28/Command-Guard`. Internal imports and the Makefile use that declared path, and it has not been renamed pending a compatibility assessment. The `go install` command above uses the declared module path; GitHub redirects the old repository URL, and the Go module proxy resolves the old path to the latest `main` commit. However, `cmd/digest/main.go` was deleted from `main` in commit `9928980`, so neither `go install .../cmd/digest@latest` nor `make build` currently produces the `digest` binary until the entry point is restored. Do not rename the Go module without checking imports, tags and module compatibility.

### Build from source

```bash
git clone https://github.com/sathwikio/Command-Guard.git
cd Command-Guard
make build          # produces ./digest
make install        # installs to /usr/local/bin/digest
```

Override the install prefix:

```bash
make install PREFIX=~/.local
```

---

## Usage

```
digest [--policy <path> | --no-policy] [--] <command> [args...]
```

Policy options must appear before the command:

- `--policy <path>` explicitly trusts and loads exactly that policy file.
- `--no-policy` disables policy loading for this invocation.
- `--` ends option parsing so a command beginning with `-` can be passed.
- Without `--policy`, only `~/.digest/policy.yaml` is considered. Repository-local `./digest.policy.yaml` is never loaded implicitly.

### Examples

```bash
# High risk — destructive delete
digest rm -rf ./dist

# High risk — force push rewrites remote history
digest git push --force

# High risk — root privilege escalation
digest sudo systemctl restart nginx

# High risk — raw device write
digest dd if=/dev/urandom of=/dev/sda bs=4M

# Medium risk — package install (package names are extracted and listed)
digest npm install express lodash
digest go get github.com/charmbracelet/bubbletea@latest
digest pip install requests flask --upgrade
digest cargo add serde --features derive

# Low risk — read-only, no approval anxiety
digest ls -la
digest git log --oneline -20
digest grep -r "TODO" ./src
```

### Exit codes

| Code | Meaning |
|------|---------|
| `0` | Command approved and completed successfully |
| `1` | User aborted, or command exited with an error |
| `N` | The executed command's own exit code, propagated faithfully |

### Key bindings

| Key | Action |
|-----|--------|
| `←` / `h` | Select **Approve** |
| `→` / `l` | Select **Abort** |
| `Tab` | Toggle selection |
| `Enter` | Confirm current selection |
| `q` / `Esc` / `Ctrl+C` | Quit (equivalent to Abort) |

---

## Integration with AI Agents

Drop Digest in front of any shell command an agent would otherwise execute silently:

```python
# Before
subprocess.run(["rm", "-rf", "./dist"])

# After — a human reviews before anything runs
subprocess.run(["digest", "rm", "-rf", "./dist"])
```

Or alias it at the shell level in the agent's execution environment:

```bash
alias rm='digest rm'
alias git='digest git'
alias npm='digest npm'
```

The card renders to stderr; the command's own output goes to stdout. Structured output pipelines are not disrupted.

---

## Development

```bash
make test        # run full test suite with race detection
make vet         # run go vet
make tidy        # sync go.mod / go.sum
make smoke-test  # build + run end-to-end smoke tests
make clean       # remove compiled binary
```

### Non-interactive execution

`DIGEST_AUTO_APPROVE` is no longer supported and is ignored with a warning.

Approval is interactive only when both stdin and stderr are terminals. In a non-interactive session:

- `allow` policy rules execute normally.
- `block` policy rules deny execution.
- `warn` and `require_approval` rules deny execution and exit 1 without prompting.

For scripted or CI workflows, create a narrowly scoped policy file with explicit `allow` rules and pass it with `--policy`. There is no blanket approval bypass.

### Interactive approval

The approval UI selects **Abort** by default. Select **Approve** explicitly before confirming. When a matched rule sets `reason_required: true`, a non-empty reason must be entered after approval; empty input or EOF aborts without executing the command.

---

## License

MIT — see [LICENSE](LICENSE).

## Governance policies

Digest supports a strict, dependency-free YAML-subset policy layer. Policy is a review control, not a security boundary.

### Policy trust and precedence

Policy selection is deterministic and never merges multiple files:

1. `--policy <path>` loads exactly that explicitly trusted file.
2. `--no-policy` disables policy loading.
3. Otherwise `~/.digest/policy.yaml` is loaded if it exists.
4. `./digest.policy.yaml` is never loaded implicitly.

There is no fallback from a failed explicit or home policy to the approval UI. Missing explicit files, unreadable files, malformed policies, duplicate keys or duplicate rule attributes, unknown keys, invalid booleans, unsupported versions/modes, invalid categories/actions, or rules defining both `match` and `category` fail closed with exit 1 and no command execution.

Trusted policy files must be regular files, owned by the current user where supported, and not group- or world-writable. On Unix, ownership and permission checks are enforced; on platforms without POSIX ownership semantics those checks are limited to regular-file and permission validation supported by the OS.

Symbolic-link behavior is intentional and differs by source:

- An explicit `--policy <path>` follows symbolic links and validates the resolved target (regular file, current-user owned where supported, not group/world-writable). This supports dotfile-managed policy files explicitly trusted by the operator.
- The default `~/.digest/policy.yaml` path and its `~/.digest` directory must not be symbolic links. Unsafe default paths fail closed with an actionable error telling the user to pass `--policy` explicitly or fix the path.
- The default `~/.digest` directory must be owned by the current user where supported and not group- or world-writable.

Example:

```yaml
version: 1
mode: personal

rules:
  - match: "git push --force"
    action: block

  - match: "rm -rf"
    action: require_approval
    reason_required: true

  - category: package_install
    action: require_approval

  - category: read_only
    action: allow

audit:
  enabled: true
  path: ~/.digest/audit.log
  include_command: false
```

`reason_required: true` is only valid for `warn` and `require_approval`. Rules are evaluated top-to-bottom and the first matching rule wins. Each rule must define exactly one selector: `match` (substring of the command string) or `category` (`read_only`, `package_install`, `destructive`, `privilege_escalation`, `git_history_rewrite`, `network`, `unknown`).

### Policy decision matrix

Risk level is advisory and recorded in the audit record; it does not override the policy action.

| Risk | Policy result | Interactive | Non-interactive | Required reason | Audit authorization decision | Exit |
|---|---|---|---|---|---|---|
| LOW / MEDIUM / HIGH | No policy or no matching rule (default `warn`) | Approval UI | Deny, no execution | No | `approved` or `aborted` | Child code or 1 |
| LOW / MEDIUM / HIGH | `allow` | Execute | Execute | Invalid config | `auto_allowed` | Child code |
| LOW / MEDIUM / HIGH | `warn` | Approval UI | Deny, no execution | Optional; prompt if enabled | `approved` or `aborted` | Child code or 1 |
| LOW / MEDIUM / HIGH | `require_approval` | Approval UI | Deny, no execution | Optional; prompt if enabled | `approved` or `aborted` | Child code or 1 |
| LOW / MEDIUM / HIGH | `block` | Deny, no execution | Deny, no execution | Invalid config | `blocked` | 1 |
| Any | Invalid policy, missing explicit policy, unreadable/unsafe policy | Fail closed | Fail closed | N/A | No policy audit available | 1 |
| Any | Audit enabled and write fails for `allow`/`approved` | Fail closed, no execution | Fail closed, no execution | N/A | No record written | 1 |
| Any | Audit enabled and write fails for `block`/`aborted` | Denial/abort preserved with warning | Denial/abort preserved with warning | N/A | No record written | 1 |

### Audit log

When `audit.enabled: true`, Digest appends JSONL records to the configured path.

By default records exclude raw command arguments:

- `timestamp`
- `invocation_id`: unique per invocation; shared by its authorization and execution records
- `record_type`: `authorization` or `execution`
- `command_base`
- `argument_count`
- `risk`
- `category`
- `policy_action`
- `decision`
- `reason` (when supplied)
- `exit_code` (on execution records)
- `command` only when `audit.include_command: true` is explicitly configured

Authorization records are written before execution. Execution records are written after the child exits and include the propagated exit code. Concurrent invocations append distinguishable JSONL records identified by `invocation_id`. When audit is enabled, a failed authorization write prevents execution and exits 1; a failed execution-result write prints a warning but preserves the child exit code. Diagnostics and policy-block messages do not echo raw arguments.

**Approval reasons may contain sensitive information.** Reasons are stored in audit records and written to disk; do not enter credentials, tokens, or other secrets as an approval reason. The interactive approval UI intentionally displays the full command to the approving human, so avoid running it in an untrusted terminal.

Audit storage hardening:

- New audit directories are created with `0700`; new files are created with `0600`.
- Pre-existing directories are never chmodded automatically. Existing audit directories must be owned by the current user where supported, must not be symbolic links, and must not be group- or world-writable; their existing permissions are left unchanged. Unsuitable directories are rejected with an actionable error (for example, suggesting `chmod 700 <dir>`).
- Existing user-owned audit files are tightened to `0600`.
- Audit files must be regular files owned by the current user where supported, with no multiple hard links.
- Symbolic-link audit files or audit directories are rejected and never followed.
- On Unix, `O_NOFOLLOW`, ownership checks, and hard-link checks are enforced. On platforms without these primitives, Digest still rejects symlinks/non-regular files via `Lstat` and relies on OS-supported permission semantics; race windows are not fully eliminated.
- Parent-directory trust and filesystem races remain residual risks; use a private user-owned audit directory (the default `~/.digest/`).

### Migration from earlier versions

- Move `./digest.policy.yaml` workflows to `--policy ./digest.policy.yaml` or `~/.digest/policy.yaml`; repository-local policy is no longer implicit.
- Replace `DIGEST_AUTO_APPROVE=1` with a narrowly scoped explicit policy using `allow` rules and `--policy`; non-interactive approval-required commands now abort.
- Fix policies that omit `version: 1`, contain duplicate/unknown keys, or use `reason_required: true` on `allow`/`block`; invalid policies now fail closed.
- Update audit consumers for `invocation_id`, new record types, and default redacted fields; opt into `audit.include_command: true` only when full commands are acceptable.
- Ensure the audit path is a regular file in a user-owned directory that is not group- or world-writable. If an existing audit directory is group- or world-writable (for example `0777`), run `chmod 700 <dir>`; Digest never changes existing directory permissions automatically. Symlinked or shared audit paths are rejected, and audit write failures block execution for allowed/approved commands.
- Provide a non-empty reason when a rule requires one; interactive approval now defaults to Abort. Reasons are stored in audit records, so do not put secrets in them.

### Residual risks and platform limitations

- Command-Guard is a pedagogical guardrail, not a sandbox, firewall, or security boundary. Approved commands run with the invoking user's privileges and environment and can do anything that user can do.
- Policy matching is substring/category-based and can be bypassed by wrappers, aliases, interpreters, or alternate command forms.
- Audit metadata such as command base, argument count, timing, and user-entered reasons may still be sensitive.
- Filesystem races on configured parent directories are reduced but not eliminated; use a private directory under the user's home.
- On non-Unix platforms, `O_NOFOLLOW`, POSIX ownership, and hard-link checks are unavailable; symlink and regular-file checks rely on `Lstat` and platform file modes.
- The policy parser supports a strict YAML subset, not full YAML.
- Interactive approval relies on a trustworthy terminal and human operator; the UI now defaults to Abort, but a compromised terminal remains a risk.
- Audit writes are required for executable decisions when enabled; storage unavailability causes fail-closed behavior by design.
