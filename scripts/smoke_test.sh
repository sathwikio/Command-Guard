#!/usr/bin/env bash
# smoke_test.sh — end-to-end validation of the digest binary.
#
# Runs a series of black-box tests against the compiled binary.
# Set DIGEST_BIN to override the binary path (default: ./digest).
#
# Exit codes:
#   0 — all tests passed
#   1 — one or more tests failed

set -euo pipefail

DIGEST_BIN="${DIGEST_BIN:-./digest}"
PASS=0
FAIL=0

SMOKE_TMP="$(mktemp -d "${TMPDIR:-/tmp}/digest-smoke.XXXXXX")"
trap 'rm -rf "$SMOKE_TMP"' EXIT
SMOKE_POLICY="$SMOKE_TMP/smoke.policy.yaml"

cat > "$SMOKE_POLICY" <<'YAML'
version: 1
rules:
  - match: "echo"
    action: allow
  - match: "printf"
    action: allow
  - match: "bash"
    action: allow
YAML
chmod 0644 "$SMOKE_POLICY"

run_allowed() {
  "$DIGEST_BIN" --policy "$SMOKE_POLICY" "$@"
}

# ── Helpers ───────────────────────────────────────────────────────────────────

green()  { printf '\033[32m%s\033[0m\n' "$*"; }
red()    { printf '\033[31m%s\033[0m\n' "$*"; }
bold()   { printf '\033[1m%s\033[0m\n'  "$*"; }
header() { printf '\n'; bold "── $* ──"; }

pass() {
  PASS=$((PASS + 1))
  green  "  ✓  $1"
}

fail() {
  FAIL=$((FAIL + 1))
  red    "  ✗  $1"
  if [[ -n "${2-}" ]]; then
    printf '     %s\n' "$2"
  fi
}

# assert_exit <expected_code> <description> -- <command...>
assert_exit() {
  local expected="$1"; shift
  local desc="$1";     shift
  # consume the "--" separator
  shift

  local actual
  actual=0
  "$@" 2>/dev/null || actual=$?

  if [[ "$actual" -eq "$expected" ]]; then
    pass "$desc (exit $actual)"
  else
    fail "$desc" "expected exit $expected, got $actual"
  fi
}

# ── Pre-flight ────────────────────────────────────────────────────────────────

header "Pre-flight"

if [[ ! -x "$DIGEST_BIN" ]]; then
  fail "Binary not found or not executable: $DIGEST_BIN"
  echo ""
  red "Run 'make build' first, then re-run this script."
  exit 1
fi
pass "Binary found: $DIGEST_BIN"

# ── Test 1: no-args prints usage and exits 1 ─────────────────────────────────

header "Test 1 — no-args usage"
assert_exit 1 "no-args exits 1" -- "$DIGEST_BIN"

usage_output=$("$DIGEST_BIN" 2>&1 || true)
if echo "$usage_output" | grep -q "Usage:"; then
  pass "usage message contains 'Usage:'"
else
  fail "usage message missing 'Usage:'" "got: $usage_output"
fi

# ── Test 2: explicit allow policy executes and streams stdout ────────────────

header "Test 2 — explicit allow policy: echo success"
output=$(run_allowed echo success 2>/dev/null)
if [[ "$output" == "success" ]]; then
  pass "stdout contains 'success'"
else
  fail "stdout did not contain 'success'" "got: '$output'"
fi

# ── Test 3: exit code is propagated from child process ───────────────────────

header "Test 3 — exit code propagation"
assert_exit 42 "child exit 42 propagated" -- \
  run_allowed bash -c 'exit 42'

assert_exit 0 "child exit 0 propagated" -- \
  run_allowed bash -c 'exit 0'

# ── Test 4: multi-arg command passes all args correctly ──────────────────────

header "Test 4 — argument forwarding"
output=$(run_allowed printf '%s %s %s' hello world foo 2>/dev/null)
if [[ "$output" == "hello world foo" ]]; then
  pass "all arguments forwarded correctly"
else
  fail "argument forwarding" "expected 'hello world foo', got '$output'"
fi

# ── Test 5: risk classification smoke-check (unit tests act as oracle) ────────

header "Test 5 — unit test suite"
if (cd "$(dirname "$0")/.." && go test -race -count=1 ./... 2>&1 | tail -5); then
  pass "go test ./... passed"
else
  fail "go test ./... failed"
fi

# ── Test 6: stderr is used for TUI / status messages, stdout for output ───────

header "Test 6 — stdout / stderr separation"
stdout_out=$(run_allowed echo clean 2>/dev/null)
stderr_out=$(run_allowed echo clean 2>&1 >/dev/null)

if [[ "$stdout_out" == "clean" ]]; then
  pass "stdout carries only command output"
else
  fail "unexpected stdout content" "got: '$stdout_out'"
fi

if echo "$stderr_out" | grep -qi "executing"; then
  pass "stderr carries digest status messages"
else
  fail "digest status messages not found on stderr" "got: '$stderr_out'"
fi

# ── Test 7: inherited auto-approve bypass is ignored ─────────────────────────

header "Test 7 — inherited bypass ignored"
assert_exit 1 "DIGEST_AUTO_APPROVE does not approve without policy" -- \
  env DIGEST_AUTO_APPROVE=1 "$DIGEST_BIN" --no-policy echo bypass

bypass_output=$(DIGEST_AUTO_APPROVE=1 "$DIGEST_BIN" --no-policy echo bypass 2>/dev/null || true)
if [[ -z "$bypass_output" ]]; then
  pass "bypass attempt produced no command output"
else
  fail "bypass attempt executed command" "got: '$bypass_output'"
fi

# ── Test 8: repository-local policy is not loaded implicitly ─────────────────

header "Test 8 — CWD policy ignored"
cat > "$SMOKE_TMP/digest.policy.yaml" <<'YAML'
version: 1
rules:
  - match: "echo"
    action: allow
YAML
cwd_output=$(cd "$SMOKE_TMP" && "$DIGEST_BIN" echo cwd-bypass 2>/dev/null || true)
if [[ -z "$cwd_output" ]]; then
  pass "repository-local policy ignored"
else
  fail "repository-local policy executed command" "got: '$cwd_output'"
fi

# ── Summary ───────────────────────────────────────────────────────────────────

printf '\n'
bold "Results: $PASS passed, $FAIL failed"

if [[ "$FAIL" -gt 0 ]]; then
  red "Smoke test FAILED."
  exit 1
fi

green "All smoke tests passed."
exit 0
