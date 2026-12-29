package main_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

var (
	digestBin   string
	coverageDir string
)

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "digest-cli-test-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "create temp dir: %v\n", err)
		os.Exit(1)
	}
	digestBin = filepath.Join(dir, "digest")

	if rawCoverDir := os.Getenv("GOCOVERDIR"); rawCoverDir != "" {
		coverageDir, err = filepath.Abs(rawCoverDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "resolve GOCOVERDIR: %v\n", err)
			_ = os.RemoveAll(dir)
			os.Exit(1)
		}
		if err := os.MkdirAll(coverageDir, 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "create GOCOVERDIR: %v\n", err)
			_ = os.RemoveAll(dir)
			os.Exit(1)
		}
	}

	buildArgs := []string{"build"}
	if raceEnabled {
		buildArgs = append(buildArgs, "-race")
	}
	if coverageDir != "" {
		buildArgs = append(buildArgs, "-cover")
	}
	buildArgs = append(buildArgs, "-o", digestBin, ".")

	build := exec.Command("go", buildArgs...)
	build.Stdout = os.Stdout
	build.Stderr = os.Stderr
	if err := build.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "build digest CLI: %v\n", err)
		_ = os.RemoveAll(dir)
		os.Exit(1)
	}

	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

type cliResult struct {
	stdout   string
	stderr   string
	exitCode int
}

func isolatedEnv(t *testing.T, dir string, extra ...string) []string {
	t.Helper()

	home := filepath.Join(dir, ".home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatalf("create isolated home: %v", err)
	}

	env := make([]string, 0, len(os.Environ())+len(extra)+3)
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		switch {
		case strings.HasPrefix(key, "DIGEST_"):
			continue
		case key == "HOME" || key == "USERPROFILE" || key == "GOCOVERDIR":
			continue
		}
		env = append(env, entry)
	}
	env = append(env, "HOME="+home, "USERPROFILE="+home)
	if coverageDir != "" {
		env = append(env, "GOCOVERDIR="+coverageDir)
	}
	return append(env, extra...)
}

func runCLI(t *testing.T, dir string, extraEnv []string, args ...string) cliResult {
	t.Helper()

	cmd := exec.Command(digestBin, args...)
	cmd.Dir = dir
	cmd.Env = isolatedEnv(t, dir, extraEnv...)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			t.Fatalf("run digest: %v", err)
		}
	}

	return cliResult{
		stdout:   stdout.String(),
		stderr:   stderr.String(),
		exitCode: exitCode,
	}
}

func writePolicyAt(t *testing.T, path, content string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("mkdir policy dir: %v", err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write policy: %v", err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatalf("chmod policy: %v", err)
	}
	return path
}

func writePolicy(t *testing.T, dir, content string) string {
	t.Helper()
	path := filepath.Join(dir, "digest.policy.yaml")
	writePolicyAt(t, path, content)
	return path
}

func writeAllowPolicy(t *testing.T, matches ...string) string {
	t.Helper()
	var b strings.Builder
	b.WriteString("version: 1\nrules:\n")
	for _, match := range matches {
		fmt.Fprintf(&b, "  - match: %q\n    action: allow\n", match)
	}
	path := filepath.Join(t.TempDir(), "allow.policy.yaml")
	writePolicyAt(t, path, b.String())
	return path
}

type auditRecord struct {
	Timestamp     string `json:"timestamp"`
	InvocationID  string `json:"invocation_id"`
	RecordType    string `json:"record_type"`
	CommandBase   string `json:"command_base"`
	ArgumentCount int    `json:"argument_count"`
	Command       string `json:"command"`
	Reason        string `json:"reason"`
	Risk          string `json:"risk"`
	Category      string `json:"category"`
	PolicyAction  string `json:"policy_action"`
	Decision      string `json:"decision"`
	ExitCode      *int   `json:"exit_code"`
}

func readAuditRecords(t *testing.T, path string) []auditRecord {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	var records []auditRecord
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line == "" {
			continue
		}
		var record auditRecord
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("decode audit record %q: %v", line, err)
		}
		records = append(records, record)
	}
	return records
}

func TestCLIMissingArguments(t *testing.T) {
	dir := t.TempDir()
	res := runCLI(t, dir, nil)

	if res.exitCode != 1 {
		t.Fatalf("exit code = %d, want 1", res.exitCode)
	}
	if res.stdout != "" {
		t.Fatalf("stdout = %q, want empty", res.stdout)
	}
	if !strings.Contains(res.stderr, "Usage: digest [--policy <path> | --no-policy] [--] <command> [args...]") {
		t.Fatalf("stderr = %q, want usage message", res.stderr)
	}
}

func TestCLISuccessfulExecutionAndStatusRedaction(t *testing.T) {
	dir := t.TempDir()
	policyPath := writeAllowPolicy(t, "echo")
	res := runCLI(t, dir, nil, "--policy", policyPath, "echo", "visible-output")

	if res.exitCode != 0 {
		t.Fatalf("exit code = %d, want 0; stderr=%q", res.exitCode, res.stderr)
	}
	if res.stdout != "visible-output\n" {
		t.Fatalf("stdout = %q, want %q", res.stdout, "visible-output\n")
	}
	if !strings.Contains(res.stderr, "digest: executing command") {
		t.Fatalf("stderr = %q, want execution status message", res.stderr)
	}
	if strings.Contains(res.stderr, "visible-output") {
		t.Fatalf("stderr leaked command arguments: %q", res.stderr)
	}
}

func TestCLIChildExitCodePropagation(t *testing.T) {
	dir := t.TempDir()
	policyPath := writeAllowPolicy(t, "sh")
	res := runCLI(t, dir, nil, "--policy", policyPath, "sh", "-c", "exit 42")

	if res.exitCode != 42 {
		t.Fatalf("exit code = %d, want 42; stderr=%q", res.exitCode, res.stderr)
	}
}

func TestCLIStdoutStderrSeparation(t *testing.T) {
	dir := t.TempDir()
	policyPath := writeAllowPolicy(t, "sh")
	res := runCLI(t, dir, nil, "--policy", policyPath, "sh", "-c", "echo stdout-only; echo stderr-only >&2")

	if res.exitCode != 0 {
		t.Fatalf("exit code = %d, want 0; stderr=%q", res.exitCode, res.stderr)
	}
	if res.stdout != "stdout-only\n" {
		t.Fatalf("stdout = %q, want %q", res.stdout, "stdout-only\n")
	}
	if strings.Contains(res.stdout, "stderr-only") {
		t.Fatalf("stdout contains child stderr: %q", res.stdout)
	}
	if !strings.Contains(res.stderr, "stderr-only") {
		t.Fatalf("stderr = %q, want child stderr", res.stderr)
	}
	if !strings.Contains(res.stderr, "digest: executing command") {
		t.Fatalf("stderr = %q, want execution status message", res.stderr)
	}
	if strings.Contains(res.stderr, "stdout-only") {
		t.Fatalf("stderr contains child stdout: %q", res.stderr)
	}
}

func TestCLIPolicyAllow(t *testing.T) {
	dir := t.TempDir()
	policyPath := writePolicyAt(t, filepath.Join(t.TempDir(), "policy.yaml"), `version: 1
rules:
  - category: read_only
    action: allow
`)

	res := runCLI(t, dir, nil, "--policy", policyPath, "echo", "allowed")

	if res.exitCode != 0 {
		t.Fatalf("exit code = %d, want 0; stderr=%q", res.exitCode, res.stderr)
	}
	if res.stdout != "allowed\n" {
		t.Fatalf("stdout = %q, want %q", res.stdout, "allowed\n")
	}
	if !strings.Contains(res.stderr, "digest: executing command") {
		t.Fatalf("stderr = %q, want execution status message", res.stderr)
	}
}

func TestCLICWDPolicyIgnored(t *testing.T) {
	dir := t.TempDir()
	writePolicy(t, dir, "version: 1\nrules:\n  - match: \"echo\"\n    action: allow\n")

	res := runCLI(t, dir, nil, "echo", "should-not-run")

	if res.exitCode != 1 {
		t.Fatalf("exit code = %d, want 1; stdout=%q stderr=%q", res.exitCode, res.stdout, res.stderr)
	}
	if res.stdout != "" {
		t.Fatalf("stdout = %q, want empty", res.stdout)
	}
	if !strings.Contains(res.stderr, "no interactive terminal") {
		t.Fatalf("stderr = %q, want non-interactive denial", res.stderr)
	}
}

func TestCLIHomePolicyLoaded(t *testing.T) {
	dir := t.TempDir()
	home := filepath.Join(dir, ".home")
	writePolicyAt(t, filepath.Join(home, ".digest", "policy.yaml"), "version: 1\nrules:\n  - category: read_only\n    action: allow\n")

	res := runCLI(t, dir, nil, "echo", "home-ok")

	if res.exitCode != 0 {
		t.Fatalf("exit code = %d, want 0; stderr=%q", res.exitCode, res.stderr)
	}
	if res.stdout != "home-ok\n" {
		t.Fatalf("stdout = %q, want %q", res.stdout, "home-ok\n")
	}
}

func TestCLIExplicitPolicyOverridesHome(t *testing.T) {
	dir := t.TempDir()
	home := filepath.Join(dir, ".home")
	writePolicyAt(t, filepath.Join(home, ".digest", "policy.yaml"), "version: 1\nrules:\n  - match: \"echo\"\n    action: block\n")
	explicit := writeAllowPolicy(t, "echo")

	res := runCLI(t, dir, nil, "--policy", explicit, "echo", "explicit-ok")

	if res.exitCode != 0 {
		t.Fatalf("exit code = %d, want 0; stderr=%q", res.exitCode, res.stderr)
	}
	if res.stdout != "explicit-ok\n" {
		t.Fatalf("stdout = %q, want %q", res.stdout, "explicit-ok\n")
	}
}

func TestCLIPolicyFlagValidation(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{name: "missing policy path", args: []string{"--policy"}, wantErr: "requires a path"},
		{name: "empty policy path", args: []string{"--policy=", "echo", "hi"}, wantErr: "must not be empty"},
		{name: "duplicate policy", args: []string{"--policy", "a", "--policy", "b", "echo", "hi"}, wantErr: "only once"},
		{name: "policy and no-policy", args: []string{"--policy", "a", "--no-policy", "echo", "hi"}, wantErr: "not with --policy"},
		{name: "duplicate no-policy", args: []string{"--no-policy", "--no-policy", "echo", "hi"}, wantErr: "only once"},
		{name: "unknown option", args: []string{"--bogus", "echo", "hi"}, wantErr: "unknown option"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := runCLI(t, t.TempDir(), nil, tt.args...)
			if res.exitCode != 1 || res.stdout != "" {
				t.Fatalf("exit=%d stdout=%q stderr=%q", res.exitCode, res.stdout, res.stderr)
			}
			if !strings.Contains(res.stderr, tt.wantErr) {
				t.Fatalf("stderr = %q, want %q", res.stderr, tt.wantErr)
			}
		})
	}

	policyPath := writeAllowPolicy(t, "echo")
	res := runCLI(t, t.TempDir(), nil, "--policy="+policyPath, "--", "echo", "dash-ok")
	if res.exitCode != 0 || res.stdout != "dash-ok\n" {
		t.Fatalf("-- separator: exit=%d stdout=%q stderr=%q", res.exitCode, res.stdout, res.stderr)
	}
}

func TestCLIInvalidPolicyFailsClosed(t *testing.T) {
	tests := []struct {
		name    string
		content string
	}{
		{name: "malformed action", content: "version: 1\nrules:\n  - match: \"echo\"\n    action: not-a-valid-action\n"},
		{name: "duplicate key", content: "version: 1\nversion: 1\n"},
		{name: "duplicate rule attribute", content: "version: 1\nrules:\n  - match: echo\n    match: printf\n    action: allow\n"},
		{name: "unknown key", content: "version: 1\nunknown: value\n"},
		{name: "missing version", content: "rules:\n  - category: read_only\n    action: allow\n"},
		{name: "reason required on allow", content: "version: 1\nrules:\n  - match: echo\n    action: allow\n    reason_required: true\n"},
		{name: "reason required on block", content: "version: 1\nrules:\n  - match: echo\n    action: block\n    reason_required: true\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			policyPath := filepath.Join(t.TempDir(), "policy.yaml")
			writePolicyAt(t, policyPath, tt.content)
			res := runCLI(t, dir, []string{"DIGEST_AUTO_APPROVE=1"}, "--policy", policyPath, "echo", "should-not-run")
			if res.exitCode != 1 || res.stdout != "" {
				t.Fatalf("exit=%d stdout=%q stderr=%q", res.exitCode, res.stdout, res.stderr)
			}
			if !strings.Contains(res.stderr, "policy error") || strings.Contains(res.stderr, "executing") {
				t.Fatalf("stderr = %q, want policy error and no execution", res.stderr)
			}
		})
	}

	t.Run("unsafe policy permissions", func(t *testing.T) {
		policyPath := filepath.Join(t.TempDir(), "policy.yaml")
		writePolicyAt(t, policyPath, "version: 1\nrules:\n  - match: echo\n    action: allow\n")
		if err := os.Chmod(policyPath, 0o666); err != nil {
			t.Fatal(err)
		}
		res := runCLI(t, t.TempDir(), nil, "--policy", policyPath, "echo", "should-not-run")
		if res.exitCode != 1 || res.stdout != "" || !strings.Contains(res.stderr, "group- or world-writable") {
			t.Fatalf("exit=%d stdout=%q stderr=%q", res.exitCode, res.stdout, res.stderr)
		}
	})

	t.Run("missing explicit policy", func(t *testing.T) {
		home := filepath.Join(t.TempDir(), ".home")
		writePolicyAt(t, filepath.Join(home, ".digest", "policy.yaml"), "version: 1\nrules:\n  - category: read_only\n    action: allow\n")
		dir := t.TempDir()
		res := runCLI(t, dir, nil, "--policy", filepath.Join(t.TempDir(), "missing.yaml"), "echo", "should-not-run")
		if res.exitCode != 1 || res.stdout != "" || !strings.Contains(res.stderr, "policy error") {
			t.Fatalf("exit=%d stdout=%q stderr=%q", res.exitCode, res.stdout, res.stderr)
		}
	})
}

func TestCLIInheritedEnvBypassIgnored(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(t.TempDir(), "policy.yaml")
	writePolicyAt(t, policyPath, "version: 1\nrules:\n  - match: \"touch\"\n    action: require_approval\n")

	res := runCLI(t, dir, []string{"DIGEST_AUTO_APPROVE=1"}, "--policy", policyPath, "touch", "should-not-exist")

	if res.exitCode != 1 {
		t.Fatalf("exit code = %d, want 1; stderr=%q", res.exitCode, res.stderr)
	}
	if res.stdout != "" {
		t.Fatalf("stdout = %q, want empty", res.stdout)
	}
	if !strings.Contains(res.stderr, "no longer supported") || !strings.Contains(res.stderr, "no interactive terminal") {
		t.Fatalf("stderr = %q, want bypass warning and non-interactive denial", res.stderr)
	}
	if _, err := os.Stat(filepath.Join(dir, "should-not-exist")); !os.IsNotExist(err) {
		t.Fatalf("command executed despite inherited bypass env; stat err=%v", err)
	}
}

func TestCLINonInteractiveDenied(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(t.TempDir(), "policy.yaml")
	writePolicyAt(t, policyPath, "version: 1\nrules:\n  - match: \"echo\"\n    action: require_approval\n")

	res := runCLI(t, dir, nil, "--policy", policyPath, "echo", "should-not-run")

	if res.exitCode != 1 || res.stdout != "" {
		t.Fatalf("exit=%d stdout=%q stderr=%q", res.exitCode, res.stdout, res.stderr)
	}
	if !strings.Contains(res.stderr, "no interactive terminal") || strings.Contains(res.stderr, "executing") {
		t.Fatalf("stderr = %q, want non-interactive denial", res.stderr)
	}
}

func TestCLIReasonRequiredNonInteractiveDenied(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(t.TempDir(), "policy.yaml")
	writePolicyAt(t, policyPath, "version: 1\nrules:\n  - match: \"touch\"\n    action: require_approval\n    reason_required: true\n")

	res := runCLI(t, dir, nil, "--policy", policyPath, "touch", "reason-marker")

	if res.exitCode != 1 || res.stdout != "" {
		t.Fatalf("exit=%d stdout=%q stderr=%q", res.exitCode, res.stdout, res.stderr)
	}
	if !strings.Contains(res.stderr, "no interactive terminal") {
		t.Fatalf("stderr = %q, want non-interactive denial", res.stderr)
	}
	if _, err := os.Stat(filepath.Join(dir, "reason-marker")); !os.IsNotExist(err) {
		t.Fatalf("reason-required command executed non-interactively; stat err=%v", err)
	}
}

func TestCLIPolicyBlockDoesNotExecuteOrLeakArguments(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(t.TempDir(), "policy.yaml")
	writePolicyAt(t, policyPath, `version: 1
rules:
  - match: "touch"
    action: block
audit:
  enabled: true
  path: ./audit.log
`)

	res := runCLI(t, dir, nil, "--policy", policyPath, "touch", "SECRET_MARKER_XYZ")

	if res.exitCode != 1 {
		t.Fatalf("exit code = %d, want 1; stderr=%q", res.exitCode, res.stderr)
	}
	if !strings.Contains(res.stderr, "blocked by policy") || !strings.Contains(res.stderr, `"touch"`) {
		t.Fatalf("stderr = %q, want blocked policy message with command base", res.stderr)
	}
	if strings.Contains(res.stderr, "SECRET_MARKER_XYZ") {
		t.Fatalf("stderr leaked sensitive argument: %q", res.stderr)
	}
	if res.stdout != "" {
		t.Fatalf("stdout = %q, want empty", res.stdout)
	}
	if _, err := os.Stat(filepath.Join(dir, "SECRET_MARKER_XYZ")); !os.IsNotExist(err) {
		t.Fatalf("blocked command created marker file; stat err = %v", err)
	}
	records := readAuditRecords(t, filepath.Join(dir, "audit.log"))
	if len(records) != 1 {
		t.Fatalf("audit records = %d, want 1 authorization record", len(records))
	}
	if records[0].RecordType != "authorization" || records[0].Decision != "blocked" || records[0].CommandBase != "touch" || records[0].ArgumentCount != 1 || records[0].InvocationID == "" {
		t.Fatalf("unexpected blocked audit record: %+v", records[0])
	}
	data, _ := os.ReadFile(filepath.Join(dir, "audit.log"))
	if strings.Contains(string(data), "SECRET_MARKER_XYZ") {
		t.Fatalf("audit log leaked blocked command argument: %s", data)
	}
}

func TestCLIAuditRecordCreationAndRedaction(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(t.TempDir(), "policy.yaml")
	writePolicyAt(t, policyPath, `version: 1
rules:
  - category: read_only
    action: allow
audit:
  enabled: true
  path: ./audit.log
`)

	res := runCLI(t, dir, nil, "--policy", policyPath, "echo", "SUPER_SECRET_ARG_123")

	if res.exitCode != 0 {
		t.Fatalf("exit code = %d, want 0; stderr=%q", res.exitCode, res.stderr)
	}
	if res.stdout != "SUPER_SECRET_ARG_123\n" {
		t.Fatalf("stdout = %q, want %q", res.stdout, "SUPER_SECRET_ARG_123\n")
	}

	auditPath := filepath.Join(dir, "audit.log")
	records := readAuditRecords(t, auditPath)
	if len(records) != 2 {
		t.Fatalf("audit records = %d, want authorization + execution records", len(records))
	}
	auth := records[0]
	if auth.RecordType != "authorization" || auth.Decision != "auto_allowed" || auth.CommandBase != "echo" || auth.ArgumentCount != 1 {
		t.Fatalf("unexpected authorization record: %+v", auth)
	}
	if auth.Command != "" || auth.ExitCode != nil || auth.Timestamp == "" {
		t.Fatalf("authorization record should omit command/exit_code and include timestamp: %+v", auth)
	}
	if auth.Risk != "LOW" || auth.Category != "read_only" || auth.PolicyAction != "allow" {
		t.Fatalf("unexpected authorization metadata: %+v", auth)
	}
	exec := records[1]
	if exec.RecordType != "execution" || exec.Decision != "executed" || exec.ExitCode == nil || *exec.ExitCode != 0 {
		t.Fatalf("unexpected execution record: %+v", exec)
	}
	if auth.InvocationID == "" || auth.InvocationID != exec.InvocationID {
		t.Fatalf("invocation ids not correlated: auth=%q exec=%q", auth.InvocationID, exec.InvocationID)
	}
	if exec.Command != "" {
		t.Fatalf("execution record leaked command: %+v", exec)
	}
	data, _ := os.ReadFile(auditPath)
	if strings.Contains(string(data), "SUPER_SECRET_ARG_123") {
		t.Fatalf("audit log leaked secret argument: %s", data)
	}
	info, err := os.Stat(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("audit file mode = %o, want 600", info.Mode().Perm())
	}
}

func TestCLIAuditIncludeCommandExplicit(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(t.TempDir(), "policy.yaml")
	writePolicyAt(t, policyPath, `version: 1
rules:
  - category: read_only
    action: allow
audit:
  enabled: true
  path: ./audit.log
  include_command: true
`)

	res := runCLI(t, dir, nil, "--policy", policyPath, "echo", "explicit-command-arg")
	if res.exitCode != 0 {
		t.Fatalf("exit=%d stderr=%q", res.exitCode, res.stderr)
	}
	records := readAuditRecords(t, filepath.Join(dir, "audit.log"))
	if len(records) != 2 {
		t.Fatalf("records = %d, want 2", len(records))
	}
	if records[0].Command != "echo explicit-command-arg" {
		t.Fatalf("explicit command = %q, want full command", records[0].Command)
	}
}

func TestCLIAuditWriteFailureBlocksExecution(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.log")
	if err := os.WriteFile(target, []byte("untouched\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "audit.log")); err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(t.TempDir(), "policy.yaml")
	writePolicyAt(t, policyPath, `version: 1
rules:
  - category: read_only
    action: allow
audit:
  enabled: true
  path: ./audit.log
`)

	res := runCLI(t, dir, nil, "--policy", policyPath, "echo", "should-not-run")

	if res.exitCode != 1 {
		t.Fatalf("exit code = %d, want 1; stderr=%q", res.exitCode, res.stderr)
	}
	if res.stdout != "" {
		t.Fatalf("stdout = %q, want empty; command must not execute when audit fails", res.stdout)
	}
	if !strings.Contains(res.stderr, "audit write failed") {
		t.Fatalf("stderr = %q, want audit failure message", res.stderr)
	}
	data, _ := os.ReadFile(target)
	if string(data) != "untouched\n" {
		t.Fatalf("symlink target modified: %q", data)
	}
}

func TestIsolatedEnvStripsInheritedDigestAndUserSettings(t *testing.T) {
	t.Setenv("DIGEST_AUTO_APPROVE", "1")
	t.Setenv("DIGEST_CUSTOM", "value")
	t.Setenv("HOME", "/inherited-home")
	t.Setenv("USERPROFILE", "/inherited-profile")
	t.Setenv("GOCOVERDIR", "/inherited-cov")

	dir := t.TempDir()
	env := isolatedEnv(t, dir)

	got := make(map[string]string, len(env))
	for _, entry := range env {
		key, value, ok := strings.Cut(entry, "=")
		if ok {
			got[key] = value
		}
	}

	if _, ok := got["DIGEST_AUTO_APPROVE"]; ok {
		t.Error("inherited DIGEST_AUTO_APPROVE leaked into isolated env")
	}
	if _, ok := got["DIGEST_CUSTOM"]; ok {
		t.Error("inherited DIGEST_CUSTOM leaked into isolated env")
	}
	wantHome := filepath.Join(dir, ".home")
	if got["HOME"] != wantHome {
		t.Errorf("HOME = %q, want %q", got["HOME"], wantHome)
	}
	if got["USERPROFILE"] != wantHome {
		t.Errorf("USERPROFILE = %q, want %q", got["USERPROFILE"], wantHome)
	}
	if got["GOCOVERDIR"] == "/inherited-cov" {
		t.Error("inherited GOCOVERDIR leaked into isolated env")
	}
	if coverageDir == "" {
		if _, ok := got["GOCOVERDIR"]; ok {
			t.Error("GOCOVERDIR set without explicit coverage dir")
		}
	} else if got["GOCOVERDIR"] != coverageDir {
		t.Errorf("GOCOVERDIR = %q, want %q", got["GOCOVERDIR"], coverageDir)
	}
}

func TestCLIInheritedUserConfigIsolation(t *testing.T) {
	fakeHome := t.TempDir()
	writePolicyAt(t, filepath.Join(fakeHome, ".digest", "policy.yaml"), "version: 1\nrules:\n  - category: read_only\n    action: allow\n")

	t.Setenv("HOME", fakeHome)
	t.Setenv("USERPROFILE", fakeHome)

	res := runCLI(t, t.TempDir(), nil, "echo", "isolated")

	if res.exitCode != 1 {
		t.Fatalf("exit code = %d, want 1; stdout=%q stderr=%q", res.exitCode, res.stdout, res.stderr)
	}
	if res.stdout != "" {
		t.Fatalf("stdout = %q, want empty; inherited HOME policy must not be loaded", res.stdout)
	}
	if !strings.Contains(res.stderr, "no interactive terminal") {
		t.Fatalf("stderr = %q, want non-interactive denial from isolated home", res.stderr)
	}
}

func TestCLIConcurrentInvocationsCorrelated(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(t.TempDir(), "policy.yaml")
	writePolicyAt(t, policyPath, `version: 1
rules:
  - category: read_only
    action: allow
audit:
  enabled: true
  path: ./audit.log
`)
	env := isolatedEnv(t, dir)

	const invocations = 8
	type outcome struct {
		index  int
		stdout string
		err    error
	}
	results := make(chan outcome, invocations)
	for i := 0; i < invocations; i++ {
		go func(i int) {
			cmd := exec.Command(digestBin, "--policy", policyPath, "echo", fmt.Sprintf("concurrent-secret-%d", i))
			cmd.Dir = dir
			cmd.Env = env
			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			err := cmd.Run()
			if err != nil {
				err = fmt.Errorf("stderr=%q: %w", stderr.String(), err)
			}
			results <- outcome{index: i, stdout: stdout.String(), err: err}
		}(i)
	}

	for i := 0; i < invocations; i++ {
		out := <-results
		if out.err != nil {
			t.Fatalf("invocation %d: %v", out.index, out.err)
		}
		want := fmt.Sprintf("concurrent-secret-%d\n", out.index)
		if out.stdout != want {
			t.Fatalf("invocation %d stdout = %q, want %q", out.index, out.stdout, want)
		}
	}

	auditPath := filepath.Join(dir, "audit.log")
	data, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != invocations*2 {
		t.Fatalf("audit lines = %d, want %d", len(lines), invocations*2)
	}
	seen := make(map[string]map[string]int)
	for _, line := range lines {
		var record auditRecord
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("invalid JSONL record %q: %v", line, err)
		}
		if record.InvocationID == "" {
			t.Fatalf("record missing invocation_id: %+v", record)
		}
		switch record.RecordType {
		case "authorization":
			if record.ExitCode != nil {
				t.Fatalf("authorization record unexpectedly has exit_code: %+v", record)
			}
		case "execution":
			if record.ExitCode == nil || *record.ExitCode != 0 {
				t.Fatalf("execution record missing/wrong exit_code: %+v", record)
			}
		default:
			t.Fatalf("unexpected record_type: %+v", record)
		}
		if seen[record.InvocationID] == nil {
			seen[record.InvocationID] = make(map[string]int)
		}
		seen[record.InvocationID][record.RecordType]++
	}
	if len(seen) != invocations {
		t.Fatalf("distinct invocation ids = %d, want %d", len(seen), invocations)
	}
	for id, types := range seen {
		if types["authorization"] != 1 || types["execution"] != 1 {
			t.Fatalf("invocation %s record types = %v, want 1 authorization and 1 execution", id, types)
		}
	}
	if strings.Contains(string(data), "concurrent-secret-") {
		t.Fatalf("audit log leaked concurrent command arguments: %s", data)
	}
}

func TestCLIExecutionAuditFailurePreservesExitCode(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(t.TempDir(), "policy.yaml")
	writePolicyAt(t, policyPath, `version: 1
rules:
  - match: "sh"
    action: allow
audit:
  enabled: true
  path: ./audit.log
`)

	res := runCLI(t, dir, nil, "--policy", policyPath, "sh", "-c", "rm -f audit.log; mkdir audit.log; exit 42")

	if res.exitCode != 42 {
		t.Fatalf("exit code = %d, want 42; stderr=%q", res.exitCode, res.stderr)
	}
	if !strings.Contains(res.stderr, "warning: failed to write audit log") {
		t.Fatalf("stderr = %q, want execution-result audit warning", res.stderr)
	}
	info, err := os.Stat(filepath.Join(dir, "audit.log"))
	if err != nil || !info.IsDir() {
		t.Fatalf("expected audit.log to be replaced by directory; info=%v err=%v", info, err)
	}
}

func TestCLIDiagnosticsDoNotExposeSecretArguments(t *testing.T) {
	const secret = "SYNTHETIC_SECRET_TOKEN_9f3a"

	t.Run("non-interactive denial", func(t *testing.T) {
		dir := t.TempDir()
		policyPath := filepath.Join(t.TempDir(), "policy.yaml")
		writePolicyAt(t, policyPath, `version: 1
rules:
  - match: "echo"
    action: require_approval
audit:
  enabled: true
  path: ./audit.log
`)
		res := runCLI(t, dir, nil, "--policy", policyPath, "echo", secret)
		if res.exitCode != 1 || res.stdout != "" {
			t.Fatalf("exit=%d stdout=%q stderr=%q", res.exitCode, res.stdout, res.stderr)
		}
		if strings.Contains(res.stderr, secret) {
			t.Fatalf("stderr leaked secret argument: %q", res.stderr)
		}
		data, err := os.ReadFile(filepath.Join(dir, "audit.log"))
		if err != nil {
			t.Fatalf("read audit log: %v", err)
		}
		if strings.Contains(string(data), secret) {
			t.Fatalf("audit log leaked secret argument: %s", data)
		}
		records := readAuditRecords(t, filepath.Join(dir, "audit.log"))
		if len(records) != 1 || records[0].Decision != "aborted" || records[0].CommandBase != "echo" || records[0].ArgumentCount != 1 {
			t.Fatalf("unexpected audit record: %+v", records)
		}
	})

	t.Run("exec error", func(t *testing.T) {
		dir := t.TempDir()
		policyPath := filepath.Join(t.TempDir(), "policy.yaml")
		writePolicyAt(t, policyPath, `version: 1
rules:
  - match: "definitely-missing-binary"
    action: allow
audit:
  enabled: true
  path: ./audit.log
`)
		res := runCLI(t, dir, nil, "--policy", policyPath, "definitely-missing-binary", secret)
		if res.exitCode != 1 || res.stdout != "" {
			t.Fatalf("exit=%d stdout=%q stderr=%q", res.exitCode, res.stdout, res.stderr)
		}
		if !strings.Contains(res.stderr, "digest exec error") || strings.Contains(res.stderr, secret) {
			t.Fatalf("stderr = %q, want exec error without secret", res.stderr)
		}
		data, err := os.ReadFile(filepath.Join(dir, "audit.log"))
		if err != nil {
			t.Fatalf("read audit log: %v", err)
		}
		if strings.Contains(string(data), secret) {
			t.Fatalf("audit log leaked secret argument: %s", data)
		}
		records := readAuditRecords(t, filepath.Join(dir, "audit.log"))
		if len(records) != 2 || records[1].RecordType != "execution" || records[1].Decision != "exec_error" || records[1].ExitCode == nil || *records[1].ExitCode != 1 {
			t.Fatalf("unexpected execution audit record: %+v", records)
		}
	})
}

func TestCLIUnsafeDefaultPolicySymlinkRejected(t *testing.T) {
	dir := t.TempDir()
	home := filepath.Join(dir, ".home")
	realPolicy := filepath.Join(t.TempDir(), "real-policy.yaml")
	writePolicyAt(t, realPolicy, "version: 1\nrules:\n  - category: read_only\n    action: allow\n")
	policyDir := filepath.Join(home, ".digest")
	if err := os.MkdirAll(policyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realPolicy, filepath.Join(policyDir, "policy.yaml")); err != nil {
		t.Fatal(err)
	}

	res := runCLI(t, dir, nil, "echo", "should-not-run")

	if res.exitCode != 1 || res.stdout != "" {
		t.Fatalf("exit=%d stdout=%q stderr=%q", res.exitCode, res.stdout, res.stderr)
	}
	if !strings.Contains(res.stderr, "policy error") || !strings.Contains(res.stderr, "must not be a symbolic link") || !strings.Contains(res.stderr, "--policy") {
		t.Fatalf("stderr = %q, want actionable default policy symlink rejection", res.stderr)
	}
}

func TestCLIAuditExistingDirectoryPermissionsUnchanged(t *testing.T) {
	dir := t.TempDir()
	auditDir := filepath.Join(dir, "audit")
	if err := os.Mkdir(auditDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(auditDir, 0o755); err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(t.TempDir(), "policy.yaml")
	writePolicyAt(t, policyPath, `version: 1
rules:
  - category: read_only
    action: allow
audit:
  enabled: true
  path: ./audit/audit.log
`)

	res := runCLI(t, dir, nil, "--policy", policyPath, "echo", "ok")

	if res.exitCode != 0 || res.stdout != "ok\n" {
		t.Fatalf("exit=%d stdout=%q stderr=%q", res.exitCode, res.stdout, res.stderr)
	}
	info, err := os.Stat(auditDir)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o755 {
		t.Fatalf("existing audit dir mode changed to %o, want unchanged 755", info.Mode().Perm())
	}
	auditInfo, err := os.Stat(filepath.Join(auditDir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	if auditInfo.Mode().Perm() != 0o600 {
		t.Fatalf("audit file mode = %o, want 600", auditInfo.Mode().Perm())
	}
}

func TestCLIAuditRejectsWorldWritableDirectory(t *testing.T) {
	dir := t.TempDir()
	auditDir := filepath.Join(dir, "audit")
	if err := os.Mkdir(auditDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(auditDir, 0o777); err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(t.TempDir(), "policy.yaml")
	writePolicyAt(t, policyPath, `version: 1
rules:
  - category: read_only
    action: allow
audit:
  enabled: true
  path: ./audit/audit.log
`)

	res := runCLI(t, dir, nil, "--policy", policyPath, "echo", "should-not-run")

	if res.exitCode != 1 || res.stdout != "" {
		t.Fatalf("exit=%d stdout=%q stderr=%q", res.exitCode, res.stdout, res.stderr)
	}
	if !strings.Contains(res.stderr, "audit write failed") || !strings.Contains(res.stderr, "group/world write permissions (0777)") || !strings.Contains(res.stderr, "chmod 700") {
		t.Fatalf("stderr = %q, want actionable audit directory error", res.stderr)
	}
	info, err := os.Stat(auditDir)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o777 {
		t.Fatalf("existing audit dir mode changed to %o, want unchanged 777", info.Mode().Perm())
	}
	if _, err := os.Stat(filepath.Join(auditDir, "audit.log")); !os.IsNotExist(err) {
		t.Fatalf("audit file created in rejected directory; stat err=%v", err)
	}
}

func TestCLISubprocessUsesRaceDetector(t *testing.T) {
	if !raceEnabled {
		t.Skip("test binary was not built with -race")
	}

	out, err := exec.Command("go", "version", "-m", digestBin).CombinedOutput()
	if err != nil {
		t.Fatalf("go version -m: %v: %s", err, out)
	}
	if !strings.Contains(string(out), "-race=true") {
		t.Fatalf("digest subprocess binary is not race-instrumented:\n%s", out)
	}
}
