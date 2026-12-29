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

func writePolicy(t *testing.T, dir, content string) {
	t.Helper()
	path := filepath.Join(dir, "digest.policy.yaml")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write policy: %v", err)
	}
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
	if !strings.Contains(res.stderr, "Usage: digest <command> [args...]") {
		t.Fatalf("stderr = %q, want usage message", res.stderr)
	}
}

func TestCLISuccessfulExecutionAndStatusRedaction(t *testing.T) {
	dir := t.TempDir()
	res := runCLI(t, dir, []string{"DIGEST_AUTO_APPROVE=1"}, "echo", "visible-output")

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
	res := runCLI(t, dir, []string{"DIGEST_AUTO_APPROVE=1"}, "sh", "-c", "exit 42")

	if res.exitCode != 42 {
		t.Fatalf("exit code = %d, want 42; stderr=%q", res.exitCode, res.stderr)
	}
}

func TestCLIStdoutStderrSeparation(t *testing.T) {
	dir := t.TempDir()
	res := runCLI(t, dir, []string{"DIGEST_AUTO_APPROVE=1"}, "sh", "-c", "echo stdout-only; echo stderr-only >&2")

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
	writePolicy(t, dir, `version: 1
rules:
  - category: read_only
    action: allow
`)

	res := runCLI(t, dir, nil, "echo", "allowed")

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

func TestCLIPolicyBlockDoesNotExecute(t *testing.T) {
	dir := t.TempDir()
	writePolicy(t, dir, `version: 1
rules:
  - match: "touch"
    action: block
`)

	res := runCLI(t, dir, nil, "touch", "blocked-marker")

	if res.exitCode != 1 {
		t.Fatalf("exit code = %d, want 1; stderr=%q", res.exitCode, res.stderr)
	}
	if !strings.Contains(res.stderr, "blocked by policy") {
		t.Fatalf("stderr = %q, want policy block message", res.stderr)
	}
	if res.stdout != "" {
		t.Fatalf("stdout = %q, want empty", res.stdout)
	}
	if _, err := os.Stat(filepath.Join(dir, "blocked-marker")); !os.IsNotExist(err) {
		t.Fatalf("blocked command created marker file; stat err = %v", err)
	}
}

func TestCLIMalformedPolicyFallsBackToApproval(t *testing.T) {
	dir := t.TempDir()
	writePolicy(t, dir, `version: 1
rules:
  - match: "echo"
    action: not-a-valid-action
`)

	res := runCLI(t, dir, []string{"DIGEST_AUTO_APPROVE=1"}, "echo", "fallback")

	if res.exitCode != 0 {
		t.Fatalf("exit code = %d, want 0; stderr=%q", res.exitCode, res.stderr)
	}
	if res.stdout != "fallback\n" {
		t.Fatalf("stdout = %q, want %q", res.stdout, "fallback\n")
	}
	if !strings.Contains(res.stderr, "warning: failed to load policy") {
		t.Fatalf("stderr = %q, want policy load warning", res.stderr)
	}
	if !strings.Contains(res.stderr, "invalid action") {
		t.Fatalf("stderr = %q, want invalid action detail", res.stderr)
	}
	if !strings.Contains(res.stderr, "digest: executing command") {
		t.Fatalf("stderr = %q, want execution status message after approval fallback", res.stderr)
	}
}

func TestCLIAuditRecordCreation(t *testing.T) {
	dir := t.TempDir()
	writePolicy(t, dir, `version: 1
rules:
  - category: read_only
    action: allow
audit:
  enabled: true
  path: ./audit.log
`)

	res := runCLI(t, dir, nil, "echo", "audited")

	if res.exitCode != 0 {
		t.Fatalf("exit code = %d, want 0; stderr=%q", res.exitCode, res.stderr)
	}
	if res.stdout != "audited\n" {
		t.Fatalf("stdout = %q, want %q", res.stdout, "audited\n")
	}

	data, err := os.ReadFile(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}

	line := strings.TrimSpace(string(data))
	if line == "" {
		t.Fatal("audit log is empty")
	}

	var record struct {
		Timestamp    string `json:"timestamp"`
		Command      string `json:"command"`
		Risk         string `json:"risk"`
		Category     string `json:"category"`
		PolicyAction string `json:"policy_action"`
		Decision     string `json:"decision"`
	}
	if err := json.Unmarshal([]byte(line), &record); err != nil {
		t.Fatalf("decode audit record %q: %v", line, err)
	}

	if record.Timestamp == "" {
		t.Error("audit timestamp is empty")
	}
	if record.Command != "echo audited" {
		t.Errorf("audit command = %q, want %q", record.Command, "echo audited")
	}
	if record.Risk != "LOW" {
		t.Errorf("audit risk = %q, want LOW", record.Risk)
	}
	if record.Category != "read_only" {
		t.Errorf("audit category = %q, want read_only", record.Category)
	}
	if record.PolicyAction != "allow" {
		t.Errorf("audit policy_action = %q, want allow", record.PolicyAction)
	}
	if record.Decision != "auto_allowed" {
		t.Errorf("audit decision = %q, want auto_allowed", record.Decision)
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
	policyDir := filepath.Join(fakeHome, ".digest")
	if err := os.MkdirAll(policyDir, 0o700); err != nil {
		t.Fatalf("create fake user policy dir: %v", err)
	}
	policy := []byte("version: 1\nrules:\n  - match: \"echo\"\n    action: block\n")
	if err := os.WriteFile(filepath.Join(policyDir, "policy.yaml"), policy, 0o644); err != nil {
		t.Fatalf("write fake user policy: %v", err)
	}

	t.Setenv("HOME", fakeHome)
	t.Setenv("USERPROFILE", fakeHome)

	res := runCLI(t, t.TempDir(), []string{"DIGEST_AUTO_APPROVE=1"}, "echo", "isolated")

	if res.exitCode != 0 {
		t.Fatalf("exit code = %d, want 0; stderr=%q", res.exitCode, res.stderr)
	}
	if res.stdout != "isolated\n" {
		t.Fatalf("stdout = %q, want %q", res.stdout, "isolated\n")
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
