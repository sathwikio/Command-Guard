//go:build darwin || linux

package main_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCLIInteractiveDefaultAbort(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(t.TempDir(), "policy.yaml")
	writePolicyAt(t, policyPath, "version: 1\nrules:\n  - match: \"touch\"\n    action: require_approval\n")

	session := startInteractiveCLI(t, dir, nil, "--policy", policyPath, "touch", "abort-marker")
	session.waitFor("Abort", 5*time.Second)
	time.Sleep(100 * time.Millisecond)
	session.send("\r")

	exitCode, output := session.wait(5 * time.Second)
	if exitCode != 1 {
		t.Fatalf("exit code = %d, want 1; output:\n%s", exitCode, output)
	}
	if _, err := os.Stat(filepath.Join(dir, "abort-marker")); !os.IsNotExist(err) {
		t.Fatalf("default Enter approved command; marker stat err=%v", err)
	}
	if !strings.Contains(output, "digest: aborted") {
		t.Fatalf("output missing abort message:\n%s", output)
	}
}

func TestCLIInteractiveApproval(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(t.TempDir(), "policy.yaml")
	writePolicyAt(t, policyPath, "version: 1\nrules:\n  - match: \"touch\"\n    action: require_approval\n")

	session := startInteractiveCLI(t, dir, nil, "--policy", policyPath, "touch", "approve-marker")
	session.waitFor("Abort", 5*time.Second)
	time.Sleep(100 * time.Millisecond)
	session.send("h")
	time.Sleep(100 * time.Millisecond)
	session.send("\r")

	exitCode, output := session.wait(5 * time.Second)
	if exitCode != 0 {
		t.Fatalf("exit code = %d, want 0; output:\n%s", exitCode, output)
	}
	if _, err := os.Stat(filepath.Join(dir, "approve-marker")); err != nil {
		t.Fatalf("approved command did not execute: %v", err)
	}
	if !strings.Contains(output, "digest: executing command") {
		t.Fatalf("output missing execution status:\n%s", output)
	}
}

func TestCLIInteractiveReasonRequired(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(t.TempDir(), "policy.yaml")
	writePolicyAt(t, policyPath, `version: 1
rules:
  - match: "touch"
    action: require_approval
    reason_required: true
audit:
  enabled: true
  path: ./audit.log
`)

	session := startInteractiveCLI(t, dir, nil, "--policy", policyPath, "touch", "reason-marker")
	session.waitFor("Abort", 5*time.Second)
	time.Sleep(100 * time.Millisecond)
	session.send("h")
	time.Sleep(100 * time.Millisecond)
	session.send("\r")
	session.waitFor("Reason required:", 5*time.Second)
	session.send("approved for test cleanup\n")

	exitCode, output := session.wait(5 * time.Second)
	if exitCode != 0 {
		t.Fatalf("exit code = %d, want 0; output:\n%s", exitCode, output)
	}
	if _, err := os.Stat(filepath.Join(dir, "reason-marker")); err != nil {
		t.Fatalf("reason-approved command did not execute: %v", err)
	}
	records := readAuditRecords(t, filepath.Join(dir, "audit.log"))
	if len(records) != 2 {
		t.Fatalf("audit records = %d, want 2", len(records))
	}
	if records[0].RecordType != "authorization" || records[0].Decision != "approved" || records[0].Reason != "approved for test cleanup" {
		t.Fatalf("unexpected authorization record: %+v", records[0])
	}
	if records[1].RecordType != "execution" || records[1].Decision != "executed" {
		t.Fatalf("unexpected execution record: %+v", records[1])
	}
}

func TestCLIInteractiveEmptyReasonAborts(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(t.TempDir(), "policy.yaml")
	writePolicyAt(t, policyPath, `version: 1
rules:
  - match: "touch"
    action: require_approval
    reason_required: true
`)

	session := startInteractiveCLI(t, dir, nil, "--policy", policyPath, "touch", "empty-reason-marker")
	session.waitFor("Abort", 5*time.Second)
	time.Sleep(100 * time.Millisecond)
	session.send("h")
	time.Sleep(100 * time.Millisecond)
	session.send("\r")
	session.waitFor("Reason required:", 5*time.Second)
	session.send("\n")

	exitCode, output := session.wait(5 * time.Second)
	if exitCode != 1 {
		t.Fatalf("exit code = %d, want 1; output:\n%s", exitCode, output)
	}
	if _, err := os.Stat(filepath.Join(dir, "empty-reason-marker")); !os.IsNotExist(err) {
		t.Fatalf("command executed with empty reason; stat err=%v", err)
	}
	if !strings.Contains(output, "non-empty approval reason is required") {
		t.Fatalf("output missing reason-required message:\n%s", output)
	}
}
