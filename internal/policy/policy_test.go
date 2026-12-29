package policy_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/youwantitdarker28/Command-Guard/internal/analyzer"
	"github.com/youwantitdarker28/Command-Guard/internal/policy"
)

func writeFile(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("chmod %s: %v", path, err)
	}
}

func TestParseValidPolicy(t *testing.T) {
	cfg, err := policy.Parse([]byte(`version: 1
mode: personal
rules:
  - match: "rm -rf"
    action: require_approval
    reason_required: true
  - category: read_only
    action: allow
audit:
  enabled: true
  path: ~/.digest/audit.log
  include_command: false
`))
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if cfg.Version != 1 || cfg.Mode != "personal" || len(cfg.Rules) != 2 {
		t.Fatalf("unexpected config: %+v", cfg)
	}
	if !cfg.Rules[0].ReasonRequired {
		t.Fatal("expected reason_required true")
	}
	if !cfg.Audit.Enabled || cfg.Audit.Path != "~/.digest/audit.log" || cfg.Audit.IncludeCommand {
		t.Fatalf("unexpected audit config: %+v", cfg.Audit)
	}
}

func TestParseStrictValidation(t *testing.T) {
	tests := []struct {
		name    string
		content string
		wantErr string
	}{
		{
			name:    "missing version",
			content: "rules:\n  - category: read_only\n    action: allow\n",
			wantErr: "missing required version",
		},
		{
			name:    "unsupported version",
			content: "version: 2\n",
			wantErr: "unsupported policy version",
		},
		{
			name:    "duplicate top-level key",
			content: "version: 1\nversion: 1\n",
			wantErr: "duplicate top-level key",
		},
		{
			name:    "duplicate rules section",
			content: "version: 1\nrules:\n  - category: read_only\n    action: allow\nrules:\n  - category: network\n    action: block\n",
			wantErr: "duplicate top-level key",
		},
		{
			name:    "duplicate rule attribute",
			content: "version: 1\nrules:\n  - match: echo\n    match: printf\n    action: allow\n",
			wantErr: "duplicate rule attribute",
		},
		{
			name:    "unknown top-level key",
			content: "version: 1\nunknown: value\n",
			wantErr: "unknown top-level key",
		},
		{
			name:    "unknown rule attribute",
			content: "version: 1\nrules:\n  - match: echo\n    action: allow\n    bogus: value\n",
			wantErr: "unknown rule attribute",
		},
		{
			name:    "unknown audit key",
			content: "version: 1\naudit:\n  enabled: true\n  bogus: value\n",
			wantErr: "unknown audit key",
		},
		{
			name:    "invalid action",
			content: "version: 1\nrules:\n  - match: echo\n    action: bogus\n",
			wantErr: "invalid action",
		},
		{
			name:    "invalid bool",
			content: "version: 1\naudit:\n  enabled: maybe\n",
			wantErr: "invalid boolean",
		},
		{
			name:    "reason required on allow",
			content: "version: 1\nrules:\n  - match: echo\n    action: allow\n    reason_required: true\n",
			wantErr: "reason_required is only valid",
		},
		{
			name:    "reason required on block",
			content: "version: 1\nrules:\n  - match: echo\n    action: block\n    reason_required: true\n",
			wantErr: "reason_required is only valid",
		},
		{
			name:    "both match and category",
			content: "version: 1\nrules:\n  - match: echo\n    category: read_only\n    action: allow\n",
			wantErr: "must not define both match and category",
		},
		{
			name:    "missing selector",
			content: "version: 1\nrules:\n  - action: allow\n",
			wantErr: "must define match or category",
		},
		{
			name:    "invalid category",
			content: "version: 1\nrules:\n  - category: made_up\n    action: allow\n",
			wantErr: "invalid category",
		},
		{
			name:    "unsupported mode",
			content: "version: 1\nmode: shared\n",
			wantErr: "unsupported mode",
		},
		{
			name:    "rule attribute without rule",
			content: "version: 1\nrules:\n  action: allow\n",
			wantErr: "rule attribute without rule",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := policy.Parse([]byte(tt.content))
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestLoadPrecedenceAndValidation(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	homePolicy := filepath.Join(home, ".digest", "policy.yaml")
	writeFile(t, homePolicy, "version: 1\nrules:\n  - category: read_only\n    action: allow\n", 0o644)

	cfg, source, err := policy.Load("")
	if err != nil || cfg == nil || source != homePolicy {
		t.Fatalf("default load: cfg=%v source=%q err=%v", cfg, source, err)
	}
	if cfg.Rules[0].Action != policy.ActionAllow {
		t.Fatalf("default action = %s", cfg.Rules[0].Action)
	}

	explicit := filepath.Join(t.TempDir(), "explicit.yaml")
	writeFile(t, explicit, "version: 1\nrules:\n  - category: read_only\n    action: block\n", 0o644)
	cfg, source, err = policy.Load(explicit)
	if err != nil || cfg == nil || source != explicit || cfg.Rules[0].Action != policy.ActionBlock {
		t.Fatalf("explicit load: cfg=%+v source=%q err=%v", cfg, source, err)
	}

	if _, _, err := policy.Load(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Fatal("expected missing explicit policy error")
	}

	writeFile(t, explicit, "version: 1\nrules:\n  - category: read_only\n    action: allow\n", 0o666)
	if _, _, err := policy.Load(explicit); err == nil || !strings.Contains(err.Error(), "group- or world-writable") {
		t.Fatalf("expected unsafe permissions error, got %v", err)
	}

	if _, _, err := policy.Load(t.TempDir()); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("expected regular-file error, got %v", err)
	}

	writeFile(t, homePolicy, "version: 1\nrules:\n  - match: echo\n    action: bogus\n", 0o644)
	if _, _, err := policy.Load(""); err == nil || !strings.Contains(err.Error(), "invalid action") {
		t.Fatalf("expected invalid home policy error, got %v", err)
	}
}

func TestLoadNoPolicyWhenHomeMissing(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	cfg, source, err := policy.Load("")
	if err != nil || cfg != nil || source != "" {
		t.Fatalf("cfg=%v source=%q err=%v, want no policy", cfg, source, err)
	}
}

func TestFirstMatchWinsAndRequiresReason(t *testing.T) {
	cfg, err := policy.Parse([]byte(`version: 1
rules:
  - category: read_only
    action: warn
    reason_required: true
  - category: read_only
    action: block
`))
	if err != nil {
		t.Fatal(err)
	}
	eval := policy.Evaluate(cfg, analyzer.Analyze([]string{"ls", "-la"}))
	if eval.Action != policy.ActionWarn {
		t.Fatalf("action = %s, want warn", eval.Action)
	}
	if !eval.RequiresReason() {
		t.Fatal("expected RequiresReason true")
	}

	blocked := policy.Evaluate(cfg, analyzer.Analyze([]string{"git", "push", "--force"}))
	if blocked.Action != policy.ActionWarn || blocked.RequiresReason() {
		t.Fatalf("default eval = %+v", blocked)
	}
}

func TestNoPolicyDefaultsToWarn(t *testing.T) {
	eval := policy.Evaluate(nil, analyzer.Analyze([]string{"ls"}))
	if eval.Action != policy.ActionWarn || eval.RequiresReason() {
		t.Fatalf("eval = %+v", eval)
	}
}

func TestAuditDefaultRedactionAndExplicitCommand(t *testing.T) {
	dir := t.TempDir()
	auditPath := filepath.Join(dir, "audit.log")
	cfg := &policy.Config{Audit: policy.Audit{Enabled: true, Path: auditPath}}

	secret := "SUPER_SECRET_TOKEN_123"
	err := policy.AppendAudit(cfg, policy.Record{
		RecordType:    "authorization",
		CommandBase:   "curl",
		ArgumentCount: 2,
		Command:       "curl -H Authorization:" + secret,
		Risk:          "MEDIUM",
		Category:      "network",
		PolicyAction:  policy.ActionAllow,
		Decision:      "auto_allowed",
	})
	if err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), secret) {
		t.Fatalf("audit log leaked secret: %s", data)
	}
	var record map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(data))), &record); err != nil {
		t.Fatal(err)
	}
	if _, ok := record["command"]; ok {
		t.Fatalf("default audit record includes command field: %s", data)
	}
	if record["command_base"] != "curl" || record["argument_count"] != float64(2) || record["record_type"] != "authorization" {
		t.Fatalf("unexpected audit record: %v", record)
	}

	cfg.Audit.IncludeCommand = true
	err = policy.AppendAudit(cfg, policy.Record{
		RecordType:    "execution",
		CommandBase:   "echo",
		ArgumentCount: 1,
		Command:       "echo explicit-command",
		Risk:          "LOW",
		Category:      "read_only",
		PolicyAction:  policy.ActionAllow,
		Decision:      "executed",
	})
	if err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(auditPath)
	if !strings.Contains(string(data), `"command":"echo explicit-command"`) {
		t.Fatalf("explicit command missing from audit log: %s", data)
	}
}

func TestAuditPermissions(t *testing.T) {
	dir := t.TempDir()
	newDir := filepath.Join(dir, "private")
	auditPath := filepath.Join(newDir, "audit.log")
	cfg := &policy.Config{Audit: policy.Audit{Enabled: true, Path: auditPath}}

	if err := policy.AppendAudit(cfg, policy.Record{RecordType: "authorization", CommandBase: "echo", Decision: "auto_allowed"}); err != nil {
		t.Fatal(err)
	}
	dirInfo, err := os.Stat(newDir)
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("new audit dir mode = %o, want 700", dirInfo.Mode().Perm())
	}
	fileInfo, err := os.Stat(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if fileInfo.Mode().Perm() != 0o600 {
		t.Fatalf("new audit file mode = %o, want 600", fileInfo.Mode().Perm())
	}

	privateDir := filepath.Join(dir, "existing-private")
	if err := os.Mkdir(privateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(privateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	privatePath := filepath.Join(privateDir, "audit.log")
	if err := os.WriteFile(privatePath, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(privatePath, 0o644); err != nil {
		t.Fatal(err)
	}
	cfg.Audit.Path = privatePath
	if err := policy.AppendAudit(cfg, policy.Record{RecordType: "authorization", CommandBase: "echo", Decision: "auto_allowed"}); err != nil {
		t.Fatal(err)
	}
	dirInfo, _ = os.Stat(privateDir)
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("existing private audit dir mode = %o, want unchanged 700", dirInfo.Mode().Perm())
	}
	fileInfo, _ = os.Stat(privatePath)
	if fileInfo.Mode().Perm() != 0o600 {
		t.Fatalf("existing audit file mode = %o, want tightened 600", fileInfo.Mode().Perm())
	}

	existingDir := filepath.Join(dir, "existing-open")
	if err := os.Mkdir(existingDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(existingDir, 0o755); err != nil {
		t.Fatal(err)
	}
	existingPath := filepath.Join(existingDir, "audit.log")
	if err := os.WriteFile(existingPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(existingPath, 0o644); err != nil {
		t.Fatal(err)
	}
	cfg.Audit.Path = existingPath
	if err := policy.AppendAudit(cfg, policy.Record{RecordType: "authorization", CommandBase: "echo", Decision: "auto_allowed"}); err != nil {
		t.Fatalf("existing non-writable directory should be accepted unchanged: %v", err)
	}
	dirInfo, _ = os.Stat(existingDir)
	if dirInfo.Mode().Perm() != 0o755 {
		t.Fatalf("existing audit dir mode changed to %o, want unchanged 755", dirInfo.Mode().Perm())
	}
	fileInfo, _ = os.Stat(existingPath)
	if fileInfo.Mode().Perm() != 0o600 {
		t.Fatalf("existing audit file mode = %o, want tightened 600", fileInfo.Mode().Perm())
	}
}

func TestAuditRejectsUnsafePaths(t *testing.T) {
	t.Run("symlink target", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "target.log")
		if err := os.WriteFile(target, []byte("untouched\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		auditPath := filepath.Join(dir, "audit.log")
		if err := os.Symlink(target, auditPath); err != nil {
			t.Fatal(err)
		}
		cfg := &policy.Config{Audit: policy.Audit{Enabled: true, Path: auditPath}}
		err := policy.AppendAudit(cfg, policy.Record{RecordType: "authorization", CommandBase: "echo", Decision: "auto_allowed"})
		if err == nil || !strings.Contains(err.Error(), "symbolic link") {
			t.Fatalf("expected symlink error, got %v", err)
		}
		data, _ := os.ReadFile(target)
		if string(data) != "untouched\n" {
			t.Fatalf("symlink target modified: %q", data)
		}
	})

	t.Run("hard link", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "target.log")
		if err := os.WriteFile(target, []byte("untouched\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		auditPath := filepath.Join(dir, "audit.log")
		if err := os.Link(target, auditPath); err != nil {
			t.Skipf("hard links not supported: %v", err)
		}
		cfg := &policy.Config{Audit: policy.Audit{Enabled: true, Path: auditPath}}
		err := policy.AppendAudit(cfg, policy.Record{RecordType: "authorization", CommandBase: "echo", Decision: "auto_allowed"})
		if err == nil || !strings.Contains(err.Error(), "hard links") {
			t.Fatalf("expected hard-link error, got %v", err)
		}
		data, _ := os.ReadFile(target)
		if string(data) != "untouched\n" {
			t.Fatalf("hard-link target modified: %q", data)
		}
	})

	t.Run("directory target", func(t *testing.T) {
		dir := t.TempDir()
		auditPath := filepath.Join(dir, "audit.log")
		if err := os.Mkdir(auditPath, 0o700); err != nil {
			t.Fatal(err)
		}
		cfg := &policy.Config{Audit: policy.Audit{Enabled: true, Path: auditPath}}
		err := policy.AppendAudit(cfg, policy.Record{RecordType: "authorization", CommandBase: "echo", Decision: "auto_allowed"})
		if err == nil || !strings.Contains(err.Error(), "regular file") {
			t.Fatalf("expected regular-file error, got %v", err)
		}
	})

	t.Run("symlink directory", func(t *testing.T) {
		dir := t.TempDir()
		realDir := filepath.Join(dir, "real")
		if err := os.Mkdir(realDir, 0o700); err != nil {
			t.Fatal(err)
		}
		linkDir := filepath.Join(dir, "link")
		if err := os.Symlink(realDir, linkDir); err != nil {
			t.Fatal(err)
		}
		cfg := &policy.Config{Audit: policy.Audit{Enabled: true, Path: filepath.Join(linkDir, "audit.log")}}
		err := policy.AppendAudit(cfg, policy.Record{RecordType: "authorization", CommandBase: "echo", Decision: "auto_allowed"})
		if err == nil || !strings.Contains(err.Error(), "symbolic link") {
			t.Fatalf("expected symlink directory error, got %v", err)
		}
	})

	t.Run("group writable directory", func(t *testing.T) {
		dir := t.TempDir()
		shared := filepath.Join(dir, "shared")
		if err := os.Mkdir(shared, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(shared, 0o777); err != nil {
			t.Fatal(err)
		}
		cfg := &policy.Config{Audit: policy.Audit{Enabled: true, Path: filepath.Join(shared, "audit.log")}}
		err := policy.AppendAudit(cfg, policy.Record{RecordType: "authorization", CommandBase: "echo", Decision: "auto_allowed"})
		if err == nil || !strings.Contains(err.Error(), "group/world write permissions (0777)") || !strings.Contains(err.Error(), "chmod 700") {
			t.Fatalf("expected actionable directory permission error, got %v", err)
		}
		info, statErr := os.Stat(shared)
		if statErr != nil {
			t.Fatal(statErr)
		}
		if info.Mode().Perm() != 0o777 {
			t.Fatalf("shared dir mode changed to %o, want unchanged 777", info.Mode().Perm())
		}
	})
}

func TestPolicySymlinkBehavior(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	realPolicy := filepath.Join(t.TempDir(), "real-policy.yaml")
	writeFile(t, realPolicy, "version: 1\nrules:\n  - category: read_only\n    action: allow\n", 0o644)

	explicitLink := filepath.Join(t.TempDir(), "explicit-link.yaml")
	if err := os.Symlink(realPolicy, explicitLink); err != nil {
		t.Fatal(err)
	}
	cfg, source, err := policy.Load(explicitLink)
	if err != nil || cfg == nil || source != explicitLink {
		t.Fatalf("explicit symlink should be intentionally supported: cfg=%v source=%q err=%v", cfg, source, err)
	}

	policyDir := filepath.Join(home, ".digest")
	if err := os.MkdirAll(policyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	defaultLink := filepath.Join(policyDir, "policy.yaml")
	if err := os.Symlink(realPolicy, defaultLink); err != nil {
		t.Fatal(err)
	}
	if _, _, err := policy.Load(""); err == nil || !strings.Contains(err.Error(), "must not be a symbolic link") || !strings.Contains(err.Error(), "--policy") {
		t.Fatalf("expected default policy symlink rejection, got %v", err)
	}
	if err := os.Remove(defaultLink); err != nil {
		t.Fatal(err)
	}

	realDir := filepath.Join(t.TempDir(), "real-digest-dir")
	writeFile(t, filepath.Join(realDir, "policy.yaml"), "version: 1\nrules:\n  - category: read_only\n    action: allow\n", 0o644)
	if err := os.RemoveAll(policyDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realDir, policyDir); err != nil {
		t.Fatal(err)
	}
	if _, _, err := policy.Load(""); err == nil || !strings.Contains(err.Error(), "policy directory") || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("expected default policy directory symlink rejection, got %v", err)
	}
	if err := os.Remove(policyDir); err != nil {
		t.Fatal(err)
	}

	if err := os.MkdirAll(policyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(policyDir, 0o777); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(policyDir, "policy.yaml"), "version: 1\nrules:\n  - category: read_only\n    action: allow\n", 0o644)
	if _, _, err := policy.Load(""); err == nil || !strings.Contains(err.Error(), "group- or world-writable") {
		t.Fatalf("expected unsafe default policy directory rejection, got %v", err)
	}
}

func TestAuditDisabledIsNoop(t *testing.T) {
	cfg := &policy.Config{Audit: policy.Audit{Enabled: false, Path: filepath.Join(t.TempDir(), "audit.log")}}
	if err := policy.AppendAudit(cfg, policy.Record{RecordType: "authorization"}); err != nil {
		t.Fatalf("disabled audit returned error: %v", err)
	}
	if err := policy.AppendAudit(nil, policy.Record{RecordType: "authorization"}); err != nil {
		t.Fatalf("nil config returned error: %v", err)
	}
}
