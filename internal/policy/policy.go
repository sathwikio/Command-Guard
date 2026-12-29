package policy

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/youwantitdarker28/Command-Guard/internal/analyzer"
)

type Action string

const (
	ActionAllow           Action = "allow"
	ActionWarn            Action = "warn"
	ActionRequireApproval Action = "require_approval"
	ActionBlock           Action = "block"
)

type Config struct {
	Version int
	Mode    string
	Rules   []Rule
	Audit   Audit
}

type Rule struct {
	Match, Category string
	Action          Action
	ReasonRequired  bool
}

type Audit struct {
	Enabled        bool
	Path           string
	IncludeCommand bool
}

type Evaluation struct {
	Category string
	Action   Action
	Matched  *Rule
}

func (e Evaluation) RequiresReason() bool {
	return e.Matched != nil && e.Matched.ReasonRequired
}

type Record struct {
	Timestamp     string `json:"timestamp"`
	InvocationID  string `json:"invocation_id"`
	RecordType    string `json:"record_type"`
	CommandBase   string `json:"command_base"`
	ArgumentCount int    `json:"argument_count"`
	Command       string `json:"command,omitempty"`
	Reason        string `json:"reason,omitempty"`
	Risk          string `json:"risk"`
	Category      string `json:"category"`
	PolicyAction  Action `json:"policy_action"`
	Decision      string `json:"decision"`
	ExitCode      *int   `json:"exit_code,omitempty"`
}

var validCategories = map[string]bool{
	"read_only":            true,
	"package_install":      true,
	"destructive":          true,
	"privilege_escalation": true,
	"git_history_rewrite":  true,
	"network":              true,
	"unknown":              true,
}

// Load loads an explicitly trusted policy path when explicitPath is non-empty.
// Otherwise it loads only the user policy at ~/.digest/policy.yaml. The current
// working directory is never searched implicitly.
func Load(explicitPath string) (*Config, string, error) {
	if explicitPath != "" {
		cfg, source, err := loadFile(explicitPath, true)
		if err != nil {
			return nil, "", err
		}
		return cfg, source, nil
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return nil, "", nil
	}
	path := filepath.Join(home, ".digest", "policy.yaml")
	cfg, source, err := loadFile(path, false)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, "", nil
		}
		return nil, "", err
	}
	return cfg, source, nil
}

func loadFile(path string, explicit bool) (*Config, string, error) {
	expanded := expandPath(path)
	if expanded == "" {
		return nil, "", fmt.Errorf("policy path is empty")
	}

	var info os.FileInfo
	var err error
	if explicit {
		// Explicit --policy paths intentionally follow symbolic links, then
		// validate the resolved target.
		info, err = os.Stat(expanded)
		if err != nil {
			return nil, "", fmt.Errorf("read policy %s: %w", expanded, err)
		}
	} else {
		info, err = os.Lstat(expanded)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, "", os.ErrNotExist
			}
			return nil, "", fmt.Errorf("inspect policy %s: %w", expanded, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, "", fmt.Errorf("default policy path %s must not be a symbolic link; pass --policy to explicitly trust a symlinked policy file", expanded)
		}

		parent := filepath.Dir(expanded)
		parentInfo, err := os.Lstat(parent)
		if err != nil {
			return nil, "", fmt.Errorf("inspect policy directory %s: %w", parent, err)
		}
		if parentInfo.Mode()&os.ModeSymlink != 0 {
			return nil, "", fmt.Errorf("default policy directory %s must not be a symbolic link; pass --policy to explicitly trust a policy path", parent)
		}
		if !parentInfo.IsDir() {
			return nil, "", fmt.Errorf("policy directory %s is not a directory", parent)
		}
		if parentInfo.Mode().Perm()&0o022 != 0 {
			return nil, "", fmt.Errorf("policy directory %s must not be group- or world-writable", parent)
		}
		if uid, ok := fileOwnerUID(parentInfo); ok {
			if current, ok := currentUID(); ok && uid != current {
				return nil, "", fmt.Errorf("policy directory %s is not owned by the current user", parent)
			}
		}
	}

	if !info.Mode().IsRegular() {
		return nil, "", fmt.Errorf("policy %s must be a regular file", expanded)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return nil, "", fmt.Errorf("policy %s must not be group- or world-writable", expanded)
	}
	if uid, ok := fileOwnerUID(info); ok {
		if current, ok := currentUID(); ok && uid != current {
			return nil, "", fmt.Errorf("policy %s is not owned by the current user", expanded)
		}
	}

	b, err := os.ReadFile(expanded)
	if err != nil {
		return nil, "", fmt.Errorf("read policy %s: %w", expanded, err)
	}
	cfg, err := Parse(b)
	if err != nil {
		return nil, "", fmt.Errorf("parse policy %s: %w", expanded, err)
	}
	return cfg, expanded, nil
}

func Parse(content []byte) (*Config, error) {
	cfg := &Config{}
	scanner := bufio.NewScanner(bytes.NewReader(content))
	section := "top"
	seenTop := map[string]bool{}
	seenAudit := map[string]bool{}
	seenRule := map[string]bool{}
	var cur *Rule

	flushRule := func() error {
		if cur == nil {
			return nil
		}
		if err := validateRule(len(cfg.Rules), cur); err != nil {
			return err
		}
		cfg.Rules = append(cfg.Rules, *cur)
		cur = nil
		seenRule = map[string]bool{}
		return nil
	}

	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		if line == "rules:" {
			if seenTop["rules"] {
				return nil, fmt.Errorf("line %d: duplicate top-level key %q", lineNo, "rules")
			}
			if err := flushRule(); err != nil {
				return nil, err
			}
			seenTop["rules"] = true
			section = "rules"
			continue
		}
		if line == "audit:" {
			if seenTop["audit"] {
				return nil, fmt.Errorf("line %d: duplicate top-level key %q", lineNo, "audit")
			}
			if err := flushRule(); err != nil {
				return nil, err
			}
			seenTop["audit"] = true
			section = "audit"
			continue
		}

		if section == "rules" {
			if strings.HasPrefix(line, "-") {
				if err := flushRule(); err != nil {
					return nil, err
				}
				cur = &Rule{}
				line = strings.TrimSpace(strings.TrimPrefix(line, "-"))
				if line == "" {
					continue
				}
			}
			if cur == nil {
				return nil, fmt.Errorf("line %d: rule attribute without rule", lineNo)
			}
			if err := applyRuleKV(cur, seenRule, line, lineNo); err != nil {
				return nil, err
			}
			continue
		}

		k, v, ok := kv(line)
		if !ok {
			return nil, fmt.Errorf("line %d: expected key: value", lineNo)
		}

		if section == "audit" {
			if seenAudit[k] {
				return nil, fmt.Errorf("line %d: duplicate audit key %q", lineNo, k)
			}
			seenAudit[k] = true
			switch k {
			case "enabled":
				b, err := parseBool(v)
				if err != nil {
					return nil, fmt.Errorf("line %d: audit.enabled: %w", lineNo, err)
				}
				cfg.Audit.Enabled = b
			case "path":
				if v == "" {
					return nil, fmt.Errorf("line %d: audit.path must not be empty", lineNo)
				}
				cfg.Audit.Path = v
			case "include_command":
				b, err := parseBool(v)
				if err != nil {
					return nil, fmt.Errorf("line %d: audit.include_command: %w", lineNo, err)
				}
				cfg.Audit.IncludeCommand = b
			default:
				return nil, fmt.Errorf("line %d: unknown audit key %q", lineNo, k)
			}
			continue
		}

		if seenTop[k] {
			return nil, fmt.Errorf("line %d: duplicate top-level key %q", lineNo, k)
		}
		seenTop[k] = true
		switch k {
		case "version":
			n, err := strconv.Atoi(v)
			if err != nil {
				return nil, fmt.Errorf("line %d: invalid version %q", lineNo, v)
			}
			cfg.Version = n
		case "mode":
			if v == "" {
				return nil, fmt.Errorf("line %d: mode must not be empty", lineNo)
			}
			cfg.Mode = v
		default:
			return nil, fmt.Errorf("line %d: unknown top-level key %q", lineNo, k)
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if err := flushRule(); err != nil {
		return nil, err
	}
	if cfg.Version != 1 {
		if cfg.Version == 0 {
			return nil, fmt.Errorf("missing required version: 1")
		}
		return nil, fmt.Errorf("unsupported policy version %d", cfg.Version)
	}
	if cfg.Mode != "" && cfg.Mode != "personal" {
		return nil, fmt.Errorf("unsupported mode %q", cfg.Mode)
	}
	return cfg, nil
}

func applyRuleKV(cur *Rule, seen map[string]bool, line string, lineNo int) error {
	k, v, ok := kv(line)
	if !ok {
		return fmt.Errorf("line %d: expected rule attribute key: value", lineNo)
	}
	if seen[k] {
		return fmt.Errorf("line %d: duplicate rule attribute %q", lineNo, k)
	}
	seen[k] = true
	switch k {
	case "match":
		if v == "" {
			return fmt.Errorf("line %d: rule match must not be empty", lineNo)
		}
		cur.Match = v
	case "category":
		if v == "" {
			return fmt.Errorf("line %d: rule category must not be empty", lineNo)
		}
		cur.Category = v
	case "action":
		cur.Action = Action(v)
	case "reason_required":
		b, err := parseBool(v)
		if err != nil {
			return fmt.Errorf("line %d: reason_required: %w", lineNo, err)
		}
		cur.ReasonRequired = b
	default:
		return fmt.Errorf("line %d: unknown rule attribute %q", lineNo, k)
	}
	return nil
}

func validateRule(index int, r *Rule) error {
	if r.Match == "" && r.Category == "" {
		return fmt.Errorf("rule %d must define match or category", index)
	}
	if r.Match != "" && r.Category != "" {
		return fmt.Errorf("rule %d must not define both match and category", index)
	}
	if r.Category != "" && !validCategories[r.Category] {
		return fmt.Errorf("rule %d has invalid category %q", index, r.Category)
	}
	if r.Action != ActionAllow && r.Action != ActionWarn && r.Action != ActionRequireApproval && r.Action != ActionBlock {
		return fmt.Errorf("rule %d has invalid action %q", index, r.Action)
	}
	if r.ReasonRequired && r.Action != ActionWarn && r.Action != ActionRequireApproval {
		return fmt.Errorf("rule %d: reason_required is only valid for warn or require_approval actions", index)
	}
	return nil
}

func parseBool(v string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "yes", "on", "1":
		return true, nil
	case "false", "no", "off", "0":
		return false, nil
	default:
		return false, fmt.Errorf("invalid boolean value %q", v)
	}
}

func kv(line string) (string, string, bool) {
	parts := strings.SplitN(line, ":", 2)
	if len(parts) != 2 {
		return "", "", false
	}
	k := strings.TrimSpace(parts[0])
	if k == "" {
		return "", "", false
	}
	v := strings.TrimSpace(parts[1])
	v = strings.Trim(v, `"'`)
	return k, v, true
}

func Evaluate(cfg *Config, analysis analyzer.Result) Evaluation {
	category := DeriveCategory(analysis)
	if cfg == nil {
		return Evaluation{Category: category, Action: ActionWarn}
	}
	cmd := strings.ToLower(analysis.Command)
	for i := range cfg.Rules {
		r := &cfg.Rules[i]
		if r.Match != "" && strings.Contains(cmd, strings.ToLower(r.Match)) {
			return Evaluation{Category: category, Action: r.Action, Matched: r}
		}
		if r.Category != "" && r.Category == category {
			return Evaluation{Category: category, Action: r.Action, Matched: r}
		}
	}
	return Evaluation{Category: category, Action: ActionWarn}
}

func DeriveCategory(r analyzer.Result) string {
	cmd := strings.ToLower(r.Command)
	base := strings.ToLower(r.CommandBase)
	if strings.Contains(cmd, "git push --force") || strings.Contains(cmd, "git push -f") || strings.Contains(cmd, "git reset --hard") {
		return "git_history_rewrite"
	}
	if strings.Contains(cmd, "git clean -f") || strings.Contains(cmd, "git clean --force") {
		return "destructive"
	}
	if base == "sudo" || strings.HasPrefix(cmd, "sudo ") {
		return "privilege_escalation"
	}
	if r.IsPackageInstall {
		return "package_install"
	}
	if base == "curl" || base == "wget" || strings.Contains(cmd, "http://") || strings.Contains(cmd, "https://") {
		return "network"
	}
	if base == "rm" || base == "shred" || base == "dd" || base == "mkfs" || base == "wipefs" || base == "fdisk" || strings.Contains(cmd, "--force") || strings.Contains(cmd, " -f") {
		return "destructive"
	}
	if r.Risk == analyzer.RiskLow {
		return "read_only"
	}
	return "unknown"
}

func expandPath(path string) string {
	if strings.HasPrefix(path, "~/") {
		if h, err := os.UserHomeDir(); err == nil {
			return filepath.Join(h, strings.TrimPrefix(path, "~/"))
		}
	}
	return path
}
