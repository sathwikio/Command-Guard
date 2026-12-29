package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/youwantitdarker28/Command-Guard/internal/analyzer"
	cgexec "github.com/youwantitdarker28/Command-Guard/internal/exec"
	"github.com/youwantitdarker28/Command-Guard/internal/policy"
	"github.com/youwantitdarker28/Command-Guard/internal/ui"
)

const usage = "Usage: digest [--policy <path> | --no-policy] [--] <command> [args...]"

type options struct {
	policyPath string
	noPolicy   bool
	command    []string
}

func parseArgs(args []string) (options, error) {
	var opts options
	seenPolicy := false
	i := 0

	for i < len(args) {
		arg := args[i]
		if arg == "--" {
			i++
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			break
		}

		switch {
		case arg == "--policy":
			if seenPolicy || opts.noPolicy {
				return options{}, errors.New("--policy may be specified only once and not with --no-policy")
			}
			if i+1 >= len(args) {
				return options{}, errors.New("--policy requires a path")
			}
			i++
			if args[i] == "" {
				return options{}, errors.New("--policy path must not be empty")
			}
			opts.policyPath = args[i]
			seenPolicy = true
		case strings.HasPrefix(arg, "--policy="):
			if seenPolicy || opts.noPolicy {
				return options{}, errors.New("--policy may be specified only once and not with --no-policy")
			}
			value := strings.TrimPrefix(arg, "--policy=")
			if value == "" {
				return options{}, errors.New("--policy path must not be empty")
			}
			opts.policyPath = value
			seenPolicy = true
		case arg == "--no-policy":
			if seenPolicy || opts.noPolicy {
				return options{}, errors.New("--no-policy may be specified only once and not with --policy")
			}
			opts.noPolicy = true
		default:
			return options{}, fmt.Errorf("unknown option %q", arg)
		}
		i++
	}

	if i >= len(args) {
		return options{}, errors.New("no command provided")
	}
	opts.command = args[i:]
	return opts, nil
}

func main() {
	opts, err := parseArgs(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "digest: %v\n%s\n", err, usage)
		os.Exit(1)
	}

	if _, set := os.LookupEnv("DIGEST_AUTO_APPROVE"); set {
		fmt.Fprintln(os.Stderr, "warning: DIGEST_AUTO_APPROVE is no longer supported and is ignored")
	}

	invocationID, err := newInvocationID()
	if err != nil {
		fmt.Fprintf(os.Stderr, "digest: generate invocation id: %v\n", err)
		os.Exit(1)
	}

	args := opts.command
	analysis := analyzer.Analyze(args)

	var cfg *policy.Config
	if !opts.noPolicy {
		cfg, _, err = policy.Load(opts.policyPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "digest: policy error: %v\n", err)
			os.Exit(1)
		}
	}

	eval := policy.Evaluate(cfg, analysis)
	switch eval.Action {
	case policy.ActionAllow:
		if err := audit(cfg, invocationID, analysis, eval, "authorization", "auto_allowed", "", nil); err != nil {
			failAudit(err)
			os.Exit(1)
		}
		runAndExit(cfg, invocationID, analysis, eval, args)
	case policy.ActionBlock:
		label := analysis.CommandBase
		if label == "" {
			label = "(unknown)"
		}
		fmt.Fprintf(os.Stderr, "blocked by policy: command %q is not allowed\n", label)
		if err := audit(cfg, invocationID, analysis, eval, "authorization", "blocked", "", nil); err != nil {
			warnAudit(err)
		}
		os.Exit(1)
	default:
		approved, err := ui.Run(analysis)
		if err != nil {
			if errors.Is(err, ui.ErrNonInteractive) {
				fmt.Fprintln(os.Stderr, "digest: approval required but no interactive terminal; command not executed")
			} else {
				fmt.Fprintf(os.Stderr, "digest ui error: %v\n", err)
			}
			if aerr := audit(cfg, invocationID, analysis, eval, "authorization", "aborted", "", nil); aerr != nil {
				warnAudit(aerr)
			}
			os.Exit(1)
		}
		if !approved {
			fmt.Fprintln(os.Stderr, "digest: aborted")
			if aerr := audit(cfg, invocationID, analysis, eval, "authorization", "aborted", "", nil); aerr != nil {
				warnAudit(aerr)
			}
			os.Exit(1)
		}

		reason := ""
		if eval.RequiresReason() {
			reason, err = ui.PromptReason()
			if err != nil {
				fmt.Fprintln(os.Stderr, "digest: non-empty approval reason is required; command not executed")
				if aerr := audit(cfg, invocationID, analysis, eval, "authorization", "aborted", "", nil); aerr != nil {
					warnAudit(aerr)
				}
				os.Exit(1)
			}
		}

		if err := audit(cfg, invocationID, analysis, eval, "authorization", "approved", reason, nil); err != nil {
			failAudit(err)
			os.Exit(1)
		}
		runAndExit(cfg, invocationID, analysis, eval, args)
	}
}

func newInvocationID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func runAndExit(cfg *policy.Config, invocationID string, analysis analyzer.Result, eval policy.Evaluation, args []string) {
	fmt.Fprintln(os.Stderr, "digest: executing command")
	exitCode, err := cgexec.Run(args)
	decision := "executed"
	if err != nil {
		fmt.Fprintf(os.Stderr, "digest exec error: %v\n", err)
		decision = "exec_error"
		exitCode = 1
	}
	if auditErr := audit(cfg, invocationID, analysis, eval, "execution", decision, "", &exitCode); auditErr != nil {
		warnAudit(auditErr)
	}
	os.Exit(exitCode)
}

func audit(cfg *policy.Config, invocationID string, analysis analyzer.Result, eval policy.Evaluation, recordType, decision, reason string, exitCode *int) error {
	if cfg == nil || !cfg.Audit.Enabled {
		return nil
	}
	argCount := len(analysis.RawArgs) - 1
	if argCount < 0 {
		argCount = 0
	}
	record := policy.Record{
		InvocationID:  invocationID,
		RecordType:    recordType,
		CommandBase:   analysis.CommandBase,
		ArgumentCount: argCount,
		Reason:        reason,
		Risk:          analysis.Risk.String(),
		Category:      eval.Category,
		PolicyAction:  eval.Action,
		Decision:      decision,
		ExitCode:      exitCode,
	}
	if cfg.Audit.IncludeCommand {
		record.Command = analysis.Command
	}
	return policy.AppendAudit(cfg, record)
}

func failAudit(err error) {
	fmt.Fprintf(os.Stderr, "digest: audit write failed: %v; command not executed\n", err)
}

func warnAudit(err error) {
	fmt.Fprintf(os.Stderr, "warning: failed to write audit log: %v\n", err)
}
