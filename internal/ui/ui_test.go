package ui

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"

	"golang.org/x/term"

	"github.com/youwantitdarker28/Command-Guard/internal/analyzer"
)

func TestNewModelDefaultsToAbort(t *testing.T) {
	m := newModel(analyzer.Result{Command: "rm -rf ./dist"})
	if m.selected != choiceAbort {
		t.Fatalf("default selection = %v, want Abort", m.selected)
	}
}

func TestReadReason(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    string
		wantErr error
	}{
		{name: "valid", input: "approved for cleanup\n", want: "approved for cleanup"},
		{name: "trimmed", input: "  ticket-123  \n", want: "ticket-123"},
		{name: "empty", input: "\n", wantErr: ErrReasonRequired},
		{name: "whitespace", input: "   \t\n", wantErr: ErrReasonRequired},
		{name: "eof", input: "", wantErr: ErrReasonRequired},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			got, err := ReadReason(strings.NewReader(tt.input), &out)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
			if got != tt.want {
				t.Fatalf("reason = %q, want %q", got, tt.want)
			}
			if !strings.Contains(out.String(), "Reason required:") {
				t.Fatalf("prompt not written: %q", out.String())
			}
		})
	}
}

func TestRunRejectsNonInteractive(t *testing.T) {
	if term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stderr.Fd())) {
		t.Skip("stdin and stderr are interactive terminals")
	}
	approved, err := Run(analyzer.Result{Command: "echo hi"})
	if approved || !errors.Is(err, ErrNonInteractive) {
		t.Fatalf("approved=%v err=%v, want false ErrNonInteractive", approved, err)
	}
}
