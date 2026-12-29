package ui

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// ErrReasonRequired is returned when a non-empty approval reason is required
// but none was supplied.
var ErrReasonRequired = errors.New("non-empty approval reason is required")

// PromptReason asks for a required approval reason on the terminal.
func PromptReason() (string, error) {
	return ReadReason(os.Stdin, stderr())
}

// ReadReason reads one line, trims surrounding whitespace, and rejects empty
// or missing input.
func ReadReason(r io.Reader, w io.Writer) (string, error) {
	if _, err := fmt.Fprint(w, "Reason required: "); err != nil {
		return "", err
	}
	reader := bufio.NewReader(r)
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	reason := strings.TrimSpace(line)
	if reason == "" {
		return "", ErrReasonRequired
	}
	return reason, nil
}
