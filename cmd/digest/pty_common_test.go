//go:build darwin || linux

package main_test

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

type ptySession struct {
	t      *testing.T
	cmd    *exec.Cmd
	master *os.File
	mu     sync.Mutex
	buf    bytes.Buffer
	done   chan struct{}
}

func startInteractiveCLI(t *testing.T, dir string, extraEnv []string, args ...string) *ptySession {
	t.Helper()

	master, slave, err := openPTY()
	if err != nil {
		t.Fatalf("open pty: %v", err)
	}

	cmd := exec.Command(digestBin, args...)
	cmd.Dir = dir
	cmd.Env = isolatedEnv(t, dir, extraEnv...)
	cmd.Stdin = slave
	cmd.Stdout = slave
	cmd.Stderr = slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}

	if err := cmd.Start(); err != nil {
		_ = master.Close()
		_ = slave.Close()
		t.Fatalf("start digest in pty: %v", err)
	}
	_ = slave.Close()

	s := &ptySession{
		t:      t,
		cmd:    cmd,
		master: master,
		done:   make(chan struct{}),
	}
	go func() {
		defer close(s.done)
		respondedForeground := false
		respondedBackground := false
		tmp := make([]byte, 4096)
		for {
			n, err := master.Read(tmp)
			if n > 0 {
				chunk := string(tmp[:n])
				s.mu.Lock()
				s.buf.Write(tmp[:n])
				s.mu.Unlock()

				if !respondedForeground && strings.Contains(chunk, "\x1b]10;?") {
					_, _ = master.Write([]byte("\x1b]10;rgb:ffff/ffff/ffff\x1b\\\x1b[1;1R"))
					respondedForeground = true
				}
				if !respondedBackground && strings.Contains(chunk, "\x1b]11;?") {
					_, _ = master.Write([]byte("\x1b]11;rgb:0000/0000/0000\x1b\\\x1b[1;1R"))
					respondedBackground = true
				}
			}
			if err != nil {
				return
			}
		}
	}()
	return s
}

func (s *ptySession) output() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func (s *ptySession) waitFor(substr string, timeout time.Duration) {
	s.t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if bytes.Contains([]byte(s.output()), []byte(substr)) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	s.t.Fatalf("timed out waiting for %q; output:\n%s", substr, s.output())
}

func (s *ptySession) send(input string) {
	s.t.Helper()
	if _, err := s.master.Write([]byte(input)); err != nil {
		s.t.Fatalf("write pty input %q: %v", input, err)
	}
}

func (s *ptySession) wait(timeout time.Duration) (int, string) {
	s.t.Helper()
	waitCh := make(chan error, 1)
	go func() { waitCh <- s.cmd.Wait() }()

	select {
	case err := <-waitCh:
		exitCode := 0
		if err != nil {
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				exitCode = exitErr.ExitCode()
			} else {
				s.t.Fatalf("wait digest: %v", err)
			}
		}
		_ = s.master.Close()
		select {
		case <-s.done:
		case <-time.After(time.Second):
		}
		return exitCode, s.output()
	case <-time.After(timeout):
		_ = s.cmd.Process.Kill()
		_ = s.master.Close()
		s.t.Fatalf("timed out waiting for digest; output:\n%s", s.output())
		return 0, ""
	}
}
