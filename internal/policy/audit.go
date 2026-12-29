package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

// AppendAudit writes one JSONL record. If audit is enabled, the target path is
// validated and written with restrictive permissions. Errors are returned to
// the caller so executable decisions can fail closed before running a command.
func AppendAudit(cfg *Config, record Record) error {
	if cfg == nil || !cfg.Audit.Enabled {
		return nil
	}
	if !cfg.Audit.IncludeCommand {
		record.Command = ""
	}

	path := expandPath(cfg.Audit.Path)
	if path == "" {
		path = expandPath("~/.digest/audit.log")
	}
	if path == "" {
		return fmt.Errorf("audit path is empty")
	}

	if err := ensureAuditDir(filepath.Dir(path)); err != nil {
		return err
	}
	if err := validateAuditTarget(path); err != nil {
		return err
	}

	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY|auditNoFollow, 0o600)
	if err != nil {
		return fmt.Errorf("open audit log: %w", err)
	}
	closed := false
	closeWith := func() error {
		if closed {
			return nil
		}
		closed = true
		return f.Close()
	}

	fi, err := f.Stat()
	if err != nil {
		_ = closeWith()
		return fmt.Errorf("stat audit log: %w", err)
	}
	if !fi.Mode().IsRegular() {
		_ = closeWith()
		return fmt.Errorf("audit path %s must be a regular file", path)
	}
	if nlink, ok := fileLinkCount(fi); ok && nlink > 1 {
		_ = closeWith()
		return fmt.Errorf("audit path %s must not have multiple hard links", path)
	}
	if uid, ok := fileOwnerUID(fi); ok {
		if current, ok := currentUID(); ok && uid != current {
			_ = closeWith()
			return fmt.Errorf("audit file %s is not owned by the current user", path)
		}
	}
	if err := f.Chmod(0o600); err != nil {
		_ = closeWith()
		return fmt.Errorf("set audit file permissions: %w", err)
	}

	if record.Timestamp == "" {
		record.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	payload, err := json.Marshal(record)
	if err != nil {
		_ = closeWith()
		return err
	}
	payload = append(payload, '\n')
	n, err := f.Write(payload)
	if err != nil {
		_ = closeWith()
		return fmt.Errorf("write audit log: %w", err)
	}
	if n != len(payload) {
		_ = closeWith()
		return fmt.Errorf("write audit log: %w", io.ErrShortWrite)
	}
	if err := closeWith(); err != nil {
		return fmt.Errorf("close audit log: %w", err)
	}
	return nil
}

func ensureAuditDir(dir string) error {
	if dir == "" {
		dir = "."
	}

	created := false
	info, err := os.Lstat(dir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("inspect audit directory %s: %w", dir, err)
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create audit directory %s: %w", dir, err)
		}
		created = true
		info, err = os.Lstat(dir)
		if err != nil {
			return fmt.Errorf("inspect audit directory %s: %w", dir, err)
		}
	}

	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("audit directory %s must not be a symbolic link; use a private real directory", dir)
	}
	if !info.IsDir() {
		return fmt.Errorf("audit directory %s is not a directory", dir)
	}
	if uid, ok := fileOwnerUID(info); ok {
		if current, ok := currentUID(); ok && uid != current {
			return fmt.Errorf("audit directory %s is not owned by the current user; choose a directory owned by you", dir)
		}
	}

	if created {
		if err := os.Chmod(dir, 0o700); err != nil {
			return fmt.Errorf("set new audit directory permissions: %w", err)
		}
		return nil
	}

	if perm := info.Mode().Perm(); perm&0o022 != 0 {
		return fmt.Errorf("audit directory %s has group/world write permissions (%04o); use a private directory not writable by others (for example: chmod 700 %s)", dir, perm, dir)
	}
	return nil
}

func validateAuditTarget(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("inspect audit path %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("audit path %s must not be a symbolic link", path)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("audit path %s must be a regular file", path)
	}
	if nlink, ok := fileLinkCount(info); ok && nlink > 1 {
		return fmt.Errorf("audit path %s must not have multiple hard links", path)
	}
	if uid, ok := fileOwnerUID(info); ok {
		if current, ok := currentUID(); ok && uid != current {
			return fmt.Errorf("audit file %s is not owned by the current user", path)
		}
	}
	return nil
}
