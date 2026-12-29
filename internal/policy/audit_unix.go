//go:build aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

package policy

import (
	"os"
	"syscall"
)

const auditNoFollow = syscall.O_NOFOLLOW

func fileOwnerUID(fi os.FileInfo) (uint32, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Uid, true
}

func currentUID() (uint32, bool) {
	return uint32(os.Geteuid()), true
}

func fileLinkCount(fi os.FileInfo) (uint64, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return uint64(st.Nlink), true
}
