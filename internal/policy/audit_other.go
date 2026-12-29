//go:build !(aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris)

package policy

import "os"

const auditNoFollow = 0

func fileOwnerUID(fi os.FileInfo) (uint32, bool) {
	return 0, false
}

func currentUID() (uint32, bool) {
	return 0, false
}

func fileLinkCount(fi os.FileInfo) (uint64, bool) {
	return 0, false
}
