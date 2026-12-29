//go:build linux

package main_test

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

func openPTY() (*os.File, *os.File, error) {
	masterFD, err := syscall.Open("/dev/ptmx", syscall.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, nil, err
	}
	closeMaster := func() {
		_ = syscall.Close(masterFD)
	}

	var unlock int32
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(masterFD), uintptr(syscall.TIOCSPTLCK), uintptr(unsafe.Pointer(&unlock))); errno != 0 {
		closeMaster()
		return nil, nil, fmt.Errorf("TIOCSPTLCK: %w", errno)
	}
	var ptyNumber uint32
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(masterFD), uintptr(syscall.TIOCGPTN), uintptr(unsafe.Pointer(&ptyNumber))); errno != 0 {
		closeMaster()
		return nil, nil, fmt.Errorf("TIOCGPTN: %w", errno)
	}
	name := fmt.Sprintf("/dev/pts/%d", ptyNumber)

	slaveFD, err := syscall.Open(name, syscall.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		closeMaster()
		return nil, nil, err
	}

	ws := struct {
		Row, Col, Xpixel, Ypixel uint16
	}{Row: 24, Col: 80}
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, uintptr(masterFD), uintptr(syscall.TIOCSWINSZ), uintptr(unsafe.Pointer(&ws)))

	return os.NewFile(uintptr(masterFD), "/dev/ptmx"), os.NewFile(uintptr(slaveFD), name), nil
}
