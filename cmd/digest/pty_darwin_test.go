//go:build darwin

package main_test

import (
	"fmt"
	"os"
	"strings"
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

	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(masterFD), uintptr(syscall.TIOCPTYGRANT), 0); errno != 0 {
		closeMaster()
		return nil, nil, fmt.Errorf("TIOCPTYGRANT: %w", errno)
	}
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(masterFD), uintptr(syscall.TIOCPTYUNLK), 0); errno != 0 {
		closeMaster()
		return nil, nil, fmt.Errorf("TIOCPTYUNLK: %w", errno)
	}

	var nameBuf [128]byte
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(masterFD), uintptr(syscall.TIOCPTYGNAME), uintptr(unsafe.Pointer(&nameBuf[0]))); errno != 0 {
		closeMaster()
		return nil, nil, fmt.Errorf("TIOCPTYGNAME: %w", errno)
	}
	name := string(nameBuf[:])
	if i := strings.IndexByte(name, 0); i >= 0 {
		name = name[:i]
	}
	if name == "" {
		closeMaster()
		return nil, nil, fmt.Errorf("empty pty slave name")
	}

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
