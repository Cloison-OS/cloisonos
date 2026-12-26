// SPDX-License-Identifier: BSD-2-Clause

//go:build linux || freebsd || darwin

package term

import (
	"os"
	"syscall"
	"unsafe"
)

func get(fd uintptr) (syscall.Termios, error) {
	var t syscall.Termios
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, ioctlGet, uintptr(unsafe.Pointer(&t))); e != 0 {
		return t, ErrNotTerminal
	}
	return t, nil
}

func set(fd uintptr, t *syscall.Termios) error {
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, ioctlSet, uintptr(unsafe.Pointer(t))); e != 0 {
		return e
	}
	return nil
}

// IsTerminal dit si f est un terminal.
func IsTerminal(f *os.File) bool {
	_, err := get(f.Fd())
	return err == nil
}

// NoEcho coupe l'écho de f et renvoie la fonction qui rétablit l'état antérieur.
func NoEcho(f *os.File) (restore func(), err error) {
	fd := f.Fd()
	old, err := get(fd)
	if err != nil {
		return nil, err
	}
	t := old
	t.Lflag &^= syscall.ECHO
	t.Lflag |= syscall.ICANON | syscall.ISIG
	if err := set(fd, &t); err != nil {
		return nil, err
	}
	return func() { _ = set(fd, &old) }, nil
}
