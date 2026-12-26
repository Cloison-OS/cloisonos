// SPDX-License-Identifier: BSD-2-Clause

package term

import (
	"os"
	"syscall"
)

const (
	enableProcessedInput = 0x1
	enableLineInput      = 0x2
	enableEchoInput      = 0x4
)

var setConsoleMode = syscall.NewLazyDLL("kernel32.dll").NewProc("SetConsoleMode")

func set(h syscall.Handle, mode uint32) error {
	if r, _, e := setConsoleMode.Call(uintptr(h), uintptr(mode)); r == 0 {
		return e
	}
	return nil
}

// IsTerminal dit si f est une console.
func IsTerminal(f *os.File) bool {
	var m uint32
	return syscall.GetConsoleMode(syscall.Handle(f.Fd()), &m) == nil
}

// NoEcho coupe l'écho de f et renvoie la fonction qui rétablit l'état antérieur.
func NoEcho(f *os.File) (restore func(), err error) {
	h := syscall.Handle(f.Fd())
	var old uint32
	if syscall.GetConsoleMode(h, &old) != nil {
		return nil, ErrNotTerminal
	}
	if err := set(h, old&^enableEchoInput|enableLineInput|enableProcessedInput); err != nil {
		return nil, err
	}
	return func() { _ = set(h, old) }, nil
}
