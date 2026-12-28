// SPDX-License-Identifier: BSD-2-Clause

package lockmem

import (
	"fmt"
	"syscall"
	"unsafe"
)

const (
	madvNoCore  = 8 // MADV_NOCORE, <sys/mman.h>
	inheritNone = 2 // INHERIT_NONE
)

// protect tient les pages hors des vidages mémoire et des processus fils.
func protect(b []byte) error {
	p, n := uintptr(unsafe.Pointer(&b[0])), uintptr(len(b))
	if _, _, errno := syscall.Syscall(syscall.SYS_MADVISE, p, n, madvNoCore); errno != 0 {
		return fmt.Errorf("madvise(MADV_NOCORE) : %w", errno)
	}
	if _, _, errno := syscall.Syscall(syscall.SYS_MINHERIT, p, n, inheritNone); errno != 0 {
		return fmt.Errorf("minherit(INHERIT_NONE) : %w", errno)
	}
	return nil
}
