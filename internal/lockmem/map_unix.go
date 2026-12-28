// SPDX-License-Identifier: BSD-2-Clause

//go:build freebsd || linux

package lockmem

import (
	"fmt"
	"syscall"
	"unsafe"
)

// mapLocked réserve n octets hors du tas et les verrouille. must : un verrouillage
// refusé est une erreur ; sinon la mémoire est rendue sans verrou.
func mapLocked(n int, must bool) ([]byte, error) {
	b, err := syscall.Mmap(-1, 0, n, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_ANON|syscall.MAP_PRIVATE)
	if err != nil {
		return nil, fmt.Errorf("mmap : %w", err)
	}
	if _, _, errno := syscall.Syscall(syscall.SYS_MLOCK, uintptr(unsafe.Pointer(&b[0])), uintptr(n), 0); errno != 0 && must {
		_ = syscall.Munmap(b)
		return nil, fmt.Errorf("mlock de %d octets : %w (limite memorylocked, ou security.bsd.unprivileged_mlock=0 sans root)", n, errno)
	}
	if err := protect(b); err != nil && must {
		_ = syscall.Munmap(b)
		return nil, err
	}
	return b, nil
}
