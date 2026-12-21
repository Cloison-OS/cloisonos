// SPDX-License-Identifier: BSD-2-Clause

//go:build freebsd

package status

import (
	"syscall"
	"unsafe"
)

// ntptimeval de <sys/timex.h> (amd64, arm64) : timespec, maxerror, esterror,
// tai, time_state.
type ntptimeval struct {
	sec, nsec               int64
	maxerror, esterror, tai int64
	state                   int32
	_                       int32
}

const sysNtpGettime = 248 // ntp_gettime(2), syscalls.master de FreeBSD

// kernelSync lit l'état de synchronisation du noyau, sans privilège. TIME_ERROR (5)
// signale une horloge non synchronisée (STA_UNSYNC), que ntpd-rs lève une fois
// les sources NTS concordantes (ADR-0030).
func kernelSync() (synced bool, known bool) {
	var tv ntptimeval
	r, _, errno := syscall.Syscall(sysNtpGettime, uintptr(unsafe.Pointer(&tv)), 0, 0)
	if errno != 0 {
		return false, false
	}
	return r != 5, true
}
