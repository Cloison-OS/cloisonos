// SPDX-License-Identifier: BSD-2-Clause

//go:build freebsd || darwin

package term

import "syscall"

const (
	ioctlGet = syscall.TIOCGETA
	ioctlSet = syscall.TIOCSETA
)
