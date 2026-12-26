// SPDX-License-Identifier: BSD-2-Clause

package term

import "syscall"

const (
	ioctlGet = syscall.TCGETS
	ioctlSet = syscall.TCSETS
)
