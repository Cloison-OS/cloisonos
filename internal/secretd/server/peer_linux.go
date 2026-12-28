// SPDX-License-Identifier: BSD-2-Clause

package server

import (
	"net"
	"syscall"
)

// peerOf : SO_PEERCRED, pour les essais sous Linux et la CI.
func peerOf(c *net.UnixConn) (peer, error) {
	rc, err := c.SyscallConn()
	if err != nil {
		return peer{}, err
	}
	var u *syscall.Ucred
	var uerr error
	if err := rc.Control(func(fd uintptr) {
		u, uerr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return peer{}, err
	}
	if uerr != nil {
		return peer{}, uerr
	}
	return peer{uid: u.Uid, pid: u.Pid}, nil
}
