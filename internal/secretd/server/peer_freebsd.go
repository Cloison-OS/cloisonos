// SPDX-License-Identifier: BSD-2-Clause

package server

import (
	"errors"
	"net"
	"syscall"
	"unsafe"
)

const (
	solLocal      = 0 // SOL_LOCAL, <sys/un.h>
	localPeerCred = 1 // LOCAL_PEERCRED
	xucredVersion = 0 // XUCRED_VERSION, <sys/ucred.h>
)

// xucred : struct xucred de <sys/ucred.h> (FreeBSD 15, 64 bits).
type xucred struct {
	version uint32
	uid     uint32
	ngroups int16
	groups  [16]uint32
	_       int32 // l'union qui suit contient un pointeur : alignée sur 8 octets
	pid     int32
	_       int32
}

// peerOf demande au noyau qui a ouvert la connexion (LOCAL_PEERCRED) : identité prise
// au connect(2) de l'appelant, qu'il ne peut pas choisir.
func peerOf(c *net.UnixConn) (peer, error) {
	rc, err := c.SyscallConn()
	if err != nil {
		return peer{}, err
	}
	var x xucred
	n := uint32(unsafe.Sizeof(x))
	var errno syscall.Errno
	if err := rc.Control(func(fd uintptr) {
		_, _, errno = syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, solLocal, localPeerCred,
			uintptr(unsafe.Pointer(&x)), uintptr(unsafe.Pointer(&n)), 0)
	}); err != nil {
		return peer{}, err
	}
	if errno != 0 {
		return peer{}, errno
	}
	if n != uint32(unsafe.Sizeof(x)) || x.version != xucredVersion {
		return peer{}, errors.New("struct xucred inattendue")
	}
	return peer{uid: x.uid, pid: x.pid}, nil
}
