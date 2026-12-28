// SPDX-License-Identifier: BSD-2-Clause

// Package jail fait entrer le processus courant dans une jail de FreeBSD, sans rien
// exécuter de ce qu'elle contient.
package jail

import (
	"fmt"
	"syscall"
	"unsafe"

	"github.com/Cloison-OS/cloisonos/internal/sandbox"
)

// <sys/syscall.h>
const (
	sysJailAttach = 436
	sysJailGet    = 506
)

// ID rend l'identifiant (JID) de la jail de ce nom.
func ID(name string) (int, error) {
	key, val := []byte("name\x00"), append([]byte(name), 0)
	errKey, errMsg := []byte("errmsg\x00"), make([]byte, 256)
	iov := []syscall.Iovec{
		{Base: &key[0], Len: uint64(len(key))}, {Base: &val[0], Len: uint64(len(val))},
		{Base: &errKey[0], Len: uint64(len(errKey))}, {Base: &errMsg[0], Len: uint64(len(errMsg))},
	}
	jid, _, errno := syscall.Syscall(sysJailGet, uintptr(unsafe.Pointer(&iov[0])), uintptr(len(iov)), 0)
	if errno != 0 {
		return 0, fmt.Errorf("jail %s : %w", name, errno)
	}
	return int(jid), nil
}

// Attach fait entrer le processus entier dans la jail, sans retour. Il ne peut plus
// être tracé : root dans la jail n'a donc prise ni sur lui, ni sur les descripteurs de
// l'hôte qu'il garde.
func Attach(jid int) error {
	if err := sandbox.NoTrace(); err != nil {
		return err
	}
	if _, _, errno := syscall.Syscall(sysJailAttach, uintptr(jid), 0, 0); errno != 0 {
		return fmt.Errorf("jail_attach : %w", errno)
	}
	return nil
}
