// SPDX-License-Identifier: BSD-2-Clause

package relay

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

const (
	sysConnectat = 539 // <sys/syscall.h>
	sysCapRights = 533 // cap_rights_limit

	// <sys/capsicum.h>, version 0 des droits : CAP_LOOKUP et CAP_CONNECTAT.
	capWord0 = 1<<57 | 0x400 | 0x0000010000000000
	capWord1 = 1 << 58
)

// UnixDialer rend une fonction qui joint le socket Unix path, même en mode capacité
// (Capsicum) : son répertoire est ouvert maintenant, pour ce seul usage, et la
// connexion se fait dessous (connectat). Le socket peut être recréé entre-temps.
func UnixDialer(path string) (func() (net.Conn, error), error) {
	name := filepath.Base(path)
	var sa syscall.RawSockaddrUnix
	if name == "" || name == "." || name == ".." || name == "/" || len(name) >= len(sa.Path) {
		return nil, errors.New("chemin de socket invalide")
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	rights := [2]uint64{capWord0, capWord1}
	if _, _, errno := syscall.Syscall(sysCapRights, dir.Fd(), uintptr(unsafe.Pointer(&rights)), 0); errno != 0 {
		dir.Close()
		return nil, fmt.Errorf("droits sur %s : %w", filepath.Dir(path), errno)
	}
	sa.Family = syscall.AF_UNIX
	for i := range len(name) {
		sa.Path[i] = int8(name[i])
	}
	sa.Len = uint8(unsafe.Offsetof(sa.Path)) + uint8(len(name)) + 1
	return func() (net.Conn, error) {
		fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, 0)
		if err != nil {
			return nil, err
		}
		f := os.NewFile(uintptr(fd), name)
		defer f.Close() // FileConn travaille sur une copie
		if _, _, errno := syscall.Syscall6(sysConnectat, dir.Fd(), uintptr(fd), uintptr(unsafe.Pointer(&sa)), uintptr(sa.Len), 0, 0); errno != 0 {
			return nil, fmt.Errorf("connexion à %s : %w", name, errno)
		}
		return net.FileConn(f)
	}, nil
}
