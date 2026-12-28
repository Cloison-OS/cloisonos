// SPDX-License-Identifier: BSD-2-Clause

//go:build unix

package jail

import (
	"errors"
	"os"
	"syscall"
)

// Become passe définitivement sous uid et gid, sans autre groupe. Sous FreeBSD, les
// identités sont celles du processus entier.
func Become(uid, gid int) error {
	if uid == 0 || gid == 0 {
		return errors.New("root refusé")
	}
	if err := syscall.Setgroups([]int{gid}); err != nil {
		return err
	}
	if err := syscall.Setgid(gid); err != nil {
		return err
	}
	if err := syscall.Setuid(uid); err != nil {
		return err
	}
	if syscall.Setuid(0) == nil {
		return errors.New("retour à root possible après abandon")
	}
	return os.Chdir("/")
}
