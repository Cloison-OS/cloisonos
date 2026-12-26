// SPDX-License-Identifier: BSD-2-Clause

package source

import (
	"context"
	"fmt"
	"os/exec"
	"time"
)

// Commandes de la base FreeBSD, par chemin absolu.
const (
	mountCmd  = "/sbin/mount"
	umountCmd = "/sbin/umount"
)

// SystemMount monte device sur dir en lecture seule, sans exécution ni setuid.
func SystemMount(ctx context.Context, fstype, device, dir string) error {
	switch fstype {
	case "cd9660", "msdosfs":
	default:
		return fmt.Errorf("système de fichiers refusé : %s", fstype)
	}
	return run(ctx, mountCmd, "-t", fstype, "-o", "ro,noexec,nosuid", device, dir)
}

// SystemUnmount démonte dir, de force si le démontage simple échoue.
func SystemUnmount(ctx context.Context, dir string) error {
	if err := run(ctx, umountCmd, dir); err == nil {
		return nil
	}
	return run(ctx, umountCmd, "-f", dir)
}

func run(ctx context.Context, name string, args ...string) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = []string{"PATH=/sbin:/bin:/usr/sbin:/usr/bin"}
	cmd.Dir = "/"
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s : %w", name, err)
	}
	return nil
}
