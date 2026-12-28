// SPDX-License-Identifier: BSD-2-Clause

//go:build !freebsd

package relay

import (
	"net"
	"time"
)

// UnixDialer rend une fonction qui joint le socket Unix path. Hors FreeBSD (essais,
// CI), pas de mode capacité : la connexion se fait par le chemin.
func UnixDialer(path string) (func() (net.Conn, error), error) {
	return func() (net.Conn, error) { return net.DialTimeout("unix", path, 5*time.Second) }, nil
}
