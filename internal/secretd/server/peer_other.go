// SPDX-License-Identifier: BSD-2-Clause

//go:build !freebsd && !linux

package server

import (
	"errors"
	"net"
)

// peerOf : sans identité vérifiée par le noyau, personne n'est servi.
func peerOf(*net.UnixConn) (peer, error) {
	return peer{}, errors.New("identité de l'appelant non vérifiable sur ce système")
}
