// SPDX-License-Identifier: BSD-2-Clause

package status

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"net"
	"syscall"
	"time"
)

// NTPSocket : socket d'observation de ntpd-rs (observation-path, rôle ntp du dépôt
// build), ouvert par le démon lui-même à tout utilisateur, en lecture seule.
const NTPSocket = "/var/run/ntpd-rs/observe"

// daemonStopped dit si le démon de temps est arrêté, sans aucun privilège : le noyau
// refuse la connexion (plus personne n'écoute) ou le socket n'existe pas. Toute autre
// erreur (accès refusé, délai) ne prouve rien : le démon n'est alors pas dit arrêté.
func daemonStopped(ctx context.Context, socket string) bool {
	if socket == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", socket)
	if err != nil {
		return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, fs.ErrNotExist)
	}
	defer c.Close()
	// La réponse est lue puis jetée : ntpd-rs n'a pas à écrire dans une connexion fermée.
	_ = c.SetDeadline(time.Now().Add(time.Second))
	_, _ = io.Copy(io.Discard, io.LimitReader(c, 1<<20))
	return false
}
