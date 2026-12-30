// SPDX-License-Identifier: BSD-2-Clause

// Package listener ouvre le socket Unix de l'API dans system (ADR-0025 § 5) et
// exige l'en-tête PROXY v2 du relais en tête de chaque connexion. Une connexion
// sans en-tête valide, ou dont l'origine sort des plages d'administration
// compilées (mgmtnet, ADR-0032), est fermée avant toute lecture TLS.
//
// Avec une configuration TLS, la poignée de main se fait ici aussi, dans le même
// délai que l'en-tête PROXY (HandshakeTimeout, compté depuis l'acceptation) :
// Accept ne livre que des connexions TLS établies.
package listener

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"os"
	"sync"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/mgmtnet"
	"github.com/Cloison-OS/cloisonos/internal/proxyproto"
)

// HandshakeTimeout borne, depuis l'acceptation de la connexion, la lecture de
// l'en-tête PROXY et la poignée de main TLS ensemble (décision du 2026-12-27) :
// une connexion qui n'entame pas ou ne termine pas sa poignée de main dans ce
// délai est fermée.
const HandshakeTimeout = 5 * time.Second

// handshakeTimeout : HandshakeTimeout, raccourci par les tests.
var handshakeTimeout = HandshakeTimeout

type conn struct {
	net.Conn
	remote, local net.Addr
}

func (c *conn) RemoteAddr() net.Addr { return c.remote }
func (c *conn) LocalAddr() net.Addr  { return c.local }

// Listener renvoie des connexions dont RemoteAddr est l'adresse du client, et LocalAddr
// celle qu'il a jointe sur le relais.
type Listener struct {
	l     net.Listener
	ready chan net.Conn
	done  chan struct{}
	once  sync.Once
	start sync.Once
	tls   *tls.Config
	// Rejected est appelé pour chaque connexion refusée (en-tête absent ou invalide).
	Rejected func(error)
	// HandshakeFailed est appelé pour chaque poignée de main TLS échouée ou hors
	// délai, avec l'adresse du client.
	HandshakeFailed func(remote net.Addr, err error)
}

// Listen crée le socket Unix path (remplace un socket existant), en mode mode et
// groupe gid (-1 : inchangé). conf : configuration TLS de la poignée de main ;
// nil : connexions livrées sans TLS, juste après l'en-tête PROXY.
func Listen(path string, mode os.FileMode, gid int, conf *tls.Config) (*Listener, error) {
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, errors.New("listener : " + path + " existe et n'est pas un socket")
		}
		_ = os.Remove(path)
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, mode); err != nil {
		l.Close()
		return nil, err
	}
	if gid >= 0 {
		if err := os.Chown(path, -1, gid); err != nil {
			l.Close()
			return nil, err
		}
	}
	return Wrap(l, conf), nil
}

// Wrap applique la lecture PROXY, puis la poignée de main TLS si conf n'est pas
// nil, à un listener existant.
func Wrap(l net.Listener, conf *tls.Config) *Listener {
	pl := &Listener{l: l, ready: make(chan net.Conn), done: make(chan struct{}), tls: conf}
	return pl
}

func (pl *Listener) loop() {
	for {
		c, err := pl.l.Accept()
		if err != nil {
			select {
			case <-pl.done:
				return
			default:
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			pl.Close()
			return
		}
		go pl.handshake(c)
	}
}

func (pl *Listener) handshake(c net.Conn) {
	deadline := time.Now().Add(handshakeTimeout)
	_ = c.SetDeadline(deadline)
	h, err := proxyproto.Read(c)
	if err == nil && (h.Local || !h.Source.IsValid()) {
		err = errors.New("listener : en-tête PROXY sans adresse client")
	}
	if err == nil && !mgmtnet.Allowed(h.Source.Addr()) {
		err = errors.New("listener : origine " + h.Source.Addr().String() + " hors des plages d'administration")
	}
	if err != nil {
		if pl.Rejected != nil {
			pl.Rejected(err)
		}
		c.Close()
		return
	}
	var out net.Conn = &conn{Conn: c, remote: proxyproto.Addr(h.Source), local: proxyproto.Addr(h.Destination)}
	if pl.tls != nil {
		// Même échéance que l'en-tête PROXY : le délai ne se renouvelle pas. La
		// fermeture du listener interrompt aussi la poignée de main.
		ctx, cancel := context.WithDeadline(context.Background(), deadline)
		go func() {
			select {
			case <-pl.done:
				cancel()
			case <-ctx.Done():
			}
		}()
		tc := tls.Server(out, pl.tls)
		err := tc.HandshakeContext(ctx)
		cancel()
		if err != nil {
			if pl.HandshakeFailed != nil {
				pl.HandshakeFailed(out.RemoteAddr(), err)
			}
			c.Close()
			return
		}
		out = tc
	}
	_ = c.SetDeadline(time.Time{})
	select {
	case pl.ready <- out:
	case <-pl.done:
		out.Close()
	}
}

// Accept renvoie la prochaine connexion dont l'en-tête PROXY est valide (et la
// poignée de main TLS faite). L'acceptation commence au premier appel : Rejected
// et HandshakeFailed se posent avant.
func (pl *Listener) Accept() (net.Conn, error) {
	pl.start.Do(func() { go pl.loop() })
	select {
	case c := <-pl.ready:
		return c, nil
	case <-pl.done:
		return nil, net.ErrClosed
	}
}

func (pl *Listener) Close() error {
	var err error
	pl.once.Do(func() {
		close(pl.done)
		err = pl.l.Close()
	})
	return err
}

func (pl *Listener) Addr() net.Addr { return pl.l.Addr() }
