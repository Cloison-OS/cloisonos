// SPDX-License-Identifier: BSD-2-Clause

// Package listener ouvre le socket Unix de l'API dans system (ADR-0025 § 5) et
// exige l'en-tête PROXY v2 du relais en tête de chaque connexion. Une connexion
// sans en-tête valide, ou dont l'origine sort des plages d'administration
// compilées (mgmtnet, ADR-0032), est fermée avant toute lecture TLS.
package listener

import (
	"errors"
	"net"
	"os"
	"sync"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/mgmtnet"
	"github.com/Cloison-OS/cloisonos/internal/proxyproto"
)

// HeaderTimeout borne la lecture de l'en-tête PROXY.
const HeaderTimeout = 5 * time.Second

type conn struct {
	net.Conn
	remote net.Addr
}

func (c *conn) RemoteAddr() net.Addr { return c.remote }

// Listener renvoie des connexions dont RemoteAddr est l'adresse du client.
type Listener struct {
	l     net.Listener
	ready chan net.Conn
	done  chan struct{}
	once  sync.Once
	// Rejected est appelé pour chaque connexion refusée (en-tête absent ou invalide).
	Rejected func(error)
}

// Listen crée le socket Unix path (remplace un socket existant), en mode mode et
// groupe gid (-1 : inchangé).
func Listen(path string, mode os.FileMode, gid int) (*Listener, error) {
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
	return Wrap(l), nil
}

// Wrap applique la lecture PROXY à un listener existant.
func Wrap(l net.Listener) *Listener {
	pl := &Listener{l: l, ready: make(chan net.Conn), done: make(chan struct{})}
	go pl.loop()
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
	_ = c.SetReadDeadline(time.Now().Add(HeaderTimeout))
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
	_ = c.SetReadDeadline(time.Time{})
	select {
	case pl.ready <- &conn{Conn: c, remote: proxyproto.Addr(h.Source)}:
	case <-pl.done:
		c.Close()
	}
}

// Accept renvoie la prochaine connexion dont l'en-tête PROXY est valide.
func (pl *Listener) Accept() (net.Conn, error) {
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
