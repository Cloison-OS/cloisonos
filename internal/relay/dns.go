// SPDX-License-Identifier: BSD-2-Clause

package relay

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

// Bornes du relais DNS. Une requête de la plateforme tient dans 512 octets ; une
// réponse d'unbound en UDP, dans 4096.
const (
	dnsHeader      = 12
	DNSMaxQuery    = 512
	dnsMaxAnswer   = 4096
	DNSUpstreams   = 16 // sockets ouverts vers le résolveur, donc requêtes simultanées
	DNSTimeout     = 5 * time.Second
	dnsReadTimeout = 2 * time.Second
)

// Motifs de refus du relais DNS.
const (
	RejectQuery   = "query"   // requête mal formée, trop grosse ou trop lente
	RejectTimeout = "timeout" // pas de réponse du résolveur
)

// DNS donne à system l'accès au résolveur de mgmt (ADR-0031, révision du 2026-12-28) :
// une requête par connexion sur un socket Unix, précédée de sa longueur sur deux
// octets, comme en DNS sur TCP ; la réponse revient sous la même forme. Le relais ne
// lit que l'identifiant et le bit de réponse.
//
// Les sockets UDP vers le résolveur sont ouverts d'avance : en mode capacité, le
// processus ne peut plus joindre personne d'autre. Une réponse tronquée par unbound
// est rendue telle quelle.
type DNS struct {
	// Upstreams : sockets UDP connectés au résolveur.
	Upstreams []net.Conn
	Timeout   time.Duration // attente du résolveur ; 0 : DNSTimeout

	once    sync.Once
	free    chan net.Conn
	slots   chan struct{}
	rejects counters
}

// Rejections renvoie et remet à zéro les compteurs de refus.
func (d *DNS) Rejections() map[string]int64 { return d.rejects.take() }

func (d *DNS) init() {
	d.free = make(chan net.Conn, len(d.Upstreams))
	for _, c := range d.Upstreams {
		d.free <- c
	}
	d.slots = make(chan struct{}, 4*len(d.Upstreams))
	if d.Timeout == 0 {
		d.Timeout = DNSTimeout
	}
}

// Serve accepte les connexions de l'écouteur jusqu'à sa fermeture.
func (d *DNS) Serve(l net.Listener) error {
	if len(d.Upstreams) == 0 {
		return errors.New("relais DNS : aucun socket vers le résolveur")
	}
	d.once.Do(d.init)
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		select {
		case d.slots <- struct{}{}:
			go func() {
				defer func() { c.Close(); <-d.slots }()
				d.handle(c)
			}()
		default:
			d.rejects.add(RejectLimit)
			c.Close()
		}
	}
}

func (d *DNS) handle(c net.Conn) {
	_ = c.SetDeadline(time.Now().Add(dnsReadTimeout))
	var lb [2]byte
	if _, err := io.ReadFull(c, lb[:]); err != nil {
		d.rejects.add(RejectQuery)
		return
	}
	n := int(binary.BigEndian.Uint16(lb[:]))
	if n < dnsHeader || n > DNSMaxQuery {
		d.rejects.add(RejectQuery)
		return
	}
	q := make([]byte, n)
	if _, err := io.ReadFull(c, q); err != nil || q[2]&0x80 != 0 {
		d.rejects.add(RejectQuery)
		return
	}
	end := time.Now().Add(d.Timeout)
	wait := time.NewTimer(d.Timeout)
	defer wait.Stop()
	var up net.Conn
	select {
	case up = <-d.free:
	case <-wait.C:
		d.rejects.add(RejectLimit)
		return
	}
	resp := ask(up, q, end)
	d.free <- up
	if resp == nil {
		d.rejects.add(RejectTimeout)
		return
	}
	_ = c.SetDeadline(time.Now().Add(dnsReadTimeout))
	_, _ = c.Write(append(binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(resp)), uint16(len(resp))), resp...))
}

// ask pose une requête et rend la réponse de même identifiant ; nil sans réponse.
func ask(up net.Conn, q []byte, end time.Time) []byte {
	buf := make([]byte, dnsMaxAnswer)
	// Vide le socket des réponses tardives d'une requête abandonnée, et de l'erreur
	// laissée par un résolveur alors arrêté.
	_ = up.SetReadDeadline(time.Now().Add(time.Millisecond))
	for range 64 {
		if _, err := up.Read(buf); err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				break
			}
		}
	}
	_ = up.SetDeadline(end)
	if _, err := up.Write(q); err != nil {
		return nil
	}
	for {
		n, err := up.Read(buf)
		if err != nil {
			return nil
		}
		if n >= dnsHeader && buf[0] == q[0] && buf[1] == q[1] && buf[2]&0x80 != 0 {
			return buf[:n]
		}
	}
}
