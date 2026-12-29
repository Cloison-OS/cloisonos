// SPDX-License-Identifier: BSD-2-Clause

// Package relay est le relais L4 de mgmt (ADR-0025 § 5, cloisonos#20) : il accepte
// les connexions TCP de l'interface d'administration, refuse toute origine hors des
// plages compilées (mgmtnet, ADR-0032), puis transmet les octets, sans les
// déchiffrer, vers le socket Unix de l'API, précédés d'un en-tête PROXY v2. Aucun
// état applicatif, aucun secret, aucune logique d'authentification.
package relay

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/mgmtnet"
	"github.com/Cloison-OS/cloisonos/internal/proxyproto"
)

// Bornes des réglages : au-delà, refus au démarrage.
const (
	MaxConnsCap    = 4096
	MaxIdleCap     = 10 * time.Minute
	MaxLifetimeCap = time.Hour
)

// StartTimeout : délai par défaut du premier octet du client (début de la
// poignée de main TLS), décision du 2026-12-27. L'API borne de son côté la
// poignée de main entière au même délai (listener.HandshakeTimeout).
const StartTimeout = 5 * time.Second

// Motifs de refus, comptés puis journalisés par lots.
const (
	RejectOrigin   = "origin"     // origine hors des plages d'administration
	RejectLimit    = "limit"      // plafond global atteint
	RejectPerOrig  = "per_origin" // plafond par origine atteint
	RejectUpstream = "upstream"   // API injoignable
)

// Server relaie vers Upstream ; sûr pour un usage concurrent.
type Server struct {
	Upstream     string        // socket Unix de l'API
	MaxConns     int           // connexions simultanées, toutes origines
	MaxPerOrigin int           // connexions simultanées par adresse source
	Idle         time.Duration // inactivité maximale (dans les deux sens)
	// Start : délai du premier octet du client, en deçà de Idle ; 0 :
	// StartTimeout. Une connexion muette est fermée à son échéance.
	Start       time.Duration
	Lifetime    time.Duration // durée maximale d'une connexion
	DialTimeout time.Duration
	// Dial joint l'API ; nil : par le chemin Upstream. En mode capacité, un chemin ne
	// s'ouvre plus : UnixDialer fournit la connexion.
	Dial func() (net.Conn, error)

	mu        sync.Mutex
	active    int
	perOrigin map[netip.Addr]int
	rejects   counters
	served    atomic.Int64
}

// Validate vérifie les réglages.
func (s *Server) Validate() error {
	switch {
	case s.Upstream == "":
		return errors.New("relay : socket de l'API manquant")
	case s.MaxConns < 1 || s.MaxConns > MaxConnsCap:
		return errors.New("relay : plafond de connexions hors de [1, 4096]")
	case s.MaxPerOrigin < 1 || s.MaxPerOrigin > s.MaxConns:
		return errors.New("relay : plafond par origine hors de [1, plafond global]")
	case s.Idle <= 0 || s.Idle > MaxIdleCap:
		return errors.New("relay : inactivité hors de ]0, 10 min]")
	case s.Lifetime <= 0 || s.Lifetime > MaxLifetimeCap:
		return errors.New("relay : durée de vie hors de ]0, 1 h]")
	case s.Start < 0 || s.Start > s.Idle:
		return errors.New("relay : délai du premier octet hors de [0, inactivité]")
	}
	return nil
}

// ListenAddrs renvoie les adresses de l'interface admises comme adresses d'écoute :
// seulement celles des plages d'administration compilées (ADR-0032), jamais une
// adresse publique ni l'adresse non spécifiée.
func ListenAddrs(addrs []net.Addr, zone string) []netip.Addr {
	var out []netip.Addr
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(ipn.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		if ip.IsUnspecified() || !mgmtnet.Allowed(ip) {
			continue
		}
		if ip.Is6() && ip.IsLinkLocalUnicast() {
			ip = ip.WithZone(zone)
		}
		out = append(out, ip)
	}
	return out
}

func (s *Server) reject(reason string) { s.rejects.add(reason) }

// Rejections renvoie et remet à zéro les compteurs de refus (journal par lots).
func (s *Server) Rejections() map[string]int64 { return s.rejects.take() }

// counters compte les refus par motif.
type counters struct{ m sync.Map } // motif → *atomic.Int64

func (c *counters) add(reason string) {
	v, _ := c.m.LoadOrStore(reason, new(atomic.Int64))
	v.(*atomic.Int64).Add(1)
}

func (c *counters) take() map[string]int64 {
	out := map[string]int64{}
	c.m.Range(func(k, v any) bool {
		if n := v.(*atomic.Int64).Swap(0); n > 0 {
			out[k.(string)] = n
		}
		return true
	})
	return out
}

// Served renvoie le nombre de connexions relayées depuis le démarrage.
func (s *Server) Served() int64 { return s.served.Load() }

func (s *Server) acquire(a netip.Addr) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.perOrigin == nil {
		s.perOrigin = make(map[netip.Addr]int)
	}
	if s.active >= s.MaxConns {
		return RejectLimit
	}
	if s.perOrigin[a] >= s.MaxPerOrigin {
		return RejectPerOrig
	}
	s.active++
	s.perOrigin[a]++
	return ""
}

func (s *Server) release(a netip.Addr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.active--
	if s.perOrigin[a]--; s.perOrigin[a] <= 0 {
		delete(s.perOrigin, a)
	}
}

// Serve accepte les connexions de l'écouteur jusqu'à sa fermeture.
func (s *Server) Serve(l net.Listener) error {
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		go s.handle(c)
	}
}

func addrPort(a net.Addr) (netip.AddrPort, bool) {
	t, ok := a.(*net.TCPAddr)
	if !ok {
		return netip.AddrPort{}, false
	}
	ap := t.AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
}

// abort coupe une connexion refusée sans attente (RST si possible).
func abort(c net.Conn) {
	if t, ok := c.(interface{ SetLinger(int) error }); ok {
		_ = t.SetLinger(0)
	}
	_ = c.Close()
}

func (s *Server) handle(c net.Conn) {
	src, ok := addrPort(c.RemoteAddr())
	if !ok || !mgmtnet.Allowed(src.Addr()) {
		s.reject(RejectOrigin)
		abort(c)
		return
	}
	if r := s.acquire(src.Addr()); r != "" {
		s.reject(r)
		abort(c)
		return
	}
	defer s.release(src.Addr())

	dst, _ := addrPort(c.LocalAddr())
	dial := s.Dial
	if dial == nil {
		dial = func() (net.Conn, error) { return net.DialTimeout("unix", s.Upstream, s.DialTimeout) }
	}
	up, err := dial()
	if err != nil {
		s.reject(RejectUpstream)
		abort(c)
		return
	}
	if _, err := up.Write(proxyproto.Encode(src, dst)); err != nil {
		s.reject(RejectUpstream)
		up.Close()
		abort(c)
		return
	}
	s.served.Add(1)
	s.pipe(c, up)
}

// startTimeout : délai du premier octet du client, jamais au-delà de Idle.
func (s *Server) startTimeout() time.Duration {
	d := s.Start
	if d == 0 {
		d = StartTimeout
	}
	return min(d, s.Idle)
}

// pipe copie dans les deux sens. L'inactivité se mesure sur les deux sens à la
// fois : un sens silencieux pendant que l'autre transfère ne coupe rien. Avant le
// premier octet du client (a), le délai est celui de Start : une connexion qui
// n'entame pas sa poignée de main est fermée à son échéance.
func (s *Server) pipe(a, b net.Conn) {
	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	var once sync.Once
	closeAll := func() { once.Do(func() { a.Close(); b.Close() }) }
	life := time.AfterFunc(s.Lifetime, closeAll)
	defer life.Stop()

	var wg sync.WaitGroup
	cp := func(dst, src net.Conn, waitFirst bool) {
		defer wg.Done()
		buf := make([]byte, 32<<10)
		for {
			d := s.Idle
			if waitFirst {
				d = s.startTimeout()
			}
			_ = src.SetReadDeadline(time.Now().Add(d))
			n, err := src.Read(buf)
			if n > 0 {
				waitFirst = false
				last.Store(time.Now().UnixNano())
				_ = dst.SetWriteDeadline(time.Now().Add(s.Idle))
				if _, werr := dst.Write(buf[:n]); werr != nil {
					closeAll()
					return
				}
			}
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() && !waitFirst &&
					time.Since(time.Unix(0, last.Load())) < s.Idle {
					continue // l'autre sens est actif
				}
				if errors.Is(err, io.EOF) {
					if cw, ok := dst.(interface{ CloseWrite() error }); ok {
						_ = cw.CloseWrite() // demi-fermeture : l'autre sens continue
						return
					}
				}
				closeAll()
				return
			}
		}
	}
	wg.Add(2)
	go cp(b, a, true)
	go cp(a, b, false)
	wg.Wait()
	closeAll()
}
