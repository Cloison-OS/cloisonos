// SPDX-License-Identifier: BSD-2-Clause

// Package status assemble l'état en lecture seule de l'appliance pour
// GET /api/v0/status : version et flavor, heure (ADR-0030), DNS (ADR-0031).
package status

import (
	"context"
	"os"
	"sync"
	"time"
)

// Status est la réponse de GET /api/v0/status.
type Status struct {
	Product  string    `json:"product"`
	Version  string    `json:"version"`
	Flavor   string    `json:"flavor"`
	FreeBSD  string    `json:"freebsd"`
	Time     time.Time `json:"time"`
	TimeSync string    `json:"time_sync"` // "synchronized", "unsynchronized", "unknown"
	DNS      DNSResult `json:"dns"`
}

// Source assemble l'état ; le résultat DNS est gardé CacheDNS pour ne pas
// interroger le résolveur à chaque appel.
type Source struct {
	OSRelease string // /var/run/os-release
	// Flavor : flavor en vigueur (paquet flavor). Si elle est renseignée, elle
	// remplace la variante d'os-release, qui n'est qu'un affichage.
	Flavor    string
	DNSServer string // 127.0.0.1:53
	DNSProbe  string // nom résolu pour la sonde
	CacheDNS  time.Duration

	// Fonctions remplaçables (tests) ; par défaut ProbeDNS, ntp_gettime(2), time.Now.
	ProbeFunc func(ctx context.Context, server, name string) DNSResult
	SyncFunc  func() (synced, known bool)
	NowFunc   func() time.Time

	mu    sync.Mutex
	dns   DNSResult
	dnsAt time.Time
}

func (s *Source) init() {
	if s.ProbeFunc == nil {
		s.ProbeFunc = ProbeDNS
	}
	if s.SyncFunc == nil {
		s.SyncFunc = kernelSync
	}
	if s.NowFunc == nil {
		s.NowFunc = time.Now
	}
	if s.CacheDNS == 0 {
		s.CacheDNS = time.Minute
	}
}

// Get renvoie l'état courant.
func (s *Source) Get(ctx context.Context) Status {
	s.mu.Lock()
	s.init()
	now := s.NowFunc()
	if s.dnsAt.IsZero() || now.Sub(s.dnsAt) >= s.CacheDNS {
		s.dns = s.ProbeFunc(ctx, s.DNSServer, s.DNSProbe)
		s.dnsAt = now
	}
	st := Status{Time: now.UTC().Truncate(time.Second), DNS: s.dns}
	s.mu.Unlock()

	if f, err := os.Open(s.OSRelease); err == nil {
		m := ParseOSRelease(f)
		f.Close()
		st.Product, st.Version, st.Flavor, st.FreeBSD =
			m["NAME"], m["VERSION_ID"], m["VARIANT"], m["FREEBSD_VERSION"]
	}
	if s.Flavor != "" {
		st.Flavor = s.Flavor
	}
	switch synced, known := s.SyncFunc(); {
	case !known:
		st.TimeSync = "unknown"
	case synced:
		st.TimeSync = "synchronized"
	default:
		st.TimeSync = "unsynchronized"
	}
	return st
}

// KernelSync dit si le noyau tient l'horloge pour synchronisée (ntp_gettime(2),
// sans privilège) ; known est faux si l'état est inconnu (hors FreeBSD). La
// console l'affiche à côté de l'heure (ADR-0029 § 3).
func KernelSync() (synced, known bool) { return kernelSync() }
