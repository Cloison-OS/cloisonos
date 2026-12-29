// SPDX-License-Identifier: BSD-2-Clause

// Package status assemble l'état en lecture seule de l'appliance pour
// GET /api/v0/status (A38.2, cloisonos#57) : état global et état de chaque
// composant, rendus sans session avec le nom court (Public) ; version et flavor,
// heure (ADR-0030), DNS (ADR-0031) et identifiants, avec une session (Status).
//
// La route est publique : son coût ne dépend pas du nombre de requêtes. Les relevés
// se font en arrière-plan (Run, toutes les Period) et une requête ne lit que le
// dernier. Un composant n'est déclaré que si un relevé le mesure vraiment : dns et
// ntp, et enclaves, dans le détail seulement, quand le fichier d'état des Enclaves
// existe (health.go).
package status

import (
	"context"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/enclaves"
)

// Period : intervalle entre deux relevés ; un état rendu n'est jamais plus vieux,
// à la durée des sondes près (6 s au plus).
const Period = 10 * time.Second

// Components : état des composants rendus sans session, tous deux clés (health.go).
type Components struct {
	DNS string `json:"dns"`
	NTP string `json:"ntp"`
}

// DetailComponents : état des composants rendus avec une session, tous clés.
type DetailComponents struct {
	DNS string `json:"dns"`
	NTP string `json:"ntp"`
	// Enclaves : vide sans fichier d'état des Enclaves (image sans Enclaves).
	Enclaves string `json:"enclaves,omitempty"`
}

// Public est la réponse de GET /api/v0/status sans session : rien d'autre que l'état
// et le nom court.
type Public struct {
	Status     string     `json:"status"`
	Name       string     `json:"name"`
	Components Components `json:"components"`
}

// Status est la réponse de GET /api/v0/status avec une session.
type Status struct {
	Status     string           `json:"status"`
	Name       string           `json:"name"`
	Components DetailComponents `json:"components"`
	Product    string           `json:"product"`
	Version    string           `json:"version"`
	Flavor     string           `json:"flavor"`
	FreeBSD    string           `json:"freebsd"`
	Time       time.Time        `json:"time"`
	TimeSync   string           `json:"time_sync"` // "synchronized", "unsynchronized", "unknown"
	DNS        DNSResult        `json:"dns"`
	MachineID  string           `json:"machine_id,omitempty"`
	VMUUID     string           `json:"vm_uuid,omitempty"`
	// EnclavesCause : ce qui ne va pas dans les Enclaves, pour l'audit ; jamais rendu.
	EnclavesCause string `json:"-"`
}

// Public rend la part de l'état admise sans session. Chaque champ est recopié un à
// un : un champ ajouté à Status n'y entre jamais de lui-même. L'état global compte
// tous les composants, enclaves compris, sans dire lequel est en cause.
func (s Status) Public() Public {
	return Public{Status: s.Status, Name: s.Name, Components: Components{DNS: s.Components.DNS, NTP: s.Components.NTP}}
}

// Source relève l'état et garde le dernier relevé.
type Source struct {
	OSRelease string // /var/run/os-release
	// Flavor : flavor en vigueur (paquet flavor). Si elle est renseignée, elle
	// remplace la variante d'os-release, qui n'est qu'un affichage.
	Flavor        string
	DNSServer     string // 127.0.0.1:53, ou unix:chemin (relais DNS de mgmt)
	DNSProbe      string // nom résolu pour la sonde
	NTPSocket     string // socket d'observation du démon de temps ; vide : démon non mesuré
	MachineIDFile string // /etc/machine-id ; vide : identifiant non rendu
	VMUUID        string // UUID SMBIOS, déjà validé (ParseVMUUID) ; vide : non rendu

	EnclavesFile string // fichier d'état des Enclaves (enclavestate.Path) ; vide : non mesuré
	BootID       string // démarrage courant (kern.boot_id) ; un état relevé pendant un autre est périmé ; vide : non comparé

	// Changed est appelée quand l'état global, celui d'un composant ou la cause
	// d'un défaut des Enclaves change (journal d'audit) ; from est vide au premier relevé.
	Changed func(from string, now Status)

	// Fonctions remplaçables (tests) ; par défaut ProbeDNS, ntp_gettime(2),
	// probeDaemon, time.Now, os.Hostname.
	ProbeFunc  func(ctx context.Context, server, name string) DNSResult
	SyncFunc   func() (synced, known bool)
	DaemonFunc func(ctx context.Context, socket string) (stopped bool)
	NowFunc    func() time.Time
	HostFunc   func() (string, error)

	last atomic.Pointer[Status] // dernier relevé

	mu            sync.Mutex // un relevé à la fois ; protège les champs suivants
	dns, ntp, enc tracker
	encSeen       bool // fichier d'état des Enclaves déjà lu
}

func (s *Source) now() time.Time {
	if s.NowFunc != nil {
		return s.NowFunc()
	}
	return time.Now()
}

// Refresh fait un relevé et le garde. Hors des tests, seul Run l'appelle, après un
// premier relevé au démarrage : jamais une requête.
func (s *Source) Refresh(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	probe, kernel, stopped, host := s.ProbeFunc, s.SyncFunc, s.DaemonFunc, s.HostFunc
	if probe == nil {
		probe = ProbeDNS
	}
	if kernel == nil {
		kernel = kernelSync
	}
	if stopped == nil {
		stopped = daemonStopped
	}
	if host == nil {
		host = os.Hostname
	}

	st := &Status{DNS: probe(ctx, s.DNSServer, s.DNSProbe), MachineID: readMachineID(s.MachineIDFile), VMUUID: s.VMUUID}
	if h, err := host(); err == nil {
		st.Name = ShortName(h)
	}
	if f, err := os.Open(s.OSRelease); err == nil {
		m := ParseOSRelease(f)
		f.Close()
		st.Product, st.Version, st.Flavor, st.FreeBSD =
			m["NAME"], m["VERSION_ID"], m["VARIANT"], m["FREEBSD_VERSION"]
	}
	if s.Flavor != "" {
		st.Flavor = s.Flavor
	}
	switch synced, known := kernel(); {
	case !known:
		st.TimeSync = "unknown"
	case synced:
		st.TimeSync = "synchronized"
	default:
		st.TimeSync = "unsynchronized"
	}

	now := s.now()
	st.Components = DetailComponents{
		DNS: s.dns.next(dnsHealth(st.DNS.State), now),
		NTP: s.ntp.next(ntpHealth(st.TimeSync, stopped(ctx, s.NTPSocket)), now),
	}
	cond, cause := enclaves.Probe(s.EnclavesFile, s.BootID)
	if v, measured := enclavesHealth(cond, s.encSeen); measured {
		if cond == enclaves.Unmeasured {
			cause = "missing"
		}
		s.encSeen, st.EnclavesCause = true, cause
		st.Components.Enclaves = s.enc.next(v, now)
	}
	st.Status = overall(st.Components.DNS, st.Components.NTP, st.Components.Enclaves)

	old := s.last.Swap(st)
	if s.Changed != nil {
		switch {
		case old == nil:
			s.Changed("", *st)
		case old.Components != st.Components || old.EnclavesCause != st.EnclavesCause:
			s.Changed(old.Status, *st)
		}
	}
}

// Run refait un relevé toutes les Period, jusqu'à la fin de ctx.
func (s *Source) Run(ctx context.Context) {
	t := time.NewTicker(Period)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.Refresh(ctx)
		}
	}
}

// Get rend le dernier relevé, à l'heure de l'appel. Sans aucun relevé (tests), il en
// fait un : cloison-apid fait toujours le premier avant de servir.
func (s *Source) Get() Status {
	p := s.last.Load()
	if p == nil {
		s.Refresh(context.Background())
		p = s.last.Load()
	}
	st := *p
	st.Time = s.now().UTC().Truncate(time.Second)
	return st
}

// KernelSync dit si le noyau tient l'horloge pour synchronisée (ntp_gettime(2),
// sans privilège) ; known est faux si l'état est inconnu (hors FreeBSD). La
// console l'affiche à côté de l'heure (ADR-0029 § 3).
func KernelSync() (synced, known bool) { return kernelSync() }
