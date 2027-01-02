// SPDX-License-Identifier: BSD-2-Clause

// Package netapply tient, pour l'API, la configuration enregistrée des alias et des cases
// (ADR-0037) et la fait appliquer à chaud par cloison-pfd.
//
// L'ordre ne varie pas : la configuration est écrite d'abord, appliquée ensuite. Si
// l'application échoue, elle est rejouée ; le relevé de cloison-enclave, aussitôt puis chaque
// minute, remet de son côté le filtrage en accord avec la configuration, mais seul cloison-pfd
// coupe les connexions déjà ouvertes que la classe refuse.
package netapply

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/Cloison-OS/cloisonos/internal/atomicfile"
	"github.com/Cloison-OS/cloisonos/internal/audit"
	"github.com/Cloison-OS/cloisonos/internal/enclavestate"
	"github.com/Cloison-OS/cloisonos/internal/netclass"
	"github.com/Cloison-OS/cloisonos/internal/pfd"
)

// served : seule Enclave que sert cloison-pfd dans le MVP, edge.
const served = 2

// Délais avant de rejouer une application en échec, doublés à chaque fois.
const (
	retryMin = time.Second
	retryMax = time.Minute
)

// PF est ce que le Manager demande à cloison-pfd (*pfd.Client le fournit).
type PF interface {
	SetClass(ctx context.Context, enclave uint32, iface string, class pfd.Class, entries []pfd.ClassEntry) error
}

var (
	// ErrUnavailable : configuration refusée ou absente, et rien de publié pour la remplacer.
	ErrUnavailable = errors.New("configuration réseau indisponible")
	// ErrNotSaved : écriture en échec ; rien n'a été appliqué.
	ErrNotSaved = errors.New("configuration réseau non enregistrée")
)

// Manager sert la configuration à l'API. Un seul par fichier.
type Manager struct {
	Path      string // configuration enregistrée (netclass.DefaultConfig)
	Published string // filtrage publié par cloison-enclave (enclavestate.NetworkPath)
	BootID    string // démarrage courant : une publication d'un autre est ignorée
	PF        PF
	Audit     audit.Logger

	write sync.Mutex // une modification à la fois, de la lecture à l'écriture

	mu          sync.Mutex
	sent        map[target]string // contenu accepté par cloison-pfd
	failed      map[target]string // cause du dernier échec
	refused     string            // cause du refus de la configuration
	asked, done uint64            // passes demandées, passes finies
	wake        chan struct{}
	pass        chan struct{} // fermé à la fin de chaque passe
}

type target struct {
	iface string
	class netclass.Class
}

// View est un relevé cohérent : la politique en vigueur et ce que publie cloison-enclave.
type View struct {
	Policy *netclass.Policy
	// Net : nil si rien n'est publié pour ce démarrage ; règles et cases déclarées sont
	// alors inconnues.
	Net *enclavestate.Network
}

// Network lit la publication de cloison-enclave ; nil si elle est absente ou d'un autre
// démarrage.
func (m *Manager) Network() (*enclavestate.Network, error) {
	n, err := enclavestate.LoadNetwork(m.Published)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil, nil
	case err != nil:
		return nil, err
	case m.BootID != "" && n.BootID != "" && n.BootID != m.BootID:
		return nil, nil
	}
	return n, nil
}

// View lit la configuration. Refusée ou disparue, elle laisse place à celle que
// cloison-enclave applique : la prochaine modification la réparera.
func (m *Manager) View() (*View, error) {
	n, nerr := m.Network()
	p, err := netclass.Load(m.Path)
	reason := ""
	if err != nil {
		if n == nil {
			return nil, errors.Join(ErrUnavailable, err, nerr)
		}
		if p, nerr = n.Applied.Policy(); nerr != nil {
			return nil, errors.Join(ErrUnavailable, err, nerr)
		}
		// Absente et jamais écrite : rien à signaler.
		if c := p.Config(); !errors.Is(err, os.ErrNotExist) || len(c.Aliases)+len(c.Interfaces)+len(c.Perimeters) > 0 {
			reason = err.Error()
		}
	}
	m.mu.Lock()
	changed := reason != m.refused
	m.refused = reason
	m.mu.Unlock()
	if changed && reason != "" {
		audit.Alert(m.Audit, "network.config.refused", "reason", reason, "applied", "published")
	}
	return &View{Policy: p, Net: n}, nil
}

// Update modifie la configuration : edit reçoit celle en vigueur et la change, ou la
// refuse. dry : tout est contrôlé, rien n'est écrit. Le relevé rendu porte la nouvelle
// politique. Un refus de netclass est rendu tel quel (netclass.Refusal).
func (m *Manager) Update(dry bool, edit func(*View, *netclass.Config) error) (*View, error) {
	m.write.Lock()
	defer m.write.Unlock()
	v, err := m.View()
	if err != nil {
		return nil, err
	}
	c := v.Policy.Config()
	if err := edit(v, &c); err != nil {
		return nil, err
	}
	b, p, err := c.Encode()
	if err != nil {
		return nil, err
	}
	if !dry {
		err := atomicfile.Write(m.Path, b, 0o600)
		m.kick() // même en échec : le fichier a pu être remplacé
		if err != nil {
			return nil, errors.Join(ErrNotSaved, err)
		}
	}
	return &View{Policy: p, Net: v.Net}, nil
}

func (m *Manager) init() {
	if m.wake == nil {
		m.wake, m.pass = make(chan struct{}, 1), make(chan struct{})
		m.sent, m.failed = map[target]string{}, map[target]string{}
	}
}

// kick demande une passe.
func (m *Manager) kick() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.init()
	m.asked++
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// Wait attend la fin d'une passe commencée après la dernière modification, ou max.
func (m *Manager) Wait(ctx context.Context, max time.Duration) {
	ctx, cancel := context.WithTimeout(ctx, max)
	defer cancel()
	m.mu.Lock()
	m.init()
	want := m.asked
	for m.done < want {
		pass := m.pass
		m.mu.Unlock()
		select {
		case <-pass:
		case <-ctx.Done():
			return
		}
		m.mu.Lock()
	}
	m.mu.Unlock()
}

// Run applique la configuration : au démarrage de l'API, qui a pu s'arrêter entre une
// écriture et son application, à chaque modification, après un échec, et au moins toutes
// les retryMax : une interface a pu être attribuée ou déclarée autrement.
func (m *Manager) Run(ctx context.Context) {
	m.kick()
	delay := retryMin
	retry := time.NewTimer(0)
	<-retry.C
	for {
		select {
		case <-ctx.Done():
			return
		case <-m.wake:
			delay = retryMin
		case <-retry.C:
		}
		if m.apply(ctx) {
			delay = retryMax
		}
		retry.Reset(delay)
		delay = min(2*delay, retryMax)
	}
}

// apply envoie à cloison-pfd les classes dont il n'a pas accepté le contenu voulu ; faux
// s'il en reste.
func (m *Manager) apply(ctx context.Context) bool {
	m.mu.Lock()
	seq := m.asked
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		m.done = max(m.done, seq)
		close(m.pass)
		m.pass = make(chan struct{})
		m.mu.Unlock()
	}()
	v, err := m.View()
	if err != nil || v.Net == nil {
		return false // rien de publié encore : interfaces inconnues
	}
	ok := true
	for _, w := range v.wanted() {
		m.mu.Lock()
		text, known := m.sent[w.target]
		m.mu.Unlock()
		if known && text == w.text {
			continue
		}
		err := m.PF.SetClass(ctx, served, w.iface, pfd.Class(w.class), w.entries)
		m.settle(w, err)
		ok = ok && err == nil
	}
	return ok
}

// settle retient l'issue d'un envoi, et porte à l'audit ce qui change.
func (m *Manager) settle(w want, err error) {
	m.mu.Lock()
	old := m.failed[w.target]
	reason := ""
	if err == nil {
		m.sent[w.target] = w.text
		delete(m.failed, w.target)
	} else {
		// La requête a pu agir en partie : l'état de la table n'est plus connu.
		reason = printable(err.Error())
		delete(m.sent, w.target)
		m.failed[w.target] = reason
	}
	m.mu.Unlock()
	kv := []string{"interface", w.iface, "class", string(w.class)}
	switch {
	case err == nil:
		m.Audit.Event("network.class.applied", kv...)
	case reason != old:
		audit.Alert(m.Audit, "network.class.failed", append(kv, "reason", reason)...)
	}
}

type want struct {
	target
	text    string
	entries []pfd.ClassEntry
}

// wanted rend le contenu voulu de chaque classe des interfaces servies.
func (v *View) wanted() []want {
	var out []want
	for _, i := range v.Net.Interfaces {
		if i.Enclave != served {
			continue
		}
		blocks := v.Policy.Blocks(i.Name, i.Declared)
		for _, c := range netclass.Classes() {
			w := want{target: target{i.Name, c}}
			if blocks.Refuses(c) {
				t := v.Policy.Aliases.Table(c)
				w.text = t.Lines()
				for _, e := range t {
					w.entries = append(w.entries, pfd.ClassEntry{Prefix: e.Prefix, Not: e.Not})
				}
			}
			out = append(out, w)
		}
	}
	return out
}

// États de l'application d'une configuration.
const (
	Applied  = "applied"  // en vigueur, connexions refusées coupées
	Pending  = "pending"  // en cours
	Failed   = "failed"   // en échec, rejouée ; le relevé de cloison-enclave pose le filtrage
	Periodic = "periodic" // posée par le relevé de cloison-enclave, sans coupure
)

// Application dit où en est l'application du relevé sur une interface, ou sur toutes si
// iface est vide, avec la cause d'un échec. Vide si les interfaces sont inconnues.
func (m *Manager) Application(v *View, iface string) (state, cause string) {
	if v.Net == nil {
		return "", ""
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	state = Periodic
	for _, w := range v.wanted() {
		if iface != "" && w.iface != iface {
			continue
		}
		if state == Periodic {
			state = Applied
		}
		if reason := m.failed[w.target]; reason != "" {
			return Failed, w.iface + ", " + string(w.class) + " : " + reason
		}
		if text, ok := m.sent[w.target]; !ok || text != w.text {
			state = Pending
		}
	}
	return state, ""
}

// printable borne un texte et en remplace ce qui ne s'affiche pas : la cause d'un échec
// peut venir du pfctl de la jail.
func printable(s string) string {
	r := []rune(strings.ToValidUTF8(s, "?"))
	r = r[:min(len(r), 200)]
	for i := range r {
		if !unicode.IsPrint(r[i]) {
			r[i] = '?'
		}
	}
	return string(r)
}

// Blocks rend les cases effectives d'une interface ; faux si elle n'est pas connue, ou
// n'en a pas (lien entre Enclaves).
func (v *View) Blocks(iface string) (netclass.Blocks, bool) {
	if v.Net == nil {
		return netclass.Blocks{}, false
	}
	i, ok := v.Net.Find(iface)
	if !ok {
		return netclass.Blocks{}, false
	}
	return v.Policy.Blocks(iface, i.Declared).Effective(), true
}

// Addressing est l'adressage d'une interface, vu de l'API.
type Addressing struct {
	// Wanted : celui que l'API montre et modifie, demandé ou en vigueur.
	Wanted netclass.Addressing
	State  string // états d'enclavestate, ou Pending
	Detail string
	// AppliedAt et Deadline : essai en cours seulement.
	AppliedAt, Deadline time.Time
}

// Addressing rend l'adressage d'une interface ; faux s'il n'est pas connu. Un changement que
// cloison-enclave n'a pas encore traité est en attente ; annulé, il laisse place à
// l'adressage en vigueur.
func (v *View) Addressing(iface string) (Addressing, bool) {
	if v.Net == nil {
		return Addressing{}, false
	}
	i, ok := v.Net.Find(iface)
	if !ok || i.Addressing == nil {
		return Addressing{}, false
	}
	p := i.Addressing
	want, saved := v.Policy.Addressing(iface)
	if saved && want.Change != p.Change {
		return Addressing{Wanted: want, State: Pending}, true
	}
	if saved && want.Confirmed && p.State == enclavestate.AddressingUnconfirmed {
		return Addressing{Wanted: p.InForce, State: enclavestate.AddressingApplied}, true // au prochain relevé
	}
	return Addressing{Wanted: p.InForce, State: p.State, Detail: p.Detail, AppliedAt: p.AppliedAt, Deadline: p.Deadline}, true
}

// Neighbors rend l'interface nommée et les autres, telles que les contrôles d'adressage les
// voient : adresses voulues et adresses constatées.
func (v *View) Neighbors(iface string) (self netclass.Neighbor, others []netclass.Neighbor) {
	if v.Net == nil {
		return self, nil
	}
	for _, i := range v.Net.Interfaces {
		n := netclass.Neighbor{Name: i.Name, Scope: netclass.Scope{Enclave: i.Enclave}, Addresses: slices.Clone(i.Addresses)}
		if a, ok := v.Addressing(i.Name); ok {
			n.Addresses = append(n.Addresses, a.Wanted.Prefixes()...)
			n.Scope = a.Wanted.Scope(i.Enclave, i.Name)
			n.Gateway4, n.Gateway6 = a.Wanted.IPv4.Gateway != "", a.Wanted.IPv6.Gateway != ""
		}
		if i.Name == iface {
			self = n
		} else {
			others = append(others, n)
		}
	}
	return self, others
}

// Site rend ce qu'une Enclave offre à ses Perimeters, avec l'adressage voulu ; Net non nil.
func (v *View) Site(enclave uint32) *netclass.Site {
	s := v.Net.Site(enclave)
	for n := range s.LANs {
		l := &s.LANs[n]
		a, ok := v.Addressing(l.Name)
		if !ok {
			continue
		}
		if l.Networks, l.FIB = a.Wanted.Prefixes(), 0; a.Wanted.OwnFIB(enclave) {
			l.FIB = n + 1 // le rang, comme cloison-enclave
		}
		for _, p := range l.Networks {
			if !slices.Contains(s.Addresses, p.Addr()) {
				s.Addresses = append(s.Addresses, p.Addr())
			}
		}
	}
	return s
}

// Perimeter rend ce que cloison-enclave dit d'un Perimeter : sa version enregistrée, en place
// ou en échec ; à défaut, en attente. Le constat est vide s'il n'en dit rien.
func (v *View) Perimeter(p *netclass.Perimeter) (state, detail string, seen enclavestate.Perimeter) {
	for _, o := range v.Net.Perimeters {
		if o.Enclave == p.Enclave && o.ID == p.ID && o.UUID == p.UUID {
			if seen = o; o.Version == p.Version {
				return o.State, o.Detail, o
			}
		}
	}
	return Pending, "", seen
}

// Modified dit si des membres sont enregistrés pour un alias.
func (v *View) Modified(alias string) bool {
	return slices.ContainsFunc(v.Policy.Config().Aliases, func(c netclass.Change) bool { return c.Name == alias })
}
