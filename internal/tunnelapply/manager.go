// SPDX-License-Identifier: BSD-2-Clause

// Package tunnelapply applique les règles de pare-feu automatiques des tunnels
// d'une Enclave (ADR-0034) : il fait calculer les règles par internal/tunnelrules,
// les fait charger par cloison-pfd (internal/pfd), résout les pairs désignés par
// un nom DNS (internal/peerdns) et tient leur alias à jour à l'expiration de la
// durée de vie de la réponse. Chaque changement est journalisé dans l'audit.
//
// Le paquet ne détient aucun privilège : seul cloison-pfd touche à pf, et il
// refuse tout ce que le générateur n'écrit pas.
package tunnelapply

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/audit"
	"github.com/Cloison-OS/cloisonos/internal/peerdns"
	"github.com/Cloison-OS/cloisonos/internal/tunnelrules"
)

// PF est ce que le Manager demande à cloison-pfd (*pfd.Client le fournit).
type PF interface {
	Check(ctx context.Context, anchor, text string) error
	Load(ctx context.Context, anchor, text string) error
	Flush(ctx context.Context, anchor string) error
	Replace(ctx context.Context, anchor, table, prefixes string) error
	Expire(ctx context.Context, anchor, table string, seconds int) error
	LimitAnchors(ctx context.Context, n int) error
}

// Valeurs par défaut, PROPOSÉES.
const (
	// DefaultMinTTL : plancher de la durée de vie d'une réponse DNS, pour qu'un nom
	// à durée de vie nulle ou très courte ne fasse pas interroger le résolveur en
	// boucle.
	DefaultMinTTL = 30 * time.Second
	// DefaultMaxTTL : plafond ; un nom est revu au moins une fois par heure.
	DefaultMaxTTL = time.Hour
	// DefaultRetryMin et DefaultRetryMax : délai avant un nouvel essai après un
	// échec de résolution, doublé à chaque échec.
	DefaultRetryMin = 30 * time.Second
	DefaultRetryMax = 10 * time.Minute
	// DefaultAlertAfter : échecs consécutifs avant l'alerte (30 s + 60 s après le
	// premier), pour qu'un raté isolé du résolveur n'alerte personne.
	DefaultAlertAfter = 3
	// DefaultExpireEvery : période de purge des tables overload.
	DefaultExpireEvery = time.Minute
)

// Manager tient les règles automatiques des tunnels d'une Enclave, donc d'une
// instance de pf. Apply reçoit l'état déclaré complet ; Run tient les alias à
// jour. Les méthodes peuvent être appelées de plusieurs goroutines.
type Manager struct {
	Enclave tunnelrules.Enclave // identifiant numérique, UUID et nom
	PF      PF
	DNS     peerdns.Resolver // nil : un nom DNS dans remote est refusé
	Audit   audit.Logger
	Options tunnelrules.Options

	MinTTL, MaxTTL     time.Duration // zéro : valeurs par défaut
	RetryMin, RetryMax time.Duration
	ExpireEvery        time.Duration
	// AlertAfter : nombre d'échecs de résolution consécutifs d'un nom avant l'alerte
	// (zéro : DefaultAlertAfter). Une alerte par panne, pas une par essai.
	AlertAfter int
	Now        func() time.Time // nil : time.Now

	mu      sync.Mutex
	tunnels map[string]*entry // par UUID
	ids     map[string]uint32 // identifiant numérique de chaque UUID connu, pour l'audit
	limit   int               // limite d'ancres demandée à pf (0 : jamais demandée)
	wake    chan struct{}     // réveille Run après Apply
}

// entry : un tunnel appliqué.
type entry struct {
	decl      tunnelrules.Tunnel // tel que déclaré, noms DNS compris
	names     map[string]*peer   // noms DNS du champ remote, en minuscules
	rules     tunnelrules.TunnelRules
	text      string // texte chargé dans l'ancre du tunnel
	probeText string // texte chargé dans l'ancre de la sonde
}

// peer : un nom DNS et sa dernière résolution réussie.
type peer struct {
	addrs    []netip.Addr
	resolved time.Time // dernière réussite
	next     time.Time // prochaine résolution
	failures int       // échecs depuis la dernière réussite
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func dflt(v, d time.Duration) time.Duration {
	if v > 0 {
		return v
	}
	return d
}

// fields complète les champs d'un événement : l'Enclave et le tunnel parent y
// figurent sous leurs deux notations, identifiant numérique et UUID (ADR-0034,
// révision du 2026-12-24, § 1).
func (m *Manager) fields(kv []string) []string {
	out := []string{"enclave", m.Enclave.Name, "enclave_id", strconv.FormatUint(uint64(m.Enclave.ID), 10), "enclave_uuid", m.Enclave.UUID}
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i] == "parent" {
			out = append(out, "parent_id", strconv.FormatUint(uint64(m.ids[kv[i+1]]), 10), "parent_uuid", kv[i+1])
			continue
		}
		out = append(out, kv[i], kv[i+1])
	}
	return out
}

func (m *Manager) event(name string, kv ...string) {
	if m.Audit != nil {
		m.Audit.Event(name, m.fields(kv)...)
	}
}

func (m *Manager) alert(name string, kv ...string) {
	if m.Audit != nil {
		audit.Alert(m.Audit, name, m.fields(kv)...)
	}
}

// isName : l'élément de remote est-il un nom DNS ? Une adresse, un préfixe ou "*"
// ne le sont pas ; le reste est laissé au générateur, qui le refuse.
func isName(r string) bool {
	r = strings.TrimSpace(r)
	if r == "*" || strings.Contains(r, "/") {
		return false
	}
	if _, err := netip.ParseAddr(r); err == nil {
		return false
	}
	return peerdns.ValidName(r)
}

func key(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}

// resolved renvoie le tunnel tel que le générateur l'attend : les noms DNS y sont
// remplacés par leurs adresses.
func resolved(t tunnelrules.Tunnel, names map[string]*peer) tunnelrules.Tunnel {
	remote := make([]string, 0, len(t.Remote))
	for _, r := range t.Remote {
		if p, ok := names[key(r)]; ok && isName(r) {
			for _, a := range p.addrs {
				remote = append(remote, a.String())
			}
			continue
		}
		remote = append(remote, r)
	}
	t.Remote = remote
	return t
}

// lookup résout un nom dans la famille de la terminaison du tunnel.
func (m *Manager) lookup(ctx context.Context, t tunnelrules.Tunnel, name string) (peerdns.Answer, error) {
	ans, err := m.DNS.Lookup(ctx, name, t.Local.Is6())
	if err != nil {
		return peerdns.Answer{}, err
	}
	if len(ans.Addrs) == 0 {
		return peerdns.Answer{}, peerdns.ErrNotFound
	}
	// Ordre stable : deux réponses de même contenu sont égales.
	ans.Addrs = slices.Clone(ans.Addrs)
	slices.SortFunc(ans.Addrs, func(a, b netip.Addr) int { return a.Compare(b) })
	ans.Addrs = slices.Compact(ans.Addrs)
	return ans, nil
}

func family(t tunnelrules.Tunnel) string {
	if t.Local.Is6() {
		return "inet6"
	}
	return "inet"
}

// ttl borne la durée de vie d'une réponse.
func (m *Manager) ttl(d time.Duration) time.Duration {
	return min(max(d, dflt(m.MinTTL, DefaultMinTTL)), dflt(m.MaxTTL, DefaultMaxTTL))
}

// Apply rend pf conforme aux tunnels déclarés de l'Enclave : il charge les ancres
// nouvelles ou modifiées et vide celles des tunnels disparus. Une déclaration
// incohérente est refusée (tunnelrules.ErrInvalid) et rien n'est appliqué : nom
// qui ne se résout pas, règles que pfctl n'accepte pas, trop de tunnels.
func (m *Manager) Apply(ctx context.Context, tunnels []tunnelrules.Tunnel) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()

	// Noms DNS : une résolution déjà connue pour ce tunnel est gardée, avec son
	// échéance ; un nom nouveau doit se résoudre maintenant.
	// Identifiants numériques : jamais réutilisés, donc jamais changés pour un UUID
	// connu. Ils sont notés d'abord, l'audit des refus en ayant besoin.
	if m.ids == nil {
		m.ids = map[string]uint32{}
	}
	for _, t := range tunnels {
		if old, ok := m.tunnels[t.UUID]; ok && old.decl.ID != t.ID {
			return fmt.Errorf("%w : tunnel %s : identifiant numérique %d, déjà connu sous %d", tunnelrules.ErrInvalid, t.UUID, t.ID, old.decl.ID)
		}
	}
	for _, t := range tunnels {
		if _, ok := m.tunnels[t.UUID]; !ok {
			m.ids[t.UUID] = t.ID
		}
	}
	names := make(map[string]map[string]*peer, len(tunnels))
	gen := make([]tunnelrules.Tunnel, 0, len(tunnels))
	var fresh []func()
	for _, t := range tunnels {
		ps := map[string]*peer{}
		for _, r := range t.Remote {
			if !isName(r) {
				continue
			}
			k := key(r)
			if _, dup := ps[k]; dup {
				continue
			}
			if old, ok := m.tunnels[t.UUID]; ok && old.decl.Local.Is6() == t.Local.Is6() && old.names[k] != nil {
				ps[k] = old.names[k]
				continue
			}
			if m.DNS == nil {
				return fmt.Errorf("%w : tunnel %s : nom DNS %q dans remote, sans résolveur configuré", tunnelrules.ErrInvalid, t.UUID, k)
			}
			ans, err := m.lookup(ctx, t, k)
			if err != nil {
				m.event("tunnel.alias.resolve_failed", "parent", t.UUID, "name", k, "family", family(t), "reason", err.Error(), "kept", "0")
				return fmt.Errorf("%w : tunnel %s : nom DNS %q non résolu (%s) : %v", tunnelrules.ErrInvalid, t.UUID, k, family(t), err)
			}
			ps[k] = &peer{addrs: ans.Addrs, resolved: now, next: now.Add(m.ttl(ans.TTL))}
			uuid, fam, n, d := t.UUID, family(t), len(ans.Addrs), m.ttl(ans.TTL)
			fresh = append(fresh, func() {
				m.event("tunnel.alias.resolved", "parent", uuid, "name", k, "family", fam,
					"addresses", strconv.Itoa(n), "ttl", strconv.Itoa(int(d.Seconds())))
				for _, a := range ps[k].addrs {
					m.event("tunnel.alias.address", "parent", uuid, "name", k, "op", "added", "address", a.String())
				}
			})
		}
		names[t.UUID] = ps
		gen = append(gen, resolved(t, ps))
	}

	er, err := tunnelrules.Generate(m.Enclave, gen, m.Options)
	if err != nil {
		return err
	}

	// Ce qui change : texte différent de celui qui est chargé.
	type change struct {
		tr           tunnelrules.TunnelRules
		text, probe  string
		tunnel, prob bool
	}
	var changes []change
	for _, tr := range er.Tunnels {
		c := change{tr: tr, text: tr.Text(), probe: tr.ProbeText()}
		old := m.tunnels[tr.Parent]
		c.tunnel = old == nil || old.text != c.text
		c.prob = old == nil || old.probeText != c.probe
		if c.tunnel || c.prob {
			changes = append(changes, c)
		}
	}
	// Analyse de tout par pfctl -n avant la première application.
	for _, c := range changes {
		if c.tunnel {
			if err := m.PF.Check(ctx, c.tr.Anchor, c.text); err != nil {
				return m.refused(c.tr.Parent, c.tr.Anchor, err)
			}
		}
		if c.prob {
			if err := m.PF.Check(ctx, c.tr.ProbeAnchor, c.probe); err != nil {
				return m.refused(c.tr.Parent, c.tr.ProbeAnchor, err)
			}
		}
	}
	for _, f := range fresh {
		f()
	}

	// Limite des ancres : relevée avant de charger, jamais abaissée. Elle est
	// redemandée à chaque passage, un rechargement du jeu de règles principal
	// remettant les limites de pf à leurs valeurs de pf.conf.
	if want := max(er.AnchorLimit, m.limit); want > tunnelrules.DefaultAnchorLimit {
		if err := m.PF.LimitAnchors(ctx, want); err != nil {
			return fmt.Errorf("limite des ancres de pf (%d) : %w", want, err)
		}
		if want != m.limit {
			m.event("pf.limit.anchors", "value", strconv.Itoa(want), "tunnels", strconv.Itoa(len(er.Tunnels)))
		}
		m.limit = want
	}

	if m.tunnels == nil {
		m.tunnels = map[string]*entry{}
	}
	defer m.poke()
	decl := make(map[string]tunnelrules.Tunnel, len(tunnels))
	for _, t := range tunnels {
		decl[t.UUID] = t
	}
	// En cas de panne en cours de route, l'état décrit ce qui est réellement chargé :
	// un nouvel Apply reprend là où celui-ci s'est arrêté.
	for _, c := range changes {
		e := m.tunnels[c.tr.Parent]
		if e == nil {
			e = &entry{}
		}
		if c.tunnel {
			if err := m.PF.Load(ctx, c.tr.Anchor, c.text); err != nil {
				return m.failed(c.tr.Parent, c.tr.Anchor, err)
			}
			e.text = c.text
			e.decl, e.names, e.rules = decl[c.tr.Parent], names[c.tr.Parent], c.tr
			m.tunnels[c.tr.Parent] = e
			m.event("tunnel.rules.loaded", "parent", c.tr.Parent, "anchor", c.tr.Anchor, "mode", mode(c.tr),
				"sources", strconv.Itoa(len(c.tr.Sources)))
		}
		if c.prob {
			if err := m.PF.Load(ctx, c.tr.ProbeAnchor, c.probe); err != nil {
				return m.failed(c.tr.Parent, c.tr.ProbeAnchor, err)
			}
			e.probeText = c.probe
			e.decl, e.names, e.rules = decl[c.tr.Parent], names[c.tr.Parent], c.tr
			m.tunnels[c.tr.Parent] = e
			m.event("tunnel.rules.loaded", "parent", c.tr.Parent, "anchor", c.tr.ProbeAnchor, "mode", "probe")
		}
	}
	for _, tr := range er.Tunnels {
		e := m.tunnels[tr.Parent]
		e.decl, e.names, e.rules = decl[tr.Parent], names[tr.Parent], tr
	}

	// Tunnels disparus : leurs deux ancres sont vidées.
	for uuid, e := range m.tunnels {
		if _, ok := decl[uuid]; ok {
			continue
		}
		for _, a := range []string{e.rules.Anchor, e.rules.ProbeAnchor} {
			if err := m.PF.Flush(ctx, a); err != nil {
				return m.failed(uuid, a, err)
			}
			m.event("tunnel.rules.flushed", "parent", uuid, "anchor", a)
		}
		delete(m.tunnels, uuid)
		delete(m.ids, uuid)
	}
	return nil
}

func mode(tr tunnelrules.TunnelRules) string {
	if tr.Any {
		return "any"
	}
	return "alias"
}

func (m *Manager) refused(parent, anchor string, err error) error {
	m.event("tunnel.rules.refused", "parent", parent, "anchor", anchor, "reason", err.Error())
	return fmt.Errorf("%w : tunnel %s : règles de l'ancre %s refusées : %v", tunnelrules.ErrInvalid, parent, anchor, err)
}

func (m *Manager) failed(parent, anchor string, err error) error {
	m.event("tunnel.rules.failed", "parent", parent, "anchor", anchor, "reason", err.Error())
	return fmt.Errorf("tunnel %s : ancre %s : %w", parent, anchor, err)
}

// Refresh résout de nouveau les noms dont la durée de vie est échue et remplace le
// contenu des alias qui changent, sans recharger les règles. Un échec de
// résolution garde les adresses connues et programme un nouvel essai.
func (m *Manager) Refresh(ctx context.Context) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	uuids := make([]string, 0, len(m.tunnels))
	for u := range m.tunnels {
		uuids = append(uuids, u)
	}
	slices.Sort(uuids)
	for _, u := range uuids {
		e := m.tunnels[u]
		changed := false
		ks := make([]string, 0, len(e.names))
		for k := range e.names {
			ks = append(ks, k)
		}
		slices.Sort(ks)
		previous := map[string]peer{} // noms dont les adresses changent
		recovered := map[string]int{} // noms de nouveau résolus après une alerte
		// Fin de panne : dite une fois l'alias réellement à jour.
		recover := func(skip map[string]peer) {
			for _, k := range ks {
				if n, ok := recovered[k]; ok {
					if _, failed := skip[k]; !failed {
						m.event("tunnel.alias.recovered", "parent", u, "name", k, "family", family(e.decl), "failures", strconv.Itoa(n))
					}
				}
			}
		}
		for _, k := range ks {
			p := e.names[k]
			if p.next.After(now) {
				continue
			}
			ans, err := m.lookup(ctx, e.decl, k)
			if err != nil {
				m.retry(e, k, now, err)
				continue
			}
			if !slices.Equal(p.addrs, ans.Addrs) {
				previous[k], changed = *p, true
			}
			if p.failures >= m.alertAfter() {
				recovered[k] = p.failures
			}
			p.addrs, p.resolved, p.next, p.failures = ans.Addrs, now, now.Add(m.ttl(ans.TTL)), 0
		}
		if !changed {
			recover(nil)
			continue
		}
		if err := m.replace(ctx, e); err != nil {
			// Adresses refusées par le générateur, ou table non remplacée : pf garde
			// l'ancien contenu, l'état aussi.
			for k, old := range previous {
				*e.names[k] = old
				m.retry(e, k, now, err)
			}
			recover(previous)
			continue
		}
		recover(nil)
		for _, k := range ks {
			prev, ok := previous[k]
			if !ok {
				continue
			}
			old := prev.addrs
			p := e.names[k]
			m.event("tunnel.alias.updated", "parent", u, "alias", e.rules.Alias, "name", k, "family", family(e.decl),
				"addresses", strconv.Itoa(len(p.addrs)), "ttl", strconv.Itoa(int(p.next.Sub(now).Seconds())))
			for _, a := range p.addrs {
				if !slices.Contains(old, a) {
					m.event("tunnel.alias.address", "parent", u, "name", k, "op", "added", "address", a.String())
				}
			}
			for _, a := range old {
				if !slices.Contains(p.addrs, a) {
					m.event("tunnel.alias.address", "parent", u, "name", k, "op", "removed", "address", a.String())
				}
			}
		}
	}
}

// retry note un échec et programme le prochain essai.
func (m *Manager) retry(e *entry, k string, now time.Time, err error) {
	p := e.names[k]
	p.failures++
	d := dflt(m.RetryMin, DefaultRetryMin)
	for i := 1; i < p.failures && d < dflt(m.RetryMax, DefaultRetryMax); i++ {
		d *= 2
	}
	d = min(d, dflt(m.RetryMax, DefaultRetryMax))
	p.next = now.Add(d)
	m.event("tunnel.alias.resolve_failed", "parent", e.decl.UUID, "name", k, "family", family(e.decl),
		"reason", err.Error(), "kept", strconv.Itoa(len(p.addrs)),
		"since", p.resolved.UTC().Format(time.RFC3339), "retry", strconv.Itoa(int(d.Seconds())))
	// Panne installée : une alerte, une seule. L'alias garde ses adresses, qui
	// vieillissent ; un opérateur doit le savoir (ADR-0034, révision du 2026-12-24, § 4).
	if p.failures == m.alertAfter() {
		m.alert("tunnel.alias.stale", "parent", e.decl.UUID, "alias", e.rules.Alias, "name", k, "family", family(e.decl),
			"reason", err.Error(), "kept", strconv.Itoa(len(p.addrs)), "since", p.resolved.UTC().Format(time.RFC3339))
	}
}

func (m *Manager) alertAfter() int {
	if m.AlertAfter > 0 {
		return m.AlertAfter
	}
	return DefaultAlertAfter
}

// replace recalcule les règles de l'Enclave avec les adresses courantes des noms
// et remplace le contenu de l'alias du tunnel e, sans recharger son ancre. Le
// générateur revalide tout : une adresse résolue qu'il refuserait à la déclaration
// (bouclage, adresse de terminaison…) est refusée ici aussi.
func (m *Manager) replace(ctx context.Context, e *entry) error {
	gen := make([]tunnelrules.Tunnel, 0, len(m.tunnels))
	for _, o := range m.tunnels {
		gen = append(gen, resolved(o.decl, o.names))
	}
	er, err := tunnelrules.Generate(m.Enclave, gen, m.Options)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(er.Tunnels, func(tr tunnelrules.TunnelRules) bool { return tr.Parent == e.decl.UUID })
	if i < 0 || er.Tunnels[i].Alias != e.rules.Alias {
		return errors.New("alias du tunnel introuvable")
	}
	tr := er.Tunnels[i]
	body, err := tr.TableText(tr.Sources)
	if err != nil {
		return err
	}
	if err := m.PF.Replace(ctx, tr.Anchor, tr.Alias, body); err != nil {
		return err
	}
	// Le texte de référence suit : l'alias chargé porte désormais ces sources, et
	// un Apply ultérieur n'a pas à recharger l'ancre.
	e.rules, e.text = tr, tr.Text()
	return nil
}

// ExpireOverload purge les tables des sources abusives (mode ANY en TCP).
func (m *Manager) ExpireOverload(ctx context.Context) {
	m.mu.Lock()
	defer m.mu.Unlock()
	lim := tunnelrules.DefaultLimits()
	if m.Options.Limits != nil {
		lim = *m.Options.Limits
	}
	for u, e := range m.tunnels {
		if e.rules.Overload == "" {
			continue
		}
		if err := m.PF.Expire(ctx, e.rules.Anchor, e.rules.Overload, lim.OverloadExpire); err != nil {
			m.event("tunnel.overload.expire_failed", "parent", u, "table", e.rules.Overload, "reason", err.Error())
		}
	}
}

// NextRefresh renvoie l'échéance de la prochaine résolution ; ok est faux si aucun
// tunnel ne désigne de pair par son nom.
func (m *Manager) NextRefresh() (t time.Time, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.tunnels {
		for _, p := range e.names {
			if !ok || p.next.Before(t) {
				t, ok = p.next, true
			}
		}
	}
	return t, ok
}

func (m *Manager) poke() {
	if m.wake != nil {
		select {
		case m.wake <- struct{}{}:
		default:
		}
	}
}

// Run tient les alias à jour et purge les tables overload jusqu'à l'annulation de
// ctx.
func (m *Manager) Run(ctx context.Context) {
	m.mu.Lock()
	if m.wake == nil {
		m.wake = make(chan struct{}, 1)
	}
	wake := m.wake
	m.mu.Unlock()
	every := dflt(m.ExpireEvery, DefaultExpireEvery)
	nextExpire := m.now().Add(every)
	for {
		now := m.now()
		d := nextExpire.Sub(now)
		if t, ok := m.NextRefresh(); ok && t.Sub(now) < d {
			d = t.Sub(now)
		}
		timer := time.NewTimer(max(d, 0))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-wake:
			timer.Stop()
			continue
		case <-timer.C:
		}
		m.Refresh(ctx)
		if now = m.now(); !now.Before(nextExpire) {
			m.ExpireOverload(ctx)
			nextExpire = now.Add(every)
		}
	}
}

// IsInvalid dit si err est un refus de déclaration (à rendre au client de l'API),
// par opposition à une panne d'application.
func IsInvalid(err error) bool { return errors.Is(err, tunnelrules.ErrInvalid) }

// Object est un objet automatique tel que l'API le montre : en lecture seule,
// rattaché à son parent, désigné sous ses deux notations.
type Object struct {
	Kind        string   `json:"kind"` // "alias" ou "rule"
	Name        string   `json:"name"` // nom de table, ou texte pf de la règle
	Description string   `json:"description"`
	Anchor      string   `json:"anchor"`
	ManagedBy   string   `json:"managed_by"`    // UUID du tunnel parent
	ManagedByID uint32   `json:"managed_by_id"` // son identifiant numérique
	ReadOnly    bool     `json:"read_only"`
	Entries     []string `json:"entries,omitempty"` // contenu déclaré de l'alias des sources
}

// PeerName est l'état d'un pair désigné par un nom DNS.
type PeerName struct {
	Name      string    `json:"name"`
	Addresses []string  `json:"addresses"`
	Resolved  time.Time `json:"resolved_at"`
	Next      time.Time `json:"next_resolution_at"`
	Failures  int       `json:"failures"` // échecs depuis la dernière réussite
	Stale     bool      `json:"stale"`    // panne installée : une alerte a été émise
}

// EnclaveRef désigne une Enclave sous ses deux notations.
type EnclaveRef struct {
	ID   uint32 `json:"id"`
	UUID string `json:"uuid"`
	Name string `json:"name"`
}

// Parent regroupe les objets automatiques d'un tunnel (section « Automatiques »).
type Parent struct {
	ID      uint32     `json:"id"`   // identifiant numérique du tunnel
	UUID    string     `json:"uuid"` // UUID du tunnel
	Kind    string     `json:"kind"` // "tunnel"
	Name    string     `json:"name"` // nom affiché
	Enclave EnclaveRef `json:"enclave"`
	Any     bool       `json:"any"` // mode ANY : à signaler dans l'audit
	Peers   []PeerName `json:"peers,omitempty"`
	Objects []Object   `json:"objects"`
}

// Automatic renvoie les objets automatiques appliqués, regroupés par parent et
// triés par identifiant numérique. enclave et tunnel désignent l'Enclave et le
// tunnel voulus, chacun par son identifiant numérique ou par son UUID ; vides :
// tous. found est faux si l'Enclave n'est pas celle du Manager, ou si le tunnel
// désigné n'y est pas.
func (m *Manager) Automatic(enclave, tunnel string) (parents []Parent, found bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Parent{}
	if enclave != "" {
		id, uuid, ok := tunnelrules.ParseRef(enclave)
		if !ok || (uuid == "" && id != m.Enclave.ID) || (uuid != "" && uuid != m.Enclave.UUID) {
			return out, false
		}
	}
	var wantID uint32
	var wantUUID string
	if tunnel != "" {
		var ok bool
		if wantID, wantUUID, ok = tunnelrules.ParseRef(tunnel); !ok {
			return out, false
		}
	}
	for u, e := range m.tunnels {
		if tunnel != "" && ((wantUUID == "" && wantID != e.decl.ID) || (wantUUID != "" && wantUUID != u)) {
			continue
		}
		p := Parent{ID: e.decl.ID, UUID: u, Kind: "tunnel", Name: e.rules.DisplayName, Any: e.rules.Any,
			Enclave: EnclaveRef{ID: m.Enclave.ID, UUID: m.Enclave.UUID, Name: m.Enclave.Name}}
		for k, n := range e.names {
			pn := PeerName{Name: k, Addresses: []string{}, Resolved: n.resolved.UTC(), Next: n.next.UTC(),
				Failures: n.failures, Stale: n.failures >= m.alertAfter()}
			for _, a := range n.addrs {
				pn.Addresses = append(pn.Addresses, a.String())
			}
			p.Peers = append(p.Peers, pn)
		}
		slices.SortFunc(p.Peers, func(a, b PeerName) int { return strings.Compare(a.Name, b.Name) })
		for _, o := range e.rules.Objects() {
			obj := Object{Kind: o.Kind, Name: o.Name, Description: o.Description, Anchor: o.Anchor,
				ManagedBy: o.ManagedBy, ManagedByID: o.ManagedByID, ReadOnly: o.ReadOnly}
			if o.Kind == "alias" && o.Name == e.rules.Alias {
				for _, s := range e.rules.Sources {
					obj.Entries = append(obj.Entries, s.String())
				}
			}
			p.Objects = append(p.Objects, obj)
		}
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b Parent) int { return cmp.Compare(a.ID, b.ID) })
	return out, tunnel == "" || len(out) > 0
}
