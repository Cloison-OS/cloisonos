// SPDX-License-Identifier: BSD-2-Clause

package tunnelapply

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/audit"
	"github.com/Cloison-OS/cloisonos/internal/naming"
	"github.com/Cloison-OS/cloisonos/internal/peerdns"
	"github.com/Cloison-OS/cloisonos/internal/tunnelrules"
)

const (
	u1 = "0b6f2c1e-4d3a-4f5b-9c2d-1e0f3a4b5c6d"
	u2 = "7a1d9e3f-2b4c-4d6e-8f0a-1b2c3d4e5f60"
	u3 = "c3e5a7b9-1d2f-4a6b-8c0d-2e4f6a8b0c1d"
)

// edge : Enclave 2 (ADR-0025), Perimeter default 1.
var edge = tunnelrules.Enclave{ID: 2, UUID: encU, Name: "edge", DefaultPerimeter: 1}

var (
	local  = netip.MustParseAddr("198.51.100.1")
	local6 = netip.MustParseAddr("2001:db8::1")
)

// fakePF note les appels et joue cloison-pfd ; fail donne l'erreur d'un appel.
type fakePF struct {
	mu    sync.Mutex
	calls []string
	fail  func(call string) error
}

func (f *fakePF) do(format string, a ...any) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := fmt.Sprintf(format, a...)
	f.calls = append(f.calls, c)
	if f.fail != nil {
		return f.fail(c)
	}
	return nil
}

func (f *fakePF) Check(_ context.Context, anchor, text string) error {
	return f.do("CHECK %s", anchor)
}
func (f *fakePF) Load(_ context.Context, anchor, text string) error {
	return f.do("LOAD %s\n%s", anchor, text)
}
func (f *fakePF) Flush(_ context.Context, anchor string) error { return f.do("FLUSH %s", anchor) }
func (f *fakePF) Replace(_ context.Context, anchor, table, prefixes string) error {
	return f.do("REPLACE %s %s %s", anchor, table, strings.ReplaceAll(prefixes, "\n", " "))
}
func (f *fakePF) Expire(_ context.Context, anchor, table string, seconds int) error {
	return f.do("EXPIRE %s %s %d", anchor, table, seconds)
}
func (f *fakePF) LimitAnchors(_ context.Context, n int) error { return f.do("LIMIT %d", n) }

// take rend les appels notés depuis le dernier take, réduits à leur première ligne.
func (f *fakePF) take() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.calls))
	for i, c := range f.calls {
		out[i], _, _ = strings.Cut(c, "\n")
	}
	f.calls = nil
	return out
}

// fakeDNS : résolveur injecté, aucune requête réseau.
type fakeDNS struct {
	mu      sync.Mutex
	answers map[string]peerdns.Answer // clé : nom, suffixe "/6" en IPv6
	err     map[string]error
	asked   []string
}

func (f *fakeDNS) Lookup(_ context.Context, name string, v6 bool) (peerdns.Answer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	k := name
	if v6 {
		k += "/6"
	}
	f.asked = append(f.asked, k)
	if err := f.err[k]; err != nil {
		return peerdns.Answer{}, err
	}
	a, ok := f.answers[k]
	if !ok {
		return peerdns.Answer{}, peerdns.ErrNotFound
	}
	return a, nil
}

func (f *fakeDNS) set(k string, ttl time.Duration, addrs ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a := peerdns.Answer{TTL: ttl}
	for _, s := range addrs {
		a.Addrs = append(a.Addrs, netip.MustParseAddr(s))
	}
	if f.answers == nil {
		f.answers = map[string]peerdns.Answer{}
	}
	f.answers[k] = a
	delete(f.err, k)
}

func (f *fakeDNS) breakName(k string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err == nil {
		f.err = map[string]error{}
	}
	f.err[k] = err
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

type bench struct {
	m   *Manager
	pf  *fakePF
	dns *fakeDNS
	log *audit.Memory
	clk *clock
}

func newBench() *bench {
	b := &bench{pf: &fakePF{}, dns: &fakeDNS{}, log: &audit.Memory{},
		clk: &clock{t: time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)}}
	b.m = &Manager{Enclave: edge, PF: b.pf, DNS: b.dns, Audit: b.log, Now: b.clk.now}
	return b
}

func (b *bench) events(prefix string) []string {
	var out []string
	for _, e := range b.log.Snapshot() {
		if strings.HasPrefix(e, "event="+prefix) {
			out = append(out, e)
		}
	}
	return out
}

func site(remote ...string) tunnelrules.Tunnel {
	return tunnelrules.Tunnel{ID: 41, UUID: u1, Name: "Paris ↔ Lyon", Role: tunnelrules.SiteToSite, Transport: tunnelrules.UDP,
		Local: local, Remote: remote}
}

func nomad() tunnelrules.Tunnel {
	return tunnelrules.Tunnel{ID: 43, UUID: u3, Name: "nomades", Role: tunnelrules.Nomad, Transport: tunnelrules.TCP,
		Local: local, Remote: []string{"*"}}
}

func eq(t *testing.T, what string, got, want []string) {
	t.Helper()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("%s :\n--- obtenu\n%s\n--- attendu\n%s", what, strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

const (
	encU = "5d0c7a1e-9b2f-4c3d-8e4a-6f1b2c3d4e5f"
	a1   = "cloison/enclaves/2/tunnels/41"
	p1   = "cloison/enclaves/2/perimeters/1/probes/41"
	a3   = "cloison/enclaves/2/tunnels/43"
	p3   = "cloison/enclaves/2/perimeters/1/probes/43"
)

func TestApply(t *testing.T) {
	b := newBench()
	ctx := context.Background()
	b.dns.set("pair.example.net", 5*time.Minute, "203.0.113.20", "203.0.113.10")
	if err := b.m.Apply(ctx, []tunnelrules.Tunnel{site("192.0.2.0/28", "Pair.Example.NET."), nomad()}); err != nil {
		t.Fatal(err)
	}
	// Tout est analysé (pfctl -n) avant le premier chargement.
	b.pf.mu.Lock()
	full := append([]string(nil), b.pf.calls...)
	b.pf.mu.Unlock()
	eq(t, "appels", b.pf.take(), []string{"CHECK " + a1, "CHECK " + p1, "CHECK " + a3, "CHECK " + p3,
		"LOAD " + a1, "LOAD " + p1, "LOAD " + a3, "LOAD " + p3})
	if !strings.Contains(full[4], "table <tun_paris_lyon> persist { 192.0.2.0/28 203.0.113.10/32 203.0.113.20/32 }\n") {
		t.Errorf("alias sans les adresses résolues :\n%s", full[4])
	}
	eq(t, "résolutions", b.dns.asked, []string{"pair.example.net"})
	if ev := b.events("tunnel.alias.resolved"); len(ev) != 1 || !strings.Contains(ev[0], "name=pair.example.net family=inet addresses=2 ttl=300") {
		t.Errorf("audit de la résolution : %v", ev)
	}
	if ev := b.events("tunnel.alias.address"); len(ev) != 2 || !strings.Contains(ev[0], "op=added address=203.0.113.10") {
		t.Errorf("audit des adresses : %v", ev)
	}
	if ev := b.events("tunnel.rules.loaded"); len(ev) != 4 || !strings.Contains(ev[2], "mode=any") || !strings.Contains(ev[0], "enclave=edge enclave_id=2 enclave_uuid="+encU+" parent_id=41 parent_uuid="+u1) {
		t.Errorf("audit des chargements : %v", ev)
	}

	// Même déclaration : rien à faire, ni pf ni DNS.
	if err := b.m.Apply(ctx, []tunnelrules.Tunnel{nomad(), site("192.0.2.0/28", "Pair.Example.NET.")}); err != nil {
		t.Fatal(err)
	}
	eq(t, "appels d'un Apply sans changement", b.pf.take(), nil)
	eq(t, "résolutions", b.dns.asked, []string{"pair.example.net"})

	// Déclaration modifiée : seule l'ancre touchée est rechargée.
	n := nomad()
	n.PortForward = 443
	if err := b.m.Apply(ctx, []tunnelrules.Tunnel{site("192.0.2.0/28", "pair.example.net"), n}); err != nil {
		t.Fatal(err)
	}
	eq(t, "appels après modification", b.pf.take(), []string{"CHECK " + a3, "LOAD " + a3})

	// Tunnel supprimé : ses deux ancres sont vidées.
	if err := b.m.Apply(ctx, []tunnelrules.Tunnel{n}); err != nil {
		t.Fatal(err)
	}
	eq(t, "appels après suppression", b.pf.take(), []string{"FLUSH " + a1, "FLUSH " + p1})
	if ev := b.events("tunnel.rules.flushed"); len(ev) != 2 {
		t.Errorf("audit du vidage : %v", ev)
	}
	if _, ok := b.m.NextRefresh(); ok {
		t.Error("échéance DNS d'un tunnel supprimé")
	}
}

func TestRefus(t *testing.T) {
	ctx := context.Background()
	// Nom qui ne se résout pas : refusé à la déclaration, pf intact.
	b := newBench()
	err := b.m.Apply(ctx, []tunnelrules.Tunnel{site("absent.example.net")})
	if !IsInvalid(err) || !strings.Contains(err.Error(), "absent.example.net") {
		t.Errorf("nom absent : %v", err)
	}
	eq(t, "appels", b.pf.take(), nil)
	if ev := b.events("tunnel.alias.resolve_failed"); len(ev) != 1 {
		t.Errorf("audit : %v", ev)
	}
	// Résolveur en panne : même refus.
	b.dns.breakName("pair.example.net", errors.New("dns : le résolveur répond par le code 2"))
	if err := b.m.Apply(ctx, []tunnelrules.Tunnel{site("pair.example.net")}); !IsInvalid(err) {
		t.Errorf("résolveur en panne : %v", err)
	}
	// Pas de résolveur.
	b.m.DNS = nil
	if err := b.m.Apply(ctx, []tunnelrules.Tunnel{site("pair.example.net")}); !IsInvalid(err) {
		t.Errorf("sans résolveur : %v", err)
	}
	// Ni adresse ni nom : le générateur refuse.
	if err := b.m.Apply(ctx, []tunnelrules.Tunnel{site("pas un nom")}); !IsInvalid(err) {
		t.Errorf("remote invalide : %v", err)
	}
	// Nom qui se résout vers l'adresse de terminaison : refusé par le générateur.
	b = newBench()
	b.dns.set("pair.example.net", time.Minute, local.String())
	if err := b.m.Apply(ctx, []tunnelrules.Tunnel{site("pair.example.net")}); !IsInvalid(err) {
		t.Errorf("nom vers la terminaison : %v", err)
	}
	eq(t, "appels", b.pf.take(), nil)

	// pfctl -n refuse : rien n'est chargé, pas même les ancres valides.
	b = newBench()
	b.pf.fail = func(c string) error {
		if c == "CHECK "+a3 {
			return errors.New("cloison-pfd : pfctl 1 stdin:2: syntax error")
		}
		return nil
	}
	if err := b.m.Apply(ctx, []tunnelrules.Tunnel{site("192.0.2.1"), nomad()}); !IsInvalid(err) {
		t.Errorf("analyse refusée : %v", err)
	}
	eq(t, "appels", b.pf.take(), []string{"CHECK " + a1, "CHECK " + p1, "CHECK " + a3})
	if ev := b.events("tunnel.rules.refused"); len(ev) != 1 {
		t.Errorf("audit : %v", ev)
	}
	if got, _ := b.m.Automatic(naming.Ref{}, naming.Ref{}); len(got) != 0 {
		t.Errorf("objets après refus : %+v", got)
	}
}

// Panne en cours d'application : ce n'est pas un refus, et un nouvel Apply ne
// refait que ce qui manque.
func TestReprise(t *testing.T) {
	b := newBench()
	ctx := context.Background()
	b.pf.fail = func(c string) error {
		if strings.HasPrefix(c, "LOAD "+a3) {
			return errors.New("cloison-pfd : helper injoignable")
		}
		return nil
	}
	err := b.m.Apply(ctx, []tunnelrules.Tunnel{site("192.0.2.1"), nomad()})
	if err == nil || IsInvalid(err) {
		t.Fatalf("panne attendue : %v", err)
	}
	if ev := b.events("tunnel.rules.failed"); len(ev) != 1 {
		t.Errorf("audit : %v", ev)
	}
	b.pf.take()
	b.pf.fail = nil
	if err := b.m.Apply(ctx, []tunnelrules.Tunnel{site("192.0.2.1"), nomad()}); err != nil {
		t.Fatal(err)
	}
	eq(t, "reprise", b.pf.take(), []string{"CHECK " + a3, "CHECK " + p3, "LOAD " + a3, "LOAD " + p3})
}

func TestRefresh(t *testing.T) {
	b := newBench()
	ctx := context.Background()
	b.dns.set("pair.example.net", 5*time.Minute, "203.0.113.10")
	if err := b.m.Apply(ctx, []tunnelrules.Tunnel{site("192.0.2.0/28", "pair.example.net")}); err != nil {
		t.Fatal(err)
	}
	b.pf.take()
	start := b.clk.now()
	if next, ok := b.m.NextRefresh(); !ok || !next.Equal(start.Add(5*time.Minute)) {
		t.Errorf("échéance : %v %v", next, ok)
	}

	// Avant l'échéance : aucune requête.
	b.clk.add(4 * time.Minute)
	b.m.Refresh(ctx)
	eq(t, "résolutions avant l'échéance", b.dns.asked, []string{"pair.example.net"})

	// À l'échéance, mêmes adresses : pas de remplacement, nouvelle échéance.
	b.clk.add(time.Minute)
	b.m.Refresh(ctx)
	eq(t, "appels sans changement", b.pf.take(), nil)
	if len(b.dns.asked) != 2 {
		t.Errorf("résolutions : %v", b.dns.asked)
	}

	// Adresses changées : l'alias est remplacé, les règles ne sont pas rechargées.
	b.dns.set("pair.example.net", 0, "203.0.113.99", "203.0.113.10")
	b.clk.add(5 * time.Minute)
	b.m.Refresh(ctx)
	eq(t, "remplacement", b.pf.take(), []string{"REPLACE " + a1 + " tun_paris_lyon 192.0.2.0/28 203.0.113.10/32 203.0.113.99/32 "})
	if ev := b.events("tunnel.alias.updated"); len(ev) != 1 || !strings.Contains(ev[0], "alias=tun_paris_lyon name=pair.example.net family=inet addresses=2 ttl=30") {
		t.Errorf("audit de la mise à jour : %v", ev)
	}
	if ev := b.events("tunnel.alias.address"); len(ev) != 2 || !strings.Contains(ev[1], "op=added address=203.0.113.99") {
		t.Errorf("audit des adresses : %v", ev)
	}
	// Durée de vie nulle : plancher de 30 s.
	if next, _ := b.m.NextRefresh(); !next.Equal(b.clk.now().Add(DefaultMinTTL)) {
		t.Errorf("plancher : %v", next.Sub(b.clk.now()))
	}

	// Adresse retirée ; durée de vie d'un jour : plafond d'une heure.
	b.dns.set("pair.example.net", 24*time.Hour, "203.0.113.99")
	b.clk.add(DefaultMinTTL)
	b.m.Refresh(ctx)
	eq(t, "retrait", b.pf.take(), []string{"REPLACE " + a1 + " tun_paris_lyon 192.0.2.0/28 203.0.113.99/32 "})
	if ev := b.events("tunnel.alias.address"); len(ev) != 3 || !strings.Contains(ev[2], "op=removed address=203.0.113.10") {
		t.Errorf("audit du retrait : %v", ev)
	}
	if next, _ := b.m.NextRefresh(); !next.Equal(b.clk.now().Add(DefaultMaxTTL)) {
		t.Errorf("plafond : %v", next.Sub(b.clk.now()))
	}

	// L'état suit l'alias : la même déclaration ne recharge rien.
	if err := b.m.Apply(ctx, []tunnelrules.Tunnel{site("192.0.2.0/28", "pair.example.net")}); err != nil {
		t.Fatal(err)
	}
	eq(t, "Apply après mise à jour de l'alias", b.pf.take(), nil)
	got, _ := b.m.Automatic(ref(t, "2"), ref(t, u1))
	if len(got) != 1 || len(got[0].Peers) != 1 || strings.Join(got[0].Peers[0].Addresses, " ") != "203.0.113.99" ||
		strings.Join(got[0].Objects[0].Entries, " ") != "192.0.2.0/28 203.0.113.99/32" {
		t.Errorf("objets : %+v", got)
	}
}

func TestRefreshEchecs(t *testing.T) {
	b := newBench()
	ctx := context.Background()
	b.dns.set("pair.example.net", time.Minute, "203.0.113.10")
	if err := b.m.Apply(ctx, []tunnelrules.Tunnel{site("pair.example.net")}); err != nil {
		t.Fatal(err)
	}
	b.pf.take()

	// Résolveur en panne : les adresses connues restent, nouvel essai à 30 s, 60 s,
	// 120 s… jusqu'à 10 min.
	b.dns.breakName("pair.example.net", errors.New("dns : le résolveur répond par le code 2"))
	b.clk.add(time.Minute)
	for i, want := range []time.Duration{30, 60, 120, 240, 480, 600, 600} {
		b.m.Refresh(ctx)
		next, _ := b.m.NextRefresh()
		if d := next.Sub(b.clk.now()); d != want*time.Second {
			t.Errorf("essai %d : nouvel essai dans %v, attendu %v", i+1, d, want*time.Second)
		}
		b.clk.add(want * time.Second)
	}
	eq(t, "appels pendant la panne", b.pf.take(), nil)
	ev := b.events("tunnel.alias.resolve_failed")
	if len(ev) != 7 || !strings.Contains(ev[0], "kept=1") || !strings.Contains(ev[0], "retry=30") {
		t.Errorf("audit des échecs : %v", ev)
	}
	// Une alerte, et une seule, quand la panne s'installe (troisième échec).
	if al := b.events("tunnel.alias.stale"); len(al) != 1 || !strings.Contains(al[0], "level=alert") ||
		!strings.Contains(al[0], "parent_id=41 parent_uuid="+u1+" alias=tun_paris_lyon name=pair.example.net family=inet") ||
		!strings.Contains(al[0], "kept=1") {
		t.Errorf("alerte : %v", al)
	}
	for _, e := range ev {
		if strings.Contains(e, "level=alert") {
			t.Errorf("ligne d'information marquée comme alerte : %s", e)
		}
	}
	if got, _ := b.m.Automatic(naming.Ref{}, naming.Ref{}); got[0].Peers[0].Failures != 7 || !got[0].Peers[0].Stale || got[0].Peers[0].Addresses[0] != "203.0.113.10" {
		t.Errorf("état pendant la panne : %+v", got[0].Peers)
	}

	// Nom disparu (NXDOMAIN) : même traitement, l'alias n'est pas vidé.
	b.dns.breakName("pair.example.net", peerdns.ErrNotFound)
	b.m.Refresh(ctx)
	eq(t, "appels après disparition du nom", b.pf.take(), nil)

	// Retour du résolveur avec une adresse que le générateur refuse (bouclage) :
	// l'alias garde son contenu.
	b.dns.set("pair.example.net", time.Minute, "127.0.0.1")
	b.clk.add(time.Hour)
	b.m.Refresh(ctx)
	eq(t, "appels après adresse refusée", b.pf.take(), nil)
	if got, _ := b.m.Automatic(naming.Ref{}, naming.Ref{}); got[0].Peers[0].Addresses[0] != "203.0.113.10" || got[0].Peers[0].Failures != 9 {
		t.Errorf("état après adresse refusée : %+v", got[0].Peers)
	}

	// cloison-pfd refuse le remplacement : l'état ne change pas non plus.
	b.dns.set("pair.example.net", time.Minute, "203.0.113.50")
	b.pf.fail = func(string) error { return errors.New("cloison-pfd : helper injoignable") }
	b.clk.add(time.Hour)
	b.m.Refresh(ctx)
	if got, _ := b.m.Automatic(naming.Ref{}, naming.Ref{}); got[0].Peers[0].Addresses[0] != "203.0.113.10" {
		t.Errorf("état après échec du remplacement : %+v", got[0].Peers)
	}
	// Tout revient : l'alias est mis à jour, le compteur d'échecs repart de zéro.
	b.pf.fail = nil
	b.pf.take()
	b.clk.add(time.Hour)
	b.m.Refresh(ctx)
	eq(t, "rétablissement", b.pf.take(), []string{"REPLACE " + a1 + " tun_paris_lyon 203.0.113.50/32 "})
	if got, _ := b.m.Automatic(naming.Ref{}, naming.Ref{}); got[0].Peers[0].Failures != 0 || got[0].Peers[0].Stale {
		t.Errorf("échecs après rétablissement : %+v", got[0].Peers)
	}
	if ev := b.events("tunnel.alias.recovered"); len(ev) != 1 || !strings.Contains(ev[0], "failures=10") {
		t.Errorf("audit du rétablissement : %v", ev)
	}
	if al := b.events("tunnel.alias.stale"); len(al) != 1 {
		t.Errorf("alertes sur toute la panne : %d", len(al))
	}
}

func TestIPv6(t *testing.T) {
	b := newBench()
	ctx := context.Background()
	b.dns.set("pair.example.net/6", time.Minute, "2001:db8:ffff::10")
	b.dns.set("pair.example.net", time.Minute, "203.0.113.10")
	v6 := tunnelrules.Tunnel{ID: 42, UUID: u2, Name: "v6", Role: tunnelrules.SiteToSite, Transport: tunnelrules.TCP,
		Local: local6, Remote: []string{"pair.example.net"}}
	if err := b.m.Apply(ctx, []tunnelrules.Tunnel{v6, site("pair.example.net")}); err != nil {
		t.Fatal(err)
	}
	// Le même nom, résolu dans la famille de chaque terminaison.
	eq(t, "résolutions", b.dns.asked, []string{"pair.example.net/6", "pair.example.net"})
	b.pf.take()
	b.dns.set("pair.example.net/6", time.Minute, "2001:db8:ffff::20")
	b.clk.add(time.Minute)
	b.m.Refresh(ctx)
	eq(t, "remplacement IPv6", b.pf.take(), []string{"REPLACE cloison/enclaves/2/tunnels/42 tun_v6 2001:db8:ffff::20/128 "})
	ev := b.events("tunnel.alias.updated")
	if len(ev) != 1 || !strings.Contains(ev[0], "family=inet6") {
		t.Errorf("audit IPv6 : %v", ev)
	}
}

func TestLimiteDesAncres(t *testing.T) {
	b := newBench()
	ctx := context.Background()
	many := func(n int) []tunnelrules.Tunnel {
		ts := make([]tunnelrules.Tunnel, n)
		for i := range ts {
			ts[i] = tunnelrules.Tunnel{ID: uint32(i + 1), UUID: fmt.Sprintf("00000000-0000-4000-8000-%012d", i), Name: fmt.Sprintf("t%d", i),
				Role: tunnelrules.SiteToSite, Transport: tunnelrules.UDP, Local: local, Remote: []string{"192.0.2.1"}}
		}
		return ts
	}
	// Sous le défaut de pf : aucune demande.
	if err := b.m.Apply(ctx, many(240)); err != nil {
		t.Fatal(err)
	}
	for _, c := range b.pf.take() {
		if strings.HasPrefix(c, "LIMIT") {
			t.Fatalf("limite demandée sous le défaut : %s", c)
		}
	}
	// Au-delà : la limite est relevée avant le premier chargement.
	if err := b.m.Apply(ctx, many(241)); err != nil {
		t.Fatal(err)
	}
	calls := b.pf.take()
	if len(calls) != 5 || calls[2] != "LIMIT 1024" || !strings.HasPrefix(calls[3], "LOAD ") {
		t.Errorf("appels : %v", calls)
	}
	if ev := b.events("pf.limit.anchors"); len(ev) != 1 || !strings.Contains(ev[0], "value=1024 tunnels=241") {
		t.Errorf("audit : %v", ev)
	}
	// Moins de tunnels : la limite n'est pas abaissée, mais elle est redemandée.
	if err := b.m.Apply(ctx, many(10)); err != nil {
		t.Fatal(err)
	}
	if calls := b.pf.take(); calls[0] != "LIMIT 1024" {
		t.Errorf("appels : %v", calls[:1])
	}
	// Au-delà du plafond : refus à la déclaration.
	if err := b.m.Apply(ctx, many(8177)); !IsInvalid(err) {
		t.Errorf("plafond : %v", err)
	}
	eq(t, "appels après refus", b.pf.take(), nil)
	// Le helper refuse de relever la limite : rien n'est chargé.
	b = newBench()
	b.pf.fail = func(c string) error {
		if strings.HasPrefix(c, "LIMIT") {
			return errors.New("cloison-pfd : pfctl 1")
		}
		return nil
	}
	if err := b.m.Apply(ctx, many(300)); err == nil {
		t.Error("limite non relevée, tunnels chargés")
	}
	for _, c := range b.pf.take() {
		if strings.HasPrefix(c, "LOAD") {
			t.Fatalf("chargement malgré l'échec de la limite : %s", c)
		}
	}
}

func TestExpireOverload(t *testing.T) {
	b := newBench()
	ctx := context.Background()
	if err := b.m.Apply(ctx, []tunnelrules.Tunnel{site("192.0.2.1"), nomad()}); err != nil {
		t.Fatal(err)
	}
	b.pf.take()
	b.m.ExpireOverload(ctx)
	eq(t, "purge", b.pf.take(), []string{"EXPIRE " + a3 + " ovl_nomades 3600"})
	b.pf.fail = func(string) error { return errors.New("cloison-pfd : pfctl 255") }
	b.m.ExpireOverload(ctx)
	if ev := b.events("tunnel.overload.expire_failed"); len(ev) != 1 {
		t.Errorf("audit : %v", ev)
	}
}

func TestAutomatic(t *testing.T) {
	b := newBench()
	b.dns.set("pair.example.net", time.Minute, "203.0.113.10")
	if err := b.m.Apply(context.Background(), []tunnelrules.Tunnel{nomad(), site("pair.example.net")}); err != nil {
		t.Fatal(err)
	}
	all, found := b.m.Automatic(naming.Ref{}, naming.Ref{})
	if !found || len(all) != 2 || all[0].UUID != u1 || all[0].ID != 41 || all[1].UUID != u3 || all[1].ID != 43 || !all[1].Any || all[0].Any ||
		all[0].Name != "Paris ↔ Lyon" || all[0].Kind != "tunnel" || all[0].Enclave != (EnclaveRef{ID: 2, UUID: encU, Name: "edge"}) {
		t.Fatalf("parents : %+v", all)
	}
	for _, p := range all {
		for _, o := range p.Objects {
			if !o.ReadOnly || o.ManagedBy != p.UUID || o.ManagedByID != p.ID || o.Anchor == "" {
				t.Errorf("objet mal rattaché : %+v", o)
			}
		}
	}
	if o := all[0].Objects[0]; o.Kind != "alias" || o.Name != "tun_paris_lyon" || strings.Join(o.Entries, " ") != "203.0.113.10/32" {
		t.Errorf("alias : %+v", o)
	}
	last := all[0].Objects[len(all[0].Objects)-1]
	if last.Anchor != p1 || last.Kind != "rule" {
		t.Errorf("règle de la sonde : %+v", last)
	}
	// Les trois formes (nom, UUID long ou court, identifiant numérique), pour
	// l'Enclave comme pour le tunnel.
	short := strings.ReplaceAll(u3, "-", "")
	for _, r := range [][2]string{{"2", "43"}, {"2", u3}, {encU, "43"}, {encU, u3}, {"", u3}, {"", "43"},
		{"edge", "nomades"}, {"2", "nomades"}, {strings.ReplaceAll(encU, "-", ""), short}, {"edge", strings.ToUpper(short)}} {
		if one, found := b.m.Automatic(ref(t, r[0]), ref(t, r[1])); !found || len(one) != 1 || one[0].UUID != u3 {
			t.Errorf("%v : %+v %v", r, one, found)
		}
	}
	for _, e := range []string{"2", encU, "edge"} {
		if got, found := b.m.Automatic(ref(t, e), naming.Ref{}); !found || len(got) != 2 {
			t.Errorf("Enclave %s : %d %v", e, len(got), found)
		}
	}
	// Le nom affiché d'un tunnel qui ne suit pas les règles de nom ne le désigne
	// pas : seuls son UUID et son identifiant le désignent.
	for _, r := range [][2]string{{"2", "42"}, {"2", u2}, {"3", ""}, {u1, ""}, {"3", "43"}, {"mgmt", ""}, {"2", "x"},
		{"system", "nomades"}, {"2", "paris"}} {
		if none, found := b.m.Automatic(ref(t, r[0]), ref(t, r[1])); found || none == nil || len(none) != 0 {
			t.Errorf("%v : %+v %v", r, none, found)
		}
	}
	// Identifiant numérique changé pour un UUID connu : refusé.
	moved := nomad()
	moved.ID = 77
	if err := b.m.Apply(context.Background(), []tunnelrules.Tunnel{moved, site("pair.example.net")}); !IsInvalid(err) {
		t.Errorf("identifiant numérique changé : %v", err)
	}
}

// Run : la boucle suit les échéances (horloge réelle, durées très courtes).
func TestRun(t *testing.T) {
	b := newBench()
	b.m.Now = nil
	b.m.MinTTL, b.m.ExpireEvery = 10*time.Millisecond, 15*time.Millisecond
	b.dns.set("pair.example.net", 0, "203.0.113.10")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { b.m.Run(ctx); close(done) }()
	if err := b.m.Apply(ctx, []tunnelrules.Tunnel{site("pair.example.net"), nomad()}); err != nil {
		t.Fatal(err)
	}
	b.dns.set("pair.example.net", 0, "203.0.113.99")
	deadline := time.Now().Add(5 * time.Second)
	var replaced, expired bool
	for !(replaced && expired) && time.Now().Before(deadline) {
		for _, c := range b.pf.take() {
			replaced = replaced || strings.HasPrefix(c, "REPLACE "+a1+" tun_paris_lyon 203.0.113.99/32")
			expired = expired || strings.HasPrefix(c, "EXPIRE "+a3)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !replaced || !expired {
		t.Errorf("alias remplacé : %v ; overload purgée : %v", replaced, expired)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run ne s'arrête pas")
	}
}

// ref lit une désignation de test ; vide : aucune.
func ref(t *testing.T, s string) naming.Ref {
	t.Helper()
	if s == "" {
		return naming.Ref{}
	}
	r, err := naming.ParseRef(s, naming.MaxAnchorID)
	if err != nil {
		t.Fatalf("%q : %v", s, err)
	}
	return r
}
