// SPDX-License-Identifier: BSD-2-Clause

package tunnelrules

import (
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// -update réécrit les fichiers de référence de testdata/ (à relire avant commit,
// puis à vérifier par pfctl -n sur un FreeBSD de test, voir README).
var update = flag.Bool("update", false, "réécrire testdata/")

const (
	u1 = "0b6f2c1e-4d3a-4f5b-9c2d-1e0f3a4b5c6d"
	u2 = "7a1d9e3f-2b4c-4d6e-8f0a-1b2c3d4e5f60"
	u3 = "c3e5a7b9-1d2f-4a6b-8c0d-2e4f6a8b0c1d"
	u4 = "f1e2d3c4-b5a6-4978-8a9b-0c1d2e3f4a5b"
)

var local = netip.MustParseAddr("198.51.100.1")

// edge : Enclave 2 (ADR-0025), Perimeter default 1.
var edge = Enclave{ID: 2, UUID: "5d0c7a1e-9b2f-4c3d-8e4a-6f1b2c3d4e5f", Name: "edge", DefaultPerimeter: 1}

func gen(t *testing.T, ts ...Tunnel) *EnclaveRules {
	t.Helper()
	r, err := Generate(edge, ts, Options{})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func golden(t *testing.T, name, got string) {
	t.Helper()
	p := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(p, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Errorf("%s différent :\n--- obtenu\n%s--- attendu\n%s", name, got, want)
	}
}

func TestGolden(t *testing.T) {
	cases := []struct {
		file string
		tun  Tunnel
	}{
		{"udp-site.pf", Tunnel{ID: 41, UUID: u1, Name: "Paris ↔ Lyon", Role: SiteToSite, Transport: UDP, Local: local,
			Remote: []string{"203.0.113.10", "192.0.2.0/28", "192.0.2.5/28", " 203.0.113.10 "}}},
		{"udp-nomade-any.pf", Tunnel{ID: 42, UUID: u2, Name: "nomades", Role: Nomad, Transport: UDP, Local: local, Remote: []string{"*"}}},
		{"tcp-nomade-any-443.pf", Tunnel{ID: 43, UUID: u3, Name: "nomades-tcp", Role: Nomad, Transport: TCP, Local: local,
			Remote: []string{"*"}, PortForward: 443}},
		{"tcp-site-v6.pf", Tunnel{ID: 44, UUID: u4, Name: "Scaleway PAR", Role: SiteToSite, Transport: TCP,
			Local: netip.MustParseAddr("2001:db8::1"), Remote: []string{"2001:db8:ffff::/48"}}},
	}
	for _, c := range cases {
		r := gen(t, c.tun)
		golden(t, c.file, r.Tunnels[0].Text())
	}
	r := gen(t, cases[0].tun)
	golden(t, "sonde.pf", r.Tunnels[0].ProbeText())
	golden(t, "hooks.pf", strings.Join(append(r.Hooks, r.ProbeHooks...), "\n")+"\n")
}

func TestRefus(t *testing.T) {
	ok := Tunnel{ID: 41, UUID: u1, Name: "a", Role: SiteToSite, Transport: UDP, Local: local, Remote: []string{"192.0.2.1"}}
	for name, mut := range map[string]func(*Tunnel){
		"ANY de site à site":      func(x *Tunnel) { x.Remote = []string{"*"} },
		"ANY mêlé":                func(x *Tunnel) { x.Role = Nomad; x.Remote = []string{"*", "192.0.2.1"} },
		"remote vide":             func(x *Tunnel) { x.Remote = nil },
		"route par défaut":        func(x *Tunnel) { x.Remote = []string{"0.0.0.0/0"} },
		"famille":                 func(x *Tunnel) { x.Remote = []string{"2001:db8::1"} },
		"nom DNS":                 func(x *Tunnel) { x.Remote = []string{"pair.example.net"} },
		"multicast":               func(x *Tunnel) { x.Remote = []string{"224.0.0.1"} },
		"terminaison incluse":     func(x *Tunnel) { x.Remote = []string{"198.51.100.0/24"} },
		"terminaison absente":     func(x *Tunnel) { x.Local = netip.Addr{} },
		"terminaison 0.0.0.0":     func(x *Tunnel) { x.Local = netip.MustParseAddr("0.0.0.0") },
		"rôle":                    func(x *Tunnel) { x.Role = "transparent" },
		"transport implicite":     func(x *Tunnel) { x.Transport = "" },
		"Port Forward en UDP":     func(x *Tunnel) { x.PortForward = 443 },
		"Port Forward vers 4500":  func(x *Tunnel) { x.Transport = TCP; x.PortForward = 4500 },
		"UUID":                    func(x *Tunnel) { x.UUID = "0B6F2C1E-4D3A-4F5B-9C2D-1E0F3A4B5C6D" },
		"UUID injecté":            func(x *Tunnel) { x.UUID = u1 + "\npass all" },
		"nom vide":                func(x *Tunnel) { x.Name = " " },
		"source avec zone":        func(x *Tunnel) { x.Remote = []string{"fe80::1%em0"} },
		"source injectée":         func(x *Tunnel) { x.Remote = []string{"192.0.2.1 } pass all {"} },
		"adresse IPv4 dans IPv6":  func(x *Tunnel) { x.Remote = []string{"::ffff:192.0.2.1"} },
		"terminaison de bouclage": func(x *Tunnel) { x.Local = netip.MustParseAddr("127.0.0.1") },
	} {
		x := ok
		mut(&x)
		if _, err := Generate(edge, []Tunnel{x}, Options{}); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s : refus attendu, obtenu %v", name, err)
		}
	}
	if _, err := Generate(edge, []Tunnel{ok}, Options{}); err != nil {
		t.Fatalf("intention valide refusée : %v", err)
	}
	if _, err := Generate(edge, []Tunnel{ok, ok}, Options{}); !errors.Is(err, ErrInvalid) {
		t.Error("tunnel en double accepté")
	}
	for _, e := range []string{"", "Edge", "edge/x", `edge"`, "1edge", strings.Repeat("e", 33)} {
		bad := edge
		bad.Name = e
		if _, err := Generate(bad, []Tunnel{ok}, Options{}); !errors.Is(err, ErrInvalid) {
			t.Errorf("Enclave %q acceptée", e)
		}
	}
	noUUID := edge
	noUUID.UUID = "EDGE"
	if _, err := Generate(noUUID, []Tunnel{ok}, Options{}); !errors.Is(err, ErrInvalid) {
		t.Error("Enclave sans UUID acceptée")
	}
	// Identifiant numérique : obligatoire, unique dans l'Enclave.
	zero, twin := ok, ok
	zero.ID, twin.UUID = 0, u2
	if _, err := Generate(edge, []Tunnel{zero}, Options{}); !errors.Is(err, ErrInvalid) {
		t.Error("tunnel sans identifiant numérique accepté")
	}
	if _, err := Generate(edge, []Tunnel{ok, twin}, Options{}); !errors.Is(err, ErrInvalid) {
		t.Error("identifiant numérique en double accepté")
	}
	tcp := ok
	tcp.Transport, tcp.PortForward = TCP, 443
	res := map[netip.AddrPort]string{netip.AddrPortFrom(local, 443): "WAF"}
	if _, err := Generate(edge, []Tunnel{tcp}, Options{ReservedPorts: res}); err == nil || !strings.Contains(err.Error(), "WAF") {
		t.Errorf("port déjà pris accepté : %v", err)
	}
	bad := DefaultLimits()
	bad.MaxSrcConn = 0
	if _, err := Generate(edge, []Tunnel{ok}, Options{Limits: &bad}); !errors.Is(err, ErrInvalid) {
		t.Error("limite nulle acceptée")
	}
	if _, err := Generate(edge, []Tunnel{ok}, Options{Probe: netip.MustParseAddr("2001:db8::1")}); !errors.Is(err, ErrInvalid) {
		t.Error("sonde IPv6 acceptée")
	}
}

var tableRe = regexp.MustCompile(`^(tun|ovl)_[a-z0-9_]+$`)

func TestTableName(t *testing.T) {
	for in, want := range map[string]string{
		"Paris ↔ Lyon": "tun_paris_lyon", "VPN--A__b": "tun_vpn_a_b", "___": "tun_tunnel", "été": "tun_t",
	} {
		if got := tableName("tun_", in, u1, false); got != want {
			t.Errorf("%q : %q, attendu %q", in, got, want)
		}
	}
	long := tableName("tun_", strings.Repeat("abcdef", 10), u1, false)
	if len(long) > maxTableLen || !tableRe.MatchString(long) || long == tableName("tun_", strings.Repeat("abcdef", 10), u2, false) {
		t.Errorf("nom long : %q", long)
	}
	// Collision après réduction : les deux tunnels reçoivent une forme hachée distincte.
	a := Tunnel{ID: 41, UUID: u1, Name: "VPN-A", Role: SiteToSite, Transport: UDP, Local: local, Remote: []string{"192.0.2.1"}}
	b := a
	b.ID, b.UUID, b.Name = 42, u2, "vpn a"
	r := gen(t, b, a)
	n1, n2 := r.Tunnels[0].Alias, r.Tunnels[1].Alias
	if n1 == n2 || n1 == "tun_vpn_a" || n2 == "tun_vpn_a" || !strings.HasPrefix(n1, "tun_vpn_a_") {
		t.Errorf("collision mal traitée : %q %q", n1, n2)
	}
	if r.Tunnels[0].Parent != u1 || r.Tunnels[0].ParentID != 41 {
		t.Error("ordre non déterministe (tri par identifiant numérique attendu)")
	}
}

func TestInjectionNom(t *testing.T) {
	x := Tunnel{ID: 41, UUID: u1, Name: "x\"; pass all # }\n<tun_y>", Role: Nomad, Transport: TCP, Local: local, Remote: []string{"*"}}
	r := gen(t, x)
	all := r.Tunnels[0].Text() + r.Tunnels[0].ProbeText()
	if strings.Contains(all, "pass all") || strings.Contains(all, `"`) {
		t.Fatalf("nom injecté dans le texte pf :\n%s", all)
	}
	for _, line := range strings.Split(strings.TrimSpace(all), "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.HasPrefix(line, "table ") && !strings.HasPrefix(line, "pass ") && !strings.HasPrefix(line, "block ") && !strings.HasPrefix(line, "rdr ") {
			t.Errorf("ligne inattendue : %q", line)
		}
	}
	if !tableRe.MatchString(r.Tunnels[0].Overload) {
		t.Errorf("table overload : %q", r.Tunnels[0].Overload)
	}
}

// Chaque règle pass finit par la marque, sans quoi le filtrage Ethernet de l'Enclave
// retient tout ce qu'elle admet ; la redirection ne dispense jamais du filtrage.
func TestMarque(t *testing.T) {
	var ts []Tunnel
	for i, tr := range []Transport{UDP, TCP} {
		ts = append(ts,
			Tunnel{ID: uint32(10 + i), UUID: fmt.Sprintf("00000000-0000-4000-8000-0000000000%d", 10+i), Name: "site", Role: SiteToSite, Transport: tr, Local: local, Remote: []string{"192.0.2.1"}},
			Tunnel{ID: uint32(20 + i), UUID: fmt.Sprintf("00000000-0000-4000-8000-0000000000%d", 20+i), Name: "nomades", Role: Nomad, Transport: tr, Local: local, Remote: []string{"*"}})
	}
	ts[3].PortForward = 443
	er, err := Generate(edge, ts, Options{})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, tr := range er.Tunnels {
		for _, r := range append(slices.Clone(tr.Rules), tr.ProbeRules...) {
			pass := strings.HasPrefix(r.Text, "pass ")
			if pass != strings.HasSuffix(r.Text, " tag ENCLAVE") {
				t.Errorf("tunnel %d : %q", tr.ParentID, r.Text)
			}
			if strings.HasPrefix(r.Text, "rdr pass") {
				t.Errorf("tunnel %d : redirection sans filtrage : %q", tr.ParentID, r.Text)
			}
			if pass {
				n++
			}
		}
	}
	if n != 13 {
		t.Errorf("%d règles pass vues, 13 attendues", n)
	}
}

func TestObjetsEtCommandes(t *testing.T) {
	site := Tunnel{ID: 41, UUID: u1, Name: "site", Role: SiteToSite, Transport: UDP, Local: local, Remote: []string{"192.0.2.1"}}
	nomade := Tunnel{ID: 43, UUID: u3, Name: "nomades", Role: Nomad, Transport: TCP, Local: local, Remote: []string{"*"}}
	r := gen(t, site, nomade)
	s, a := r.Tunnels[0], r.Tunnels[1]
	for _, o := range append(s.Objects(), a.Objects()...) {
		if !o.ReadOnly || (o.ManagedBy != u1 && o.ManagedBy != u3) || o.ManagedByID != map[string]uint32{u1: 41, u3: 43}[o.ManagedBy] ||
			o.Anchor == "" || o.Description == "" {
			t.Errorf("objet mal rattaché : %+v", o)
		}
	}
	if s.Anchor != "cloison/enclaves/2/tunnels/41" || s.ProbeAnchor != "cloison/enclaves/2/perimeters/1/probes/41" {
		t.Errorf("ancres : %s %s", s.Anchor, s.ProbeAnchor)
	}
	if a.Alias != "" || a.Overload == "" || s.Overload != "" {
		t.Error("alias ou overload inattendus")
	}
	args, err := s.ReplaceTableArgs()
	if err != nil || strings.Join(args, " ") != "-a cloison/enclaves/2/tunnels/41 -t tun_site -T replace -f -" {
		t.Errorf("replace : %v %v", args, err)
	}
	text, err := s.TableText([]netip.Prefix{netip.MustParsePrefix("192.0.2.7/32"), netip.MustParsePrefix("192.0.2.9/24")})
	if err != nil || text != "192.0.2.7/32\n192.0.2.0/24\n" {
		t.Errorf("contenu de l'alias : %q %v", text, err)
	}
	for name, src := range map[string][]netip.Prefix{
		"route par défaut": {netip.MustParsePrefix("0.0.0.0/0")},
		"autre famille":    {netip.MustParsePrefix("2001:db8::/32")},
		"aucune source":    nil,
		"préfixe nul":      {{}},
	} {
		if _, err := s.TableText(src); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s : accepté dans l'alias", name)
		}
	}
	if _, err := a.ReplaceTableArgs(); err == nil {
		t.Error("alias en mode ANY")
	}
	if _, err := a.TableText([]netip.Prefix{netip.MustParsePrefix("192.0.2.7/32")}); err == nil {
		t.Error("contenu d'alias en mode ANY")
	}
	if got := strings.Join(a.ExpireOverloadArgs(DefaultLimits()), " "); got != "-a cloison/enclaves/2/tunnels/43 -t "+a.Overload+" -T expire 3600" {
		t.Errorf("expire : %s", got)
	}
	if s.ExpireOverloadArgs(DefaultLimits()) != nil {
		t.Error("expire sans overload")
	}
	if strings.Join(LoadArgs(s.Anchor), " ") != "-a "+s.Anchor+" -f -" {
		t.Error("arguments de pfctl")
	}
	var flush []string
	for _, f := range FlushArgs(s.Anchor) {
		flush = append(flush, strings.Join(f, " "))
	}
	if strings.Join(flush, " ; ") != "-a "+s.Anchor+" -F rules ; -a "+s.Anchor+" -F nat ; -a "+s.Anchor+" -F Tables" {
		t.Errorf("vidage : %v", flush)
	}
}

// Longueur des ancres (pfctl -a : 63 caractères) et limite du nombre d'ancres.
func TestAncres(t *testing.T) {
	ok := Tunnel{ID: 41, UUID: u1, Name: "a", Role: SiteToSite, Transport: UDP, Local: local, Remote: []string{"192.0.2.1"}}
	// Un nom d'Enclave long ne pèse plus sur le chemin : seuls les identifiants y entrent.
	long := Enclave{ID: 99999, UUID: edge.UUID, Name: strings.Repeat("e", 32), DefaultPerimeter: 99999}
	ok.ID = 99999
	r, err := Generate(long, []Tunnel{ok}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if r.Tunnels[0].Anchor != "cloison/enclaves/99999/tunnels/99999" ||
		r.Tunnels[0].ProbeAnchor != "cloison/enclaves/99999/perimeters/99999/probes/99999" || len(r.Tunnels[0].ProbeAnchor) != 52 {
		t.Errorf("ancres : %s %s", r.Tunnels[0].Anchor, r.Tunnels[0].ProbeAnchor)
	}
	if strings.Join(r.Hooks, " ; ") != `rdr-anchor "cloison/enclaves/99999/tunnels/*" ; anchor "cloison/enclaves/99999/tunnels/*"` ||
		r.ProbeHooks[0] != `anchor "cloison/enclaves/99999/perimeters/99999/probes/*"` {
		t.Errorf("points d'appel : %v %v", r.Hooks, r.ProbeHooks)
	}
	// Identifiants démesurés : au-delà de 63 caractères, refus à la déclaration.
	huge := Enclave{ID: 4294967295, UUID: edge.UUID, Name: "edge", DefaultPerimeter: 4294967295}
	ok.ID = 4294967295
	if _, err := Generate(huge, []Tunnel{ok}, Options{}); !errors.Is(err, ErrInvalid) {
		t.Errorf("ancre de plus de %d caractères acceptée", MaxAnchorLen)
	}
	// Enclave system : identifiant 0.
	ok.ID = 1
	if r, err := Generate(Enclave{UUID: edge.UUID, Name: "system"}, []Tunnel{ok}, Options{}); err != nil ||
		r.Tunnels[0].ProbeAnchor != "cloison/enclaves/0/perimeters/0/probes/1" {
		t.Errorf("identifiants nuls : %v", err)
	}
	if r.AnchorLimit != DefaultAnchorLimit {
		t.Errorf("limite pour un tunnel : %d", r.AnchorLimit)
	}
	for n, want := range map[int]int{0: 512, 240: 512, 241: 1024, 496: 1024, 497: 1536, 8176: 16384} {
		if got, err := AnchorLimit(n); err != nil || got != want {
			t.Errorf("%d tunnels : limite %d (%v), attendu %d", n, got, err, want)
		}
	}
	if _, err := AnchorLimit(8177); !errors.Is(err, ErrInvalid) {
		t.Error("8177 tunnels acceptés")
	}
}
