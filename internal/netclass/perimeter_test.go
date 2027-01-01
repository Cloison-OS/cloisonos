// SPDX-License-Identifier: BSD-2-Clause

package netclass

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

const (
	lyon, paris, partner, nomads = "tunnel-lyon", "tunnel-paris", "tunnel-partenaire", "tunnel-nomades"
	lan1, lan2, wan              = "if-lan1", "if-lan2", "if-wan"
)

func nets(s ...string) (out []netip.Prefix) {
	for _, p := range s {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}

// site : edge, deux réseaux locaux de même plage, trois tunnels de sites et un de nomades.
func site() *Site {
	return &Site{Enclave: 2, Tunnels: []Tunnel{{2, 1, lyon, "lyon", "ipsec1", nil}, {2, 2, paris, "paris", "ipsec2", nil},
		{2, 3, partner, "partenaire", "ipsec3", nil}, {2, 4, nomads, "nomades", "", nets("10.250.0.0/24")}},
		LANs: []LAN{{wan, "vtnet0", 0, nets("192.0.2.1/24")}, {lan1, "vtnet1", 2, nets("172.16.50.1/24", "fd00:50::1/64")},
			{lan2, "vtnet2", 3, nets("172.16.50.1/24", "172.16.50.7/24")}},
		Addresses: []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("172.16.50.1"), netip.MustParseAddr("172.16.50.7"), netip.MustParseAddr("fd00:50::1")}}
}

var web = Allow{EndRemote, EndExposures, []Service{{ProtoTCP, []string{"443", "8000-8010"}}, {ProtoICMP, nil}}}

// perim : un binding par réseau distant de remotes (tunnel=réseau,réseau), une exposure par
// exposes (interface=local[>identité]).
func perim(id uint32, remotes, exposes string) *Perimeter {
	p := &Perimeter{Enclave: 2, ID: id, UUID: fmt.Sprintf("019b7000-0000-7000-8000-%012d", id), Name: fmt.Sprint("p", id), Version: 1,
		CreatedAt: time.Unix(1, 0).UTC(), UpdatedAt: time.Unix(1, 0).UTC(), Bindings: []Binding{}, Exposures: []Exposure{}, Policies: []Allow{web}}
	for _, r := range strings.Fields(remotes) {
		t, list, _ := strings.Cut(r, "=")
		b := Binding{Tunnel: t}
		if list != "" {
			b.RemotePrefixes = strings.Split(list, ",")
		}
		p.Bindings = append(p.Bindings, b)
	}
	for _, x := range strings.Fields(exposes) {
		i, l, _ := strings.Cut(x, "=")
		l, binat, _ := strings.Cut(l, ">")
		p.Exposures = append(p.Exposures, Exposure{i, l, binat})
	}
	return p
}

func refusal(err error) (RefusalKind, string) {
	var no *PerimeterRefusal
	if errors.As(err, &no) {
		return no.Kind, no.Pointer
	}
	return -1, ""
}

func TestPerimeterRefused(t *testing.T) {
	const x = lan1 + "=172.16.50.0/24"
	many := func(n int, f string) string {
		var s []string
		for i := range n {
			s = append(s, fmt.Sprintf(f, i))
		}
		return strings.Join(s, ",")
	}
	for _, c := range []struct {
		remotes, exposes, at string
	}{
		{"", x, "/bindings"}, {lyon + "=10.1.0.0/16", "", "/exposures"},
		{lyon + "=10.1.0.1/16", x, "/bindings/0/remote_prefixes/0"}, {lyon + "=10.1.0.0/16,0.0.0.0/0", x, "/bindings/0/remote_prefixes/1"},
		{lyon + "=010.1.0.0/16", x, "/bindings/0/remote_prefixes/0"}, {lyon + "=10.1.0.0", x, "/bindings/0/remote_prefixes/0"},
		{lyon + "=::/0", x, "/bindings/0/remote_prefixes/0"}, {lyon + "=127.0.0.0/8", x, "/bindings/0/remote_prefixes/0"},
		{lyon + "=0.0.0.0/1", x, "/bindings/0/remote_prefixes/0"}, {lyon + "=224.0.0.0/4", x, "/bindings/0/remote_prefixes/0"},
		{lyon + "=fe80::/64", x, "/bindings/0/remote_prefixes/0"}, {lyon + "=::ffff:10.0.0.0/104", x, "/bindings/0/remote_prefixes/0"},
		{lyon + "=203.0.113.0/24", x, "/bindings/0/remote_prefixes/0"}, {lyon + "=192.0.0.0/24", x, "/bindings/0/remote_prefixes/0"},
		{lyon + "=fd6b:3e91:c4d7::/64", x, "/bindings/0/remote_prefixes/0"},
		{lyon + "=10.1.0.0/16,10.1.2.0/24", x, "/bindings/0/remote_prefixes/1"}, {lyon + "=10.1.0.0/16 " + paris + "=10.0.0.0/8", x, "/bindings/1/remote_prefixes/0"},
		{lyon + "=10.1.0.0/16 " + lyon + "=10.2.0.0/16", x, "/bindings/1/tunnel"}, {lyon + "=" + many(33, "10.%d.0.0/16"), x, "/bindings/0/remote_prefixes"},
		{"inconnu=10.1.0.0/16", x, "/bindings/0/tunnel"}, {lyon, x, "/bindings/0/remote_prefixes"}, {nomads + "=10.1.0.0/16", x, "/bindings/0/remote_prefixes"},
		{nomads + " " + lyon + "=10.1.0.0/16", x, "/bindings/0/tunnel"}, {lyon + "=10.1.0.0/16", "inconnue=172.16.50.0/24", "/exposures/0/interface"},
		{lyon + "=10.1.0.0/16", lan1 + "=172.16.50.1/24", "/exposures/0/local"}, {lyon + "=10.1.0.0/16", x + ">10.9.0.0/25", "/exposures/0/binat"},
		{lyon + "=10.1.0.0/16", x + ">fd00:9::/24", "/exposures/0/binat"}, {lyon + "=10.1.0.0/16", x + ">224.0.1.0/24", "/exposures/0/binat"},
		{lyon + "=10.1.0.0/16", x + " " + lan1 + "=172.16.50.0/25>10.9.0.0/25", "/exposures/1/local"},
		{lyon + "=10.1.0.0/16", x + " " + lan2 + "=172.16.50.0/24", "/exposures/1/local"},
		{lyon + "=10.1.0.0/16", x + ">10.9.0.0/24 " + lan2 + "=172.16.50.0/24>10.9.0.0/24", "/exposures/1/binat"},
	} {
		if kind, at := refusal(site().Check(perim(1, c.remotes, c.exposes), nil)); kind != RefusedField || at != c.at {
			t.Errorf("%.80s | %s : %d %s, attendu %s", c.remotes, c.exposes, kind, at, c.at)
		}
	}
	for _, c := range []struct {
		remotes, exposes, at string
	}{
		{lyon + "=10.1.0.0/16", wan + "=192.0.2.0/24", "/exposures/0/interface"}, {lyon + "=10.1.0.0/16", lan1 + "=172.16.0.0/16", "/exposures/0/local"},
		{lyon + "=10.1.0.0/16", lan1 + "=172.16.51.0/24", "/exposures/0/local"}, {lyon + "=172.16.0.0/16", lan1 + "=172.16.50.20/32", "/bindings/0/remote_prefixes/0"},
		{lyon + "=10.9.0.0/16", x + ">10.9.1.0/24", "/bindings/0/remote_prefixes/0"},
	} {
		if kind, at := refusal(site().Check(perim(1, c.remotes, c.exposes), nil)); kind != RefusedConflict || at != c.at {
			t.Errorf("%s | %s : %d %s, attendu conflit %s", c.remotes, c.exposes, kind, at, c.at)
		}
	}
	policies := func(a ...Allow) *Perimeter {
		p := perim(1, lyon+"=10.1.0.0/16", x)
		p.Policies = a
		return p
	}
	svc := func(proto string, ports ...string) Allow {
		return Allow{EndRemote, EndExposures, []Service{{proto, ports}}}
	}
	for at, p := range map[string]*Perimeter{
		"/policies/0/to":                  policies(Allow{EndRemote, EndRemote, web.Services}),
		"/policies/0/from":                policies(Allow{"", EndRemote, web.Services}),
		"/policies/1/services":            policies(web, Allow{EndRemote, EndExposures, nil}),
		"/policies/0/services/0/protocol": policies(svc("esp")),
		"/policies/0/services/0/ports":    policies(svc(ProtoICMP, "1")),
		"/policies/0/services/0/ports/0":  policies(svc(ProtoTCP, "0")),
		"/policies/0/services/0/ports/1":  policies(svc(ProtoTCP, "1", "65536")),
		"/policies/0/services/0/ports/2":  policies(svc(ProtoUDP, "1", "2", "9-8")),
		"/policies/0/services/0/ports/3":  policies(svc(ProtoUDP, "1", "2", "3", "080")),
		"/policies/0/services/0/ports/4":  policies(svc(ProtoUDP, "1", "2", "3", "4", "1 }")),
		"/policies":                       policies(make([]Allow, MaxPolicies+1)...),
	} {
		if kind, got := refusal(site().Check(p, nil)); kind != RefusedField || got != at {
			t.Errorf("%+v : %d %s, attendu %s", p.Policies, kind, got, at)
		}
	}
	big := perim(1, lyon+"="+many(32, "10.%d.0.0/16"), "")
	for i := range 32 {
		big.Exposures = append(big.Exposures, Exposure{lan1, fmt.Sprintf("172.16.50.%d/32", 20+i), ""})
	}
	big.Policies = append(big.Policies, Allow{EndExposures, EndRemote, []Service{{ProtoAny, nil}}})
	if kind, _ := refusal(site().Check(big, nil)); kind != RefusedLimit {
		t.Errorf("plafond de règles : %d règles admises", len(site().Rules(big)))
	}
}

func TestPerimeterConflicts(t *testing.T) {
	base := []Perimeter{*perim(1, lyon+"=10.1.0.0/16 "+paris+"=10.2.0.0/16", lan1+"=172.16.50.0/24"), *perim(4, nomads, lan1+"=172.16.50.8/32")}
	for _, c := range []struct {
		remotes, exposes, at string
	}{
		{partner + "=10.2.3.0/24", lan1 + "=172.16.50.20/32>10.184.3.20/32", "/bindings/0/remote_prefixes/0"}, // même interface
		{partner + "=10.250.0.0/16", lan1 + "=172.16.50.0/24", "/bindings/0/remote_prefixes/0"},               // pool des nomades
		{nomads, lan2 + "=172.16.50.0/24>10.184.2.0/24", "/bindings/0/tunnel"},
		{partner + "=10.1.0.0/16", lan2 + "=172.16.50.0/24", "/exposures/0"},                             // même couple
		{lyon + "=10.1.0.0/16", lan2 + "=172.16.50.0/24>10.184.2.0/24", "/bindings/0/remote_prefixes/0"}, // même tunnel
		{partner + "=10.3.0.0/16", lan1 + "=172.16.50.0/24>10.1.7.0/24", "/exposures/0"},
	} {
		if kind, at := refusal(site().Check(perim(9, c.remotes, c.exposes), base)); kind != RefusedConflict || at != c.at {
			t.Errorf("%s | %s : %d %s, attendu %s", c.remotes, c.exposes, kind, at, c.at)
		}
	}
	for _, c := range [][2]string{
		{partner + "=10.3.0.0/16", lan1 + "=172.16.50.0/24"}, {lyon + "=10.11.0.0/16", lan1 + "=172.16.50.0/24"},
		{partner + "=10.1.0.0/16", lan2 + "=172.16.50.0/24>10.184.2.0/24"}, {partner + "=10.3.0.0/16,fd00:3::/64", lan1 + "=172.16.50.0/24 " + lan2 + "=172.16.50.0/24>10.184.2.0/24"},
	} {
		if err := site().Check(perim(9, c[0], c[1]), base); err != nil {
			t.Errorf("%v : %v", c, err)
		}
	}
	// Un Perimeter ne se heurte ni à lui-même, ni à celui d'une autre Enclave.
	other := *perim(7, lyon+"=10.1.0.0/16", lan1+"=172.16.50.0/24")
	other.Enclave = 3
	if err := site().Check(&base[0], append(base, other)); err != nil {
		t.Error(err)
	}
	// Un nouvel adressage garde aux Perimeters leurs réseaux et leur table.
	for _, c := range []struct {
		a  Addressing
		by string
	}{
		{v4("", "172.16.50.2/24"), ""}, {v4("", "172.16.51.1/24"), "p1"}, {v4("172.16.50.9", "172.16.50.1/24"), "p1"}, {Addressing{}, "p1"},
		{v4("", "172.16.50.1/24", "10.2.0.1/16"), "p1"},
	} {
		if by, err := site().Readdress(lan1, c.a, base); by != c.by || (err == nil) != (by == "") {
			t.Errorf("%+v : %q %v", c.a, by, err)
		}
	}
	if by, _ := site().Readdress(lan2, Addressing{}, base); by != "" {
		t.Error("interface libre retenue par " + by)
	}
}

func TestPerimeterRules(t *testing.T) {
	s := site()
	p := perim(7, lyon+"=10.1.0.0/16,fd00:1::/64", lan2+"=172.16.50.0/24>10.184.2.0/24")
	p.Policies = append(p.Policies, Allow{EndExposures, EndRemote, []Service{{ProtoAny, nil}}})
	const end = ` rtable 3 label "perimeter:7" label "perimeter:7:tunnel:1" tag ENCLAVE`
	want := []string{
		`block in log quick on ipsec inet from any to 10.184.2.1 label "perimeter:7:appliance"`,
		`block in log quick on ipsec inet from any to 10.184.2.7 label "perimeter:7:appliance"`,
		`pass in quick on ipsec1 inet proto tcp from 10.1.0.0/16 to 10.184.2.0/24 port 443 keep state (if-bound)` + end,
		`pass in quick on ipsec1 inet proto tcp from 10.1.0.0/16 to 10.184.2.0/24 port 8000:8010 keep state (if-bound)` + end,
		`pass in quick on ipsec1 inet proto icmp from 10.1.0.0/16 to 10.184.2.0/24 icmp-type echoreq keep state (if-bound)` + end,
		`pass in quick on vtnet2 inet from 172.16.50.0/24 to 10.1.0.0/16 keep state (if-bound)` + end + ` nat-to 10.184.2.0/24 bitmask static-port`,
		`pass out quick on vtnet2 inet from 10.1.0.0/16 to 10.184.2.0/24 received-on ipsec1 keep state (if-bound)` + end + ` rdr-to 172.16.50.0/24 bitmask`,
		`pass out quick on ipsec1 inet from 10.184.2.0/24 to 10.1.0.0/16 received-on vtnet2 keep state (if-bound)` + end,
		`block in log quick on ipsec1 inet from 10.1.0.0/16 to any label "perimeter:7:refused"`,
		`block in log quick on vtnet2 inet from any to 10.1.0.0/16 label "perimeter:7:refused"`,
	}
	var got []string
	for _, r := range s.Rules(p) {
		got = append(got, r.Text)
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("règles :\n%s", strings.Join(got, "\n"))
	}
	if r := fmt.Sprint(s.Routes(p)); r != "[{3 10.184.2.0/24 vtnet2} {3 10.1.0.0/16 ipsec1}]" {
		t.Errorf("routes : %s", r)
	}
	// Aucune autorisation : rien ne passe, ni à l'entrée, ni à la sortie.
	p.Policies = nil
	for _, r := range s.Rules(p) {
		if strings.HasPrefix(r.Text, "pass") {
			t.Errorf("sans autorisation : %s", r.Text)
		}
	}
	if r := s.Rules(perim(1, nomads, lan1+"=172.16.50.0/24")); len(r) != 0 {
		t.Errorf("nomades : %v", r)
	}
	for _, c := range [][4]string{{"172.16.50.7", "172.16.50.0/24", "10.184.2.0/24", "10.184.2.7"}, {"172.16.50.7", "172.16.50.4/30", "10.184.2.128/30", "10.184.2.131"},
		{"fd00:50::1:7", "fd00:50::/64", "fd00:202::/64", "fd00:202::1:7"}, {"10.1.2.3", "10.1.2.3/32", "192.168.0.9/32", "192.168.0.9"}} {
		if got := image(netip.MustParseAddr(c[0]), netip.MustParsePrefix(c[1]), netip.MustParsePrefix(c[2])); got.String() != c[3] {
			t.Errorf("%v : %s", c, got)
		}
	}
}

// Configuration enregistrée : elle se relit telle quelle, et un seul Perimeter refusé la fait
// refuser en entier.
func TestConfigPerimeters(t *testing.T) {
	p := *perim(1, "019b7000-0000-7000-8000-0000000000aa=10.1.0.0/16", "019b7000-0000-7000-8000-0000000000bb=172.16.50.0/24")
	c := Config{Version: 1, Perimeters: []Perimeter{p}}
	_, pol, err := c.Encode()
	if err != nil {
		t.Fatal(err)
	}
	read := pol.Config()
	if got := read.EnclavePerimeters(2); len(got) != 1 || fmt.Sprint(got[0]) != fmt.Sprint(p) {
		t.Errorf("%+v", got)
	}
	for name, edit := range map[string]func(*Perimeter){
		"mgmt": func(p *Perimeter) { p.Enclave = 1 }, "id 0": func(p *Perimeter) { p.ID = 0 }, "default": func(p *Perimeter) { p.Name = "default" },
		"nom": func(p *Perimeter) { p.Name = "A" }, "réservé": func(p *Perimeter) { p.Name = "automatic" }, "uuid": func(p *Perimeter) { p.UUID = "x" },
		"réseau": func(p *Perimeter) { p.Bindings = []Binding{{Tunnel: "a", RemotePrefixes: []string{"10.1.0.0/16 }"}}} },
		"texte":  func(p *Perimeter) { p.Description = "a\nb" },
	} {
		q := p
		edit(&q)
		if _, _, err := (Config{Version: 1, Perimeters: []Perimeter{q}}).Encode(); err == nil {
			t.Errorf("%s : admis", name)
		}
	}
	same := p
	same.ID, same.Name = 2, "p2"
	if _, _, err := (Config{Version: 1, Perimeters: []Perimeter{p, same}}).Encode(); !errors.Is(err, ErrDuplicate) {
		t.Errorf("UUID en double : %v", err)
	}
	var all []Perimeter
	for i := range uint32(MaxPerimeters + 1) {
		all = append(all, *perim(i+1, "x=10.1.0.0/16", "y=172.16.50.0/24"))
	}
	if _, _, err := (Config{Version: 1, Perimeters: all}).Encode(); err == nil {
		t.Error("plafond de Perimeters dépassé")
	}
}
