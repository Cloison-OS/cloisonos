// SPDX-License-Identifier: BSD-2-Clause

package netclass

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

func pfx(s ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range s {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}

func inAny(ps []netip.Prefix, a netip.Addr) bool {
	return slices.ContainsFunc(ps, func(p netip.Prefix) bool { return p.Contains(a) })
}

// samples rend des adresses au bord et à l'intérieur de tous les alias, plus d'autres au
// hasard dans les deux familles.
func samples(s *Set, random int) []netip.Addr {
	r := rand.New(rand.NewPCG(1, 2))
	var out []netip.Addr
	for _, p := range s.named {
		first := p.Addr()
		last := first.AsSlice()
		for i := p.Bits(); i < len(last)*8; i++ {
			last[i/8] |= 0x80 >> (i % 8)
		}
		l, _ := netip.AddrFromSlice(last)
		out = append(out, first, l)
		for _, a := range []netip.Addr{first.Prev(), l.Next()} {
			if a.IsValid() {
				out = append(out, a)
			}
		}
	}
	for range random {
		var b [16]byte
		for i := range b {
			b[i] = byte(r.Uint32())
		}
		out = append(out, netip.AddrFrom16(b), netip.AddrFrom4([4]byte(b[:4])))
		b[0] = 0x20 | b[0]&0x1f
		out = append(out, netip.AddrFrom16(b))
	}
	return out
}

// Composition décidée dans l'ADR-0037, écrite ici une seconde fois.
func TestOrigin(t *testing.T) {
	want := map[string][]string{
		"NET_PRIVATE": {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10"},
		"NET_BOGON": {"0.0.0.0/8", "127.0.0.0/8", "192.0.0.0/24", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
			"192.88.99.0/24", "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32", "::/128", "::1/128", "::ffff:0:0/96",
			"ff00::/8", "100::/64", "2001:db8::/32", "3fff::/20"},
		"NET_PUBLIC_EXT": {"192.31.196.0/24", "192.175.48.0/24", "2001:4:112::/48", "2620:4f:8000::/48", "2002::/16",
			"2001::/32", "64:ff9b::/96"},
		"NET_PRIVATE_EXT": {"100.64.0.0/10", "198.18.0.0/15", "2001:2::/48", "64:ff9b:1::/48"},
	}
	class := map[string]Class{"NET_PRIVATE": Private, "NET_BOGON": Bogon, "NET_PUBLIC_EXT": PublicExt, "NET_PRIVATE_EXT": PrivateExt}
	s := Origin()
	global := netip.MustParsePrefix("2000::/3")
	for _, a := range samples(s, 2000) {
		groups := 0
		for g, ps := range want {
			in := inAny(pfx(ps...), a)
			if g == "NET_BOGON" && a.Is6() && !global.Contains(a) && !in {
				in = !inAny(pfx(want["NET_PRIVATE"]...), a) && !inAny(pfx(want["NET_PUBLIC_EXT"]...), a) && !inAny(pfx(want["NET_PRIVATE_EXT"]...), a)
			}
			if in {
				groups++
			}
			got, err := s.Resolve(g)
			if err != nil || inAny(got, a) != in {
				t.Fatalf("%s dans %s : attendu %v (%v)", a, g, in, err)
			}
			if s.Table(class[g]).Contains(a) != in {
				t.Fatalf("%s dans la table de %s : attendu %v", a, g, in)
			}
		}
		pub, _ := s.Resolve("NET_PUBLIC")
		if inAny(pub, a) != (groups == 0) || s.Table(Public).Contains(a) != (groups == 0) {
			t.Fatalf("%s dans NET_PUBLIC : attendu %v", a, groups == 0)
		}
		if groups > 1 {
			t.Fatalf("%s dans %d groupes", a, groups)
		}
	}
	for _, a := range s.List() {
		if !a.Shared || a.Description == "" || a.Editable != (tier(a.Name) > 1 && a.Name != netPublic) || a.Computed != (a.Name == netPublic) {
			t.Errorf("alias %+v", a)
		}
		if _, err := s.Resolve(a.Name); err != nil {
			t.Error(err)
		}
	}
	for _, c := range Classes() {
		if a, ok := s.Get(c.Deny()); !ok || len(a.Members) != 1 {
			t.Errorf("%s : %+v", c, a)
		}
	}
}

// checkTable : règles du contrat sur le contenu d'une table.
func checkTable(t *testing.T, s *Set, c Class) {
	t.Helper()
	seen := map[netip.Prefix]bool{}
	tb := s.Table(c)
	for _, e := range tb {
		if e.Prefix.Masked() != e.Prefix || seen[e.Prefix] {
			t.Errorf("%s : %s non canonique, ou présent deux fois", c, e)
		}
		seen[e.Prefix] = true
		if unspecified(e.Prefix) {
			t.Errorf("%s : pf n'enregistre pas %s", c, e)
		}
		if c != Public && (e.Not || e.Prefix.Bits() == 0) {
			t.Errorf("%s : %s réservé à PUBLIC", c, e)
		}
	}
	// Corps d'une requête de cloison-pfd : 64 Kio au plus.
	if n := len(tb.Lines()); n > 65536 {
		t.Errorf("%s : %d octets", c, n)
	}
}

func TestTables(t *testing.T) {
	for name, ch := range map[string][]Change{
		"origine":            nil,
		"vides":              {{Name: "SYS_BOGON_DENY", Members: []string{}}, {Name: "NET_PRIVATE", Members: []string{}}},
		"nombreux CIDR":      {{Name: "NET_BOGON", Members: long(0)}},
		"public et privé":    {{Name: "SYS_PUBLIC_DENY", Members: []string{"NET_PUBLIC", "NET_PRIVATE"}}},
		"public sans calcul": {{Name: "SYS_PUBLIC_DENY", Members: []string{"RFC_1918"}}},
		"plus de public v4":  {{Name: "NET_BOGON", Members: []string{"0.0.0.0/1"}}, {Name: "NET_PRIVATE", Members: []string{"RFC_1918"}}},
		"CIDR partout": {{Name: "NET_PRIVATE", Members: []string{"10.0.0.0/8"}}, {Name: "NET_PRIVATE_EXT", Members: []string{"RFC_6598", "9.9.9.0/24"}},
			{Name: "SYS_PRIVATE_DENY", Members: []string{"NET_PRIVATE", "8.8.4.0/24"}}, {Name: "SYS_PUBLIC_DENY", Members: []string{"NET_PUBLIC", "10.1.0.0/16"}}},
		"non spécifiée seule": {{Name: "SYS_PUBLIC_DENY", Members: []string{"NET_PUBLIC", "::1/128", "0.0.0.1/32", "0.0.0.2/31", "0.0.0.4/30"}}},
		"CIDR dans un public": {{Name: "NET_BOGON", Members: []string{"RFC_1122", "8.8.8.0/24"}}, {Name: "SYS_PUBLIC_DENY", Members: []string{"NET_PUBLIC", "NET_BOGON"}}},
	} {
		s, err := New(ch)
		if err != nil {
			t.Fatalf("%s : %v", name, err)
		}
		for _, c := range Classes() {
			checkTable(t, s, c)
			got, err := s.Resolve(c.Deny())
			if err != nil {
				t.Fatal(err)
			}
			tb := s.Table(c)
			for _, a := range samples(s, 100) {
				if c == Public && a.IsUnspecified() {
					continue // exclusion parfois omise, voir Table
				}
				if tb.Contains(a) != inAny(got, a) {
					t.Fatalf("%s, %s : table et alias diffèrent sur %s", name, c, a)
				}
			}
		}
	}
	s, _ := New([]Change{{Name: "SYS_PUBLIC_DENY", Members: []string{"NET_PUBLIC", "RFC_1918"}}})
	for a, want := range map[string]bool{"8.8.8.8": true, "10.1.1.1": true, "169.254.1.1": false, "2a02::9": true, "fd00::1": false} {
		if s.Table(Public).Contains(netip.MustParseAddr(a)) != want {
			t.Errorf("public et RFC 1918 : %s, attendu %v", a, want)
		}
	}
	// Une plage retirée de son groupe n'est ni publique, ni bogon.
	s, _ = New([]Change{{Name: "NET_PRIVATE", Members: []string{"RFC_1918"}}})
	for _, c := range Classes() {
		if s.Table(c).Contains(netip.MustParseAddr("fd00::1")) {
			t.Errorf("ULA retirée de NET_PRIVATE : dans %s", c)
		}
	}
	// Un préfixe saisi dans SYS_…_DENY est refusé sans changer de groupe ; dans NET_…, il
	// quitte les adresses publiques.
	s, err := New([]Change{{Name: "SYS_PRIVATE_DENY", Members: []string{"10.0.0.0/8", "8.8.8.0/24"}}, {Name: "NET_PRIVATE_EXT", Members: []string{"9.9.9.0/24"}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		a    string
		c    Class
		want bool
	}{{"10.1.1.1", Private, true}, {"192.168.1.1", Private, false}, {"8.8.8.8", Private, true}, {"8.8.8.8", Public, true},
		{"9.9.9.9", PrivateExt, true}, {"9.9.9.9", Public, false}} {
		if s.Table(c.c).Contains(netip.MustParseAddr(c.a)) != c.want {
			t.Errorf("%s dans %s : attendu %v", c.a, c.c, c.want)
		}
	}
	// Une plage bogon ajoutée n'est plus publique.
	s, _ = New([]Change{{Name: "NET_BOGON", Members: []string{"8.8.8.0/24"}}})
	if a := netip.MustParseAddr("8.8.8.8"); s.Table(Public).Contains(a) || !s.Table(Bogon).Contains(a) {
		t.Error("CIDR ajouté à NET_BOGON : encore public")
	}
}

// long rend MaxMembers préfixes parmi les plus longs à écrire, disjoints d'un n à l'autre.
func long(n int) []string {
	var out []string
	for i := range MaxMembers {
		out = append(out, fmt.Sprintf("2a0%d:%x:ffff:ffff:ffff:ffff:ffff:%x/128", n+1, 0x1000+i*7, 0x1000+i*2))
	}
	return out
}

func TestRefusals(t *testing.T) {
	tooMany := make([]string, MaxMembers+1)
	for i, c := range []struct {
		ch   []Change
		want error
	}{
		{[]Change{{"RFC_1918", nil}}, ErrNotEditable},
		{[]Change{{"NET_PUBLIC", nil}}, ErrNotEditable},
		{[]Change{{"NET_MIEN", nil}}, ErrReserved},
		{[]Change{{"net_mien", nil}}, ErrReserved},
		{[]Change{{"SYS_PRIVATE_EXT_DENY", nil}}, ErrReserved},
		{[]Change{{"MIEN", nil}}, ErrReserved},
		{[]Change{{"mien", nil}}, ErrUnknown},
		{[]Change{{"NET_BOGON", nil}, {"NET_BOGON", nil}}, ErrDuplicate},
		{[]Change{{"NET_BOGON", []string{"RFC_1122", "RFC_1122"}}}, ErrDuplicate},
		{[]Change{{"NET_BOGON", []string{"RFC_1"}}}, ErrUnknown},
		{[]Change{{"NET_BOGON", []string{""}}}, ErrUnknown},
		{[]Change{{"NET_BOGON", tooMany}}, ErrTooMany},
		{[]Change{{"NET_BOGON", []string{"0.0.0.0/0"}}}, ErrTooWide},
		{[]Change{{"NET_BOGON", []string{"::/0"}}}, ErrTooWide},
		{[]Change{{"NET_BOGON", []string{"0.0.0.0/1", "128.0.0.0/1"}}}, ErrTooWide},
		{[]Change{{"NET_BOGON", []string{"10.0.0.1/8"}}}, ErrPrefix},
		{[]Change{{"NET_BOGON", []string{"FD00::/8"}}}, ErrPrefix},
		{[]Change{{"NET_BOGON", []string{"::ffff:10.0.0.0/104"}}}, ErrPrefix},
		{[]Change{{"NET_BOGON", []string{"!8.8.8.0/24"}}}, ErrPrefix},
		{[]Change{{"NET_BOGON", []string{"8.8.8.0/24 }"}}}, ErrPrefix},
		{[]Change{{"NET_PRIVATE", []string{"0.0.0.0/32"}}}, ErrUnspecified},
		{[]Change{{"SYS_BOGON_DENY", []string{"::/128"}}}, ErrUnspecified},
		{[]Change{{"SYS_PRIVATE_DENY", []string{"0.0.0.0/1", "128.0.0.0/1"}}}, ErrTooWide},
		{[]Change{{"RFC_1918", []string{"10.0.0.0/8"}}}, ErrNotEditable},
		{[]Change{{"NET_PRIVATE", long(0)}, {"NET_BOGON", long(1)}}, ErrTooLong},
		{[]Change{{"NET_BOGON", []string{"SYS_BOGON_DENY"}}}, ErrMember},
		{[]Change{{"SYS_BOGON_DENY", []string{"NET_PUBLIC"}}}, ErrMember},
		{[]Change{{"SYS_BOGON_DENY", []string{"SYS_PUBLIC_DENY"}}}, ErrMember},
		{[]Change{{"NET_BOGON", []string{"NET_BOGON"}}}, ErrLoop},
		{[]Change{{"NET_BOGON", []string{"NET_PUBLIC"}}}, ErrLoop},
		{[]Change{{"NET_BOGON", []string{"NET_PRIVATE"}}, {"NET_PRIVATE", []string{"NET_BOGON"}}}, ErrLoop},
		{[]Change{{"SYS_BOGON_DENY", []string{"SYS_PRIVATE_DENY"}}, {"SYS_PRIVATE_DENY", []string{"SYS_BOGON_DENY"}}}, ErrLoop},
	} {
		if _, err := New(c.ch); !errors.Is(err, c.want) {
			t.Errorf("cas %d (%.80v) : %v, attendu %v", i, c.ch, err, c.want)
		}
	}
	if _, err := Origin().Resolve("mien"); !errors.Is(err, ErrUnknown) {
		t.Error(err)
	}
	if _, err := New([]Change{{"NET_BOGON", []string{"NET_PRIVATE", "RFC_1122"}}}); err != nil {
		t.Errorf("groupe dans un groupe : %v", err)
	}
}

func TestBlocks(t *testing.T) {
	yes, no := true, false
	if got := (Blocks{}).Refused(); got != "BOGON" {
		t.Errorf("défauts : %s", got)
	}
	decl := Blocks{Private: &yes, Bogon: &no}
	if got := (Blocks{Private: &no, PublicExt: &yes}).Over(decl).Refused(); got != "PUBLIC_EXT" {
		t.Errorf("enregistrée sur déclarée : %q", got)
	}
	// Chaque champ JSON désigne sa case, et aucune autre.
	for _, c := range Classes() {
		var b Blocks
		*b.of(c) = &yes
		if c != Bogon {
			b.Bogon = &no
		}
		j, _ := json.Marshal(b)
		var m map[string]bool
		_ = json.Unmarshal(j, &m)
		var again Blocks
		for k, v := range m {
			f := again.Field(k)
			if f == nil {
				t.Fatalf("%s : champ %s inconnu", c, k)
			}
			*f = &v
		}
		if again.Refused() != string(c) {
			t.Errorf("%s : %s rend %q", c, j, again.Refused())
		}
	}
	if (&Blocks{}).Field("block_autre") != nil {
		t.Error("champ inconnu admis")
	}
}

func TestLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "network.json")
	if p, err := Load(path); !errors.Is(err, os.ErrNotExist) || p != nil {
		t.Fatalf("absente : %v", err)
	}
	write := func(s string) {
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	yes := true
	write(`{"version": 1, "aliases": [{"name": "NET_BOGON", "members": ["8.8.8.0/24"]}],
		"interfaces": [{"name": "vtnet0", "blocks": {"block_public_networks": true, "block_bogon_networks": false}}]}`)
	p, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.Blocks("vtnet0", Blocks{Private: &yes, Bogon: &yes}).Refused(); got != "PUBLIC PRIVATE" {
		t.Errorf("cases : %s", got)
	}
	if got := p.Blocks("vtnet1", Blocks{Private: &yes}).Refused(); got != "PRIVATE BOGON" {
		t.Errorf("interface sans réglage : %s", got)
	}
	if got := p.Aliases.Table(Bogon).Lines(); got != "8.8.8.0/24\n" {
		t.Errorf("NET_BOGON : %s", got)
	}
	write(`{"version":1}`)
	if _, err := Load(path); err != nil {
		t.Errorf("sans réglage : %v", err)
	}
	bad := map[string]string{
		"vide":              "",
		"tronquée":          `{"version":1`,
		"tableau":           `[]`,
		"sans version":      `{}`,
		"autre version":     `{"version":2}`,
		"champ inconnu":     `{"version":1,"autre":1}`,
		"casse":             `{"version":1,"Aliases":[]}`,
		"clé en double":     `{"version":1,"version":1}`,
		"suite":             `{"version":1}{}`,
		"null":              `{"version":1,"aliases":null}`,
		"membres absents":   `{"version":1,"aliases":[{"name":"NET_BOGON"}]}`,
		"case null":         `{"version":1,"interfaces":[{"name":"vtnet0","blocks":{"block_bogon_networks":null}}]}`,
		"case en texte":     `{"version":1,"interfaces":[{"name":"vtnet0","blocks":{"block_bogon_networks":"false"}}]}`,
		"case inconnue":     `{"version":1,"interfaces":[{"name":"vtnet0","blocks":{"block_lan":true}}]}`,
		"nom d'interface":   `{"version":1,"interfaces":[{"name":"vtnet0\" x","blocks":{}}]}`,
		"interface double":  `{"version":1,"interfaces":[{"name":"vtnet0","blocks":{}},{"name":"vtnet0","blocks":{}}]}`,
		"alias refusé":      `{"version":1,"aliases":[{"name":"RFC_1918","members":[]}],"interfaces":[{"name":"vtnet0","blocks":{"block_bogon_networks":false}}]}`,
		"trop gros":         `{"version":1}` + strings.Repeat(" ", MaxConfig),
		"trop d'interfaces": `{"version":1,"interfaces":[` + strings.TrimSuffix(strings.Repeat(`{"name":"vtnet0","blocks":{}},`, 65), ",") + `]}`,
	}
	for name, s := range bad {
		write(s)
		p, err := Load(path)
		if err == nil || p != nil || errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s : %v", name, err)
		}
	}
	// Ni lien suivi, ni attente sur un tube.
	target := path + ".cible"
	if err := os.Rename(path, target); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte(`{"version":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Error("lien symbolique suivi")
	}
	os.Remove(path)
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Error("tube lu")
	}
	os.Remove(path)
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Error("répertoire lu")
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(`{"version":1,"aliases":[{"name":"NET_BOGON","members":["RFC_1122","8.8.8.0/24"]}],"interfaces":[{"name":"vtnet0","blocks":{"block_public_networks":true}}]}`))
	f.Add([]byte(`{"version":1,"aliases":[{"name":"SYS_PUBLIC_DENY","members":["NET_PUBLIC","NET_BOGON"]}]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := Parse(b)
		if err != nil {
			return
		}
		for _, c := range Classes() {
			checkTable(t, p.Aliases, c)
		}
	})
}

// Refusée ou disparue, la configuration laisse place à la dernière valide ; aux valeurs
// d'origine seulement s'il n'y en a jamais eu.
func TestRecall(t *testing.T) {
	dir := t.TempDir()
	path, last := filepath.Join(dir, "network.json"), filepath.Join(dir, "last.json")
	const saved = `{"version":1,"interfaces":[{"name":"vtnet0","blocks":{"block_private_networks":true}}]}`
	check := func(name string, from Source, failed bool, refused string) {
		t.Helper()
		p, got, err := Recall(path, last)
		if p == nil || got != from || (err != nil) != failed || p.Blocks("vtnet0", Blocks{}).Refused() != refused {
			t.Fatalf("%s : %s, %v", name, got, err)
		}
	}
	write := func(path, s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	check("jamais écrite", FromOrigin, false, "BOGON")
	write(path, "{")
	check("refusée, aucune valide", FromOrigin, true, "BOGON")
	write(path, saved)
	check("valide", FromFile, false, "PRIVATE BOGON")
	write(last, saved)
	write(path, "{")
	check("refusée", FromLast, true, "PRIVATE BOGON")
	os.Remove(path)
	check("disparue", FromLast, true, "PRIVATE BOGON")
	write(last, "{")
	check("les deux refusées", FromOrigin, true, "BOGON")
}

func TestConfigEdit(t *testing.T) {
	yes, no := true, false
	c := OriginPolicy().Config()
	c.SetAlias("NET_BOGON", []string{})
	c.SetBlocks("vtnet0", Blocks{Private: &yes})
	c.SetBlocks("vtnet0", Blocks{Bogon: &no})
	b, p, err := c.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if q, err := Parse(b); err != nil || q.Aliases.Table(Bogon).Lines() != "" || p.Aliases.Table(Bogon).Lines() != "" {
		t.Errorf("alias vidé : %v", err)
	}
	if got := p.Blocks("vtnet0", Blocks{}).Refused(); got != "PRIVATE" {
		t.Errorf("cases : %s", got)
	}
	d := p.Config()
	d.SetAlias("NET_BOGON", nil)
	d.SetBlocks("vtnet0", Blocks{Private: &no})
	if len(d.Aliases) != 0 || len(p.Config().Aliases) != 1 || p.Config().Interfaces[0].Blocks.Refused() != "PRIVATE" {
		t.Error("retour à l'origine, ou copie partagée")
	}
	d.SetAlias("NET_PRIVATE", []string{"NET_PRIVATE_EXT"})
	d.SetAlias("NET_PRIVATE_EXT", []string{"NET_PRIVATE"})
	var r *Refusal
	if _, _, err := d.Encode(); !errors.As(err, &r) || !errors.Is(err, ErrLoop) {
		t.Errorf("boucle : %v", err)
	}
}

func TestPublic(t *testing.T) {
	s := Origin()
	for a, want := range map[string]bool{"8.8.8.8": true, "::ffff:8.8.8.8": true, "2606:4700::1": true, "10.0.3.15": false,
		"100.64.0.1": false, "fe80::1%vtnet0": false, "192.0.2.1": false, "2002::1": false} {
		if got := s.Public(netip.MustParseAddr(a)); got != want {
			t.Errorf("%s : %v", a, got)
		}
	}
}

// Pair d'un tunnel dans une classe refusée (ADR-0037, § 2), même en partie.
func TestPeerRefused(t *testing.T) {
	yes, no := true, false
	p := OriginPolicy()
	for _, c := range []struct {
		blocks Blocks
		peer   string
		want   Class
	}{
		{Blocks{}, "8.8.8.8/32", ""}, {Blocks{Public: &yes}, "8.8.8.8/32", Public}, {Blocks{Public: &yes}, "10.1.0.0/16", ""},
		{Blocks{Private: &yes}, "10.1.0.0/16", Private}, {Blocks{Private: &yes}, "8.0.0.0/6", Private}, {Blocks{}, "10.1.0.0/16", ""},
		{Blocks{Private: &yes}, "fd00::1/128", Private}, {Blocks{}, "192.0.2.1/32", Bogon}, {Blocks{Bogon: &no}, "192.0.2.1/32", ""},
		{Blocks{PrivateExt: &yes}, "100.64.1.0/24", PrivateExt},
	} {
		if got := p.PeerRefused(c.blocks, netip.MustParsePrefix(c.peer)); got != c.want {
			t.Errorf("%s (%s) : %q", c.peer, c.blocks.Refused(), got)
		}
	}
}
