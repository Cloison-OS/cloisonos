// SPDX-License-Identifier: BSD-2-Clause

package enclavectl

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/enclavestate"
	"github.com/Cloison-OS/cloisonos/internal/netclass"
	"github.com/Cloison-OS/cloisonos/internal/tunnelrules"
)

const (
	change1 = "11111111111111111111111111111111"
	change2 = "22222222222222222222222222222222"
)

func static(change, gw string, addrs ...string) netclass.Addressing {
	return netclass.Addressing{Change: change, IPv4: netclass.IPv4{Addresses: addrs, Gateway: gw}, IPv6: netclass.IPv6{Addresses: []string{}}}
}

// save enregistre l'adressage d'une interface, comme l'API.
func (b *bench) save(name string, a netclass.Addressing) {
	b.t.Helper()
	c := netclass.Config{Version: 1}
	c.SetAddressing(name, a)
	j, _, err := c.Encode()
	if err == nil {
		err = os.WriteFile(b.Config, j, 0o600)
	}
	if err != nil {
		b.t.Fatal(err)
	}
}

func (b *bench) published(name string) enclavestate.Addressing {
	b.t.Helper()
	n, err := enclavestate.LoadNetwork(filepath.Join(filepath.Dir(b.StateFile), "network.json"))
	if err != nil {
		b.t.Fatal(err)
	}
	i, _ := n.Find(name)
	if i.Addressing == nil {
		b.t.Fatalf("%s : adressage non publié", name)
	}
	return *i.Addressing
}

// expect contrôle l'état publié et l'adresse en vigueur (vide : DHCP).
func (b *bench) expect(name, state, addr string) enclavestate.Addressing {
	b.t.Helper()
	a := b.published(name)
	got := strings.Join(a.InForce.IPv4.Addresses, ",")
	if a.State != state || got != addr || a.InForce.IPv4.DHCP != (addr == "") {
		b.t.Errorf("%s : %+v, attendu %s %s", name, a, state, addr)
	}
	return a
}

func (b *bench) up() {
	b.t.Helper()
	if err := b.Up(b.t.Context()); err != nil {
		b.t.Fatal(err)
	}
}

func (b *bench) refresh() {
	b.t.Helper()
	b.log = nil
	if err := b.Refresh(b.t.Context()); err != nil {
		b.t.Fatal(err)
	}
}

func (b *bench) reboot() {
	b.t.Helper()
	if err := b.Down(b.t.Context()); err != nil {
		b.t.Fatal(err)
	}
	b.log = nil
	b.up()
}

// has exige des commandes, dans cet ordre.
func (b *bench) has(parts ...string) {
	b.t.Helper()
	at := 0
	for _, p := range parts {
		for ; at < len(b.log) && !strings.Contains(b.log[at], p); at++ {
		}
		if at == len(b.log) {
			b.t.Fatalf("commande absente ou mal placée : %s\n%s", p, strings.Join(b.log, "\n"))
		}
	}
}

func TestReaddressEdge(t *testing.T) {
	b := newBench(t, dual())
	b.up()
	if a := b.expect("vtnet0", "applied", "203.0.113.10/24"); a.InForce.IPv4.Gateway != "203.0.113.1" || a.InForce.IPv6.Gateway != "fe80::1" ||
		len(a.InForce.IPv6.Addresses) != 1 || a.Change != "" {
		t.Errorf("initialisation : %+v", a)
	}
	b.expect("vtnet1", "applied", "")
	b.save("vtnet0", static(change1, "192.0.2.1", "192.0.2.7/24", "192.0.2.8/24"))
	b.refresh()
	// IPv6 disparaît : pf d'abord ; les anciennes adresses avant les nouvelles, les routes ensuite.
	b.has("jexec edge /sbin/pfctl -q -p /dev/stdout -f -", "vtnet0 inet 203.0.113.10 -alias", "vtnet0 inet6 2001:db8::10 -alias", "vtnet0 inet6 ifdisabled", "vtnet0 inet6 fe80::1:2%vtnet0 -alias",
		"vtnet0 inet 192.0.2.7/24 alias", "vtnet0 inet 192.0.2.8/24 alias", "route -j edge -n delete -inet default", "route -j edge -n add -inet default 192.0.2.1",
		"jexec edge /sbin/pfctl -q -p /dev/stdin -F states")
	if a := b.expect("vtnet0", "applied", "192.0.2.7/24,192.0.2.8/24"); a.Change != change1 {
		t.Errorf("%+v", a)
	}
	// Route de l'initialisation sans passerelle : écartée, signalée. pf : rechargé sans alerte.
	if b.at("add -inet 198.51.100.0/24") >= 0 || b.events("enclave.routes.dropped") != 1 || b.events("enclave.pf.drift") != 0 {
		t.Error("route écartée, ou alerte pf")
	}
	b.refresh()
	if b.at("ifconfig -j edge vtnet0 inet") >= 0 || b.at("/sbin/route") >= 0 {
		t.Errorf("réappliqué sans raison\n%s", strings.Join(b.log, "\n"))
	}
	b.reboot()
	b.has("ifconfig -j edge vtnet0 inet 192.0.2.7/24", "vtnet0 inet 192.0.2.8/24 alias", "add -inet default 192.0.2.1")
	b.expect("vtnet0", "applied", "192.0.2.7/24,192.0.2.8/24")
	// La configuration de l'API perdue ne change rien : le registre fait foi.
	os.Remove(b.Config)
	os.Remove(filepath.Join(b.StateDir, LastConfig))
	b.reboot()
	b.expect("vtnet0", "applied", "192.0.2.7/24,192.0.2.8/24")
	// Retour en DHCP, avec un alias.
	a := static(change2, "", "192.0.2.8/24")
	a.IPv4.DHCP = true
	b.save("vtnet0", a)
	b.refresh()
	b.has("vtnet0 inet 192.0.2.7 -alias", "route -j edge -n delete -inet default", "jexec edge /sbin/dhclient -c /var/run/cloison/dhcp/dhclient.conf.vtnet0")
	if s, err := os.ReadFile(filepath.Join(b.Run, "dhcp/edge/dhclient-script.vtnet0")); err != nil || strings.Contains(string(s), "unset new_routers") {
		t.Errorf("script de dhclient : %v\n%s", err, s)
	}
}

func TestReaddressMgmt(t *testing.T) {
	b := newBench(t, dual())
	b.Restart = []string{"cloison_relayd"}
	b.up()
	want := static(change1, "10.0.3.2", "10.0.3.77/24")
	b.save("vtnet1", want)
	b.admin = "10.0.3.77/24"
	b.refresh()
	b.has("pkill -j mgmt -f dhclient: vtnet1", "vtnet1 inet 10.0.3.15 -alias", "vtnet1 inet 10.0.3.77/24 alias", "add -inet default 10.0.3.2", "service cloison_relayd restart")
	a := b.expect("vtnet1", "unconfirmed", "10.0.3.77/24")
	if !a.Deadline.Equal(b.now().Add(trialDelay)) || !a.AppliedAt.Equal(b.now()) {
		t.Errorf("échéance : %+v", a)
	}
	// Avant l'échéance : rien ne bouge.
	b.clock = b.clock.Add(trialDelay - time.Second)
	b.refresh()
	b.expect("vtnet1", "unconfirmed", "10.0.3.77/24")
	// Confirmé : gardé après l'échéance et un redémarrage.
	want.Confirmed = true
	b.save("vtnet1", want)
	b.clock = b.clock.Add(time.Minute)
	b.refresh()
	b.expect("vtnet1", "applied", "10.0.3.77/24")
	b.clock = b.clock.Add(time.Hour)
	b.refresh()
	b.reboot()
	b.expect("vtnet1", "applied", "10.0.3.77/24")

	// Second changement, sans confirmation : retour au dernier confirmé.
	b.save("vtnet1", static(change2, "", "10.0.9.9/24"))
	b.admin = "10.0.9.9/24"
	b.refresh()
	b.expect("vtnet1", "unconfirmed", "10.0.9.9/24")
	b.clock = b.clock.Add(trialDelay)
	b.admin = "10.0.3.77/24"
	b.refresh()
	b.has("vtnet1 inet 10.0.9.9 -alias", "vtnet1 inet 10.0.3.77/24 alias", "add -inet default 10.0.3.2", "service cloison_relayd restart")
	if a := b.expect("vtnet1", "reverted", "10.0.3.77/24"); a.Change != change2 || a.Detail != revertTimeout {
		t.Errorf("%+v", a)
	}
	// Une confirmation tardive est sans effet.
	late := static(change2, "", "10.0.9.9/24")
	late.Confirmed = true
	b.save("vtnet1", late)
	b.refresh()
	b.expect("vtnet1", "reverted", "10.0.3.77/24")
	// Horloge reculée pendant un essai : annulé.
	b.save("vtnet1", static(change1, "", "10.0.9.9/24"))
	b.refresh()
	b.expect("vtnet1", "unconfirmed", "10.0.9.9/24")
	b.clock = b.clock.Add(-time.Hour)
	b.refresh()
	b.expect("vtnet1", "reverted", "10.0.3.77/24")
	if b.events("enclave.addressing.reverted") != 2 {
		t.Errorf("%d retours à l'audit", b.events("enclave.addressing.reverted"))
	}
}

func TestReaddressReboot(t *testing.T) {
	// Coupure pendant l'essai.
	b := newBench(t, dual())
	b.up()
	want := static(change1, "", "10.0.3.77/24")
	b.save("vtnet1", want)
	b.refresh()
	b.expect("vtnet1", "unconfirmed", "10.0.3.77/24")
	b.reboot()
	if a := b.expect("vtnet1", "reverted", ""); a.Detail != revertReboot {
		t.Errorf("%+v", a)
	}
	b.refresh()
	b.expect("vtnet1", "reverted", "")
	// Coupure après la confirmation, avant que l'outil ne l'ait lue.
	want.Change = change2
	b.save("vtnet1", want)
	b.refresh()
	want.Confirmed = true
	b.save("vtnet1", want)
	b.reboot()
	b.expect("vtnet1", "applied", "10.0.3.77/24")
	// Coupure avant l'application.
	b.save("vtnet1", static(change1, "", "10.0.3.99/24"))
	b.reboot()
	if a := b.expect("vtnet1", "reverted", "10.0.3.77/24"); a.Detail != revertReboot {
		t.Errorf("%+v", a)
	}
	// edge : appliqué au démarrage ; rejeté s'il empêche la création.
	b = newBench(t, dual())
	b.up()
	b.save("vtnet0", static(change1, "", "192.0.2.7/24"))
	b.reboot()
	b.expect("vtnet0", "applied", "192.0.2.7/24")
	b.save("vtnet0", static(change2, "", "192.0.2.66/24"))
	b.fail = func(l string) bool { return strings.Contains(l, "192.0.2.66/24") }
	b.reboot()
	if a := b.expect("vtnet0", "reverted", "192.0.2.7/24"); !strings.HasPrefix(a.Detail, "échec au démarrage") || b.statuses() != "system=up mgmt=up edge=up" {
		t.Errorf("%+v %s", a, b.statuses())
	}
}

// Revenir de soi-même à l'adressage confirmé s'applique sans essai.
func TestReaddressCancel(t *testing.T) {
	b := newBench(t, single())
	b.up()
	b.save("vtnet0", static(change1, "10.0.3.2", "10.0.3.77/24"))
	b.refresh()
	b.expect("vtnet0", "unconfirmed", "10.0.3.77/24")
	back := static(change2, "10.0.3.2", "10.0.3.20/24")
	back.IPv6.Addresses = []string{"fd00::20/64"}
	b.save("vtnet0", back)
	b.refresh()
	b.has("vtnet0 inet 10.0.3.77 -alias", "vtnet0 inet 10.0.3.20/24 alias", "vtnet0 inet6 fd00::20/64 alias")
	b.expect("vtnet0", "applied", "10.0.3.20/24")
}

// Échec d'application : l'adressage précédent revient dans la même passe.
func TestReaddressFails(t *testing.T) {
	b := newBench(t, dual())
	b.up()
	b.save("vtnet0", static(change1, "192.0.2.1", "192.0.2.7/24"))
	b.fail = func(l string) bool { return strings.HasSuffix(l, "add -inet default 192.0.2.1") }
	b.refresh()
	b.has("vtnet0 inet 192.0.2.7/24 alias", "vtnet0 inet 192.0.2.7 -alias", "vtnet0 inet 203.0.113.10/24 alias", "vtnet0 inet6 2001:db8::10/64 alias",
		"add -inet default 203.0.113.1", "add -inet6 default fe80::1%vtnet0")
	if a := b.expect("vtnet0", "reverted", "203.0.113.10/24"); !strings.HasPrefix(a.Detail, "échec : route default") {
		t.Errorf("%+v", a)
	}
	// Le retour échoue aussi : repris au relevé suivant.
	b.save("vtnet0", static(change2, "", "192.0.2.7/24"))
	b.fail = func(l string) bool {
		return strings.Contains(l, " add -inet") || strings.Contains(l, "192.0.2.7/24 alias")
	}
	b.refresh()
	if b.events("enclave.addressing.failed") != 1 || b.note(notedDirty) == "" {
		t.Error("échec du retour non retenu")
	}
	b.fail = nil
	b.refresh()
	b.has("vtnet0 inet 203.0.113.10/24 alias", "add -inet default 203.0.113.1")
	if b.note(notedDirty) != "" {
		t.Error("reprise non close")
	}
	b.expect("vtnet0", "reverted", "203.0.113.10/24")
}

// L'API n'est pas crue : ce qu'elle aurait dû refuser l'est ici.
func TestReaddressHostile(t *testing.T) {
	b := newBench(t, dual())
	b.up()
	unproven := static(change1, "", "10.0.3.77/24")
	unproven.Confirmed = true
	for _, c := range []struct {
		name   string
		a      netclass.Addressing
		detail string
	}{
		{"vtnet1", unproven, revertUnproven},
		{"vtnet1", static(change2, "", "198.51.100.7/24"), "refusé : /ipv4/addresses/0 : hors des plages"},
		{"vtnet1", static(change1, ""), "refusé : /ipv4 : interface d'administration sans aucune adresse"},
		{"vtnet0", static(change1, "", "10.0.3.15/24"), "refusé : /ipv4/addresses/0 : adresse déjà portée par vtnet1"}, // bail de mgmt
	} {
		b.save(c.name, c.a)
		b.refresh()
		if a := b.published(c.name); a.State != "reverted" || !strings.HasPrefix(a.Detail, c.detail) {
			t.Errorf("%+v : %+v", c.a, a)
		}
		if b.at(" alias") >= 0 {
			t.Errorf("%+v : appliqué", c.a)
		}
	}
	// Interface inconnue de l'attribution, lien compris : sans effet.
	for _, n := range []string{"vtnet9", "epair0"} {
		b.save(n, static(change2, "", "192.0.2.7/24"))
		b.refresh()
		if b.at("192.0.2.7") >= 0 {
			t.Errorf("%s : appliqué", n)
		}
	}
	// Registre abîmé, ou d'une autre instance : adressage de l'initialisation.
	b.save("vtnet0", static(change2, "", "192.0.2.7/24"))
	b.refresh()
	b.expect("vtnet0", "applied", "192.0.2.7/24")
	os.Remove(b.Config)
	os.Remove(filepath.Join(b.StateDir, LastConfig))
	for _, bad := range []string{"{", `{"version":1,"instance_id":"autre","interfaces":{}}`, `{"version":1,"interfaces":{"vtnet0":null}}`, `{"version":2}`} {
		if err := os.WriteFile(filepath.Join(b.StateDir, AddressingFile), []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		b.reboot()
		b.expect("vtnet0", "applied", "203.0.113.10/24")
	}
}

// Une interface d'edge sans passerelle a sa table de routage : elle n'en change que sans
// adresse, lien local compris, et ne porte plus aucun flux de la plateforme.
func TestReaddressTable(t *testing.T) {
	af := dual()
	af.Network[0].Addresses, af.Network[0].Routes[0].Via = prefixes("192.0.2.10/24", "2001:db8::10/64"), netip.MustParseAddr("192.0.2.9")
	af.Enclaves[2].Gateway4 = "192.0.2.1"
	b := newBench(t, af)
	b.wan = []string{"192.0.2.10/24", "fe80::1:2/64"}
	b.up()
	b.has("/sbin/sysctl net.fibs=128", "jail -c name=edge", "sysctl -j edge", "ifconfig vtnet0 down", "ifconfig vtnet0 fib 0", "ifconfig vtnet0 vnet edge")
	if b.at("ifconfig -j edge vtnet0 fib") >= 0 {
		t.Error("interface à passerelle hors de la table de l'Enclave")
	}
	table := func(want int) {
		t.Helper()
		n, err := enclavestate.LoadNetwork(filepath.Join(filepath.Dir(b.StateFile), "network.json"))
		if err != nil {
			t.Fatal(err)
		}
		if i, _ := n.Find("vtnet0"); i.FIB != want {
			t.Errorf("table publiée %d, attendue %d", i.FIB, want)
		}
	}
	table(0)
	lan := static(change1, "", "192.0.2.10/24")
	lan.IPv6.Addresses = []string{"2001:db8::10/64"}
	b.save("vtnet0", lan)
	b.refresh()
	// Les mêmes adresses sont retirées, puis reposées dans la nouvelle table.
	b.has("vtnet0 inet 192.0.2.10 -alias", "vtnet0 inet6 ifdisabled", "vtnet0 inet6 fe80::1:2%vtnet0 -alias", "vtnet0 fib 1",
		"vtnet0 inet6 -ifdisabled auto_linklocal", "vtnet0 inet 192.0.2.10/24 alias", "vtnet0 inet6 2001:db8::10/64 alias",
		"route -j edge -n add -fib 1 -inet 198.51.100.0/24 192.0.2.9")
	table(1)
	set := b.pf["edge"]
	if !strings.Contains(set, "block drop quick on vtnet0 all\nanchor ") || strings.Contains(set, "nat on vtnet0") || strings.Contains(set, "port 853") {
		t.Errorf("filtrage :\n%s", set)
	}
	b.reboot()
	b.has("vtnet0 fib 0", "ifconfig -j edge vtnet0 fib 1", "vtnet0 inet6 -ifdisabled", "vtnet0 inet 192.0.2.10/24", "add -fib 1 -inet 198.51.100.0/24")
	// Une adresse qui reste interdit le changement de table : l'ancien adressage revient.
	b.wan = []string{"192.0.2.10/24", "192.0.2.99/24"}
	b.save("vtnet0", static(change2, "192.0.2.1", "192.0.2.10/24"))
	b.Refresh(t.Context())
	if a := b.published("vtnet0"); a.State != "reverted" || a.InForce.IPv4.Gateway != "" {
		t.Errorf("%+v", a)
	}
	b.wan = nil
	b.save("vtnet0", static("33333333333333333333333333333333", "192.0.2.1", "192.0.2.10/24"))
	b.refresh()
	b.has("vtnet0 fib 0", "vtnet0 inet 192.0.2.10/24 alias", "add -inet default 192.0.2.1")
	table(0)
}

// Constantes tenues à deux endroits.
func TestSharedNetworks(t *testing.T) {
	l := netclass.LinkNetworks()
	if len(l) != 2 || l[0] != linkMgmt4.Masked() || l[1] != linkMgmt6.Masked() {
		t.Errorf("lien : %v", l)
	}
	a := static(change1, "", netip.PrefixFrom(tunnelrules.DefaultProbe, 32).String())
	if a.Valid() == nil {
		t.Error("adresse de sonde admise")
	}
}

func TestInOrder(t *testing.T) {
	for _, c := range [][3]string{ // en place, voulues, gardées
		{"192.0.2.1/24 192.0.2.2/24", "192.0.2.1/24 192.0.2.2/24", "192.0.2.1/24 192.0.2.2/24"},
		{"192.0.2.1/24 192.0.2.2/24", "192.0.2.2/24 192.0.2.1/24", "192.0.2.2/24"},
		{"192.0.2.1/24 192.0.2.2/24", "192.0.2.2/24", "192.0.2.2/24"},
		{"192.0.2.1/24 192.0.2.2/24", "192.0.2.3/24 192.0.2.1/24", ""},
		{"192.0.2.1/24", "192.0.2.1/25", ""},
		{"", "192.0.2.1/24", ""},
		// Une famille ne dérange pas l'autre.
		{"192.0.2.1/24 fe80::1/64 2001:db8::1/64 2001:db8::2/64", "2001:db8::2/64 2001:db8::1/64 192.0.2.1/24", "192.0.2.1/24 2001:db8::2/64"},
	} {
		if got := inOrder(prefixes(strings.Fields(c[0])...), prefixes(strings.Fields(c[1])...)); fmt.Sprint(got) != fmt.Sprint(prefixes(strings.Fields(c[2])...)) {
			t.Errorf("%v : %v", c, got)
		}
	}
}

// Le trafic de la plateforme sort par la première adresse : leur ordre dans le noyau est
// celui que voit l'administrateur.
func TestAddressOrder(t *testing.T) {
	b := newBench(t, dual())
	b.up()
	v6 := func(change string, addrs ...string) netclass.Addressing {
		a := static(change, "198.51.100.1", "198.51.100.10/24")
		a.IPv6.Addresses, a.IPv6.Gateway = addrs, "fe80::1"
		return a
	}
	b.wan = []string{"203.0.113.10/24", "fe80::1:2/64", "2001:db8::10/64"}
	b.refresh()
	b.save("vtnet0", v6(change1, "2001:db8::10/64", "2001:db8::11/64"))
	b.refresh()
	if b.at("2001:db8::10") >= 0 {
		t.Error("première adresse retirée ou reposée sans raison")
	}
	b.wan = []string{"fe80::1:2/64", "2001:db8::10/64", "198.51.100.10/24", "2001:db8::11/64"}
	b.refresh()
	b.save("vtnet0", v6(change2, "2001:db8::11/64", "2001:db8::10/64"))
	b.refresh()
	b.has("vtnet0 inet6 2001:db8::10 -alias", "vtnet0 inet6 2001:db8::10/64 alias",
		"add -inet6 default fe80::1%vtnet0", "-F states")
	if b.at("198.51.100.10") >= 0 || b.at("2001:db8::11") >= 0 {
		t.Errorf("adresse à son rang touchée\n%s", strings.Join(b.log, "\n"))
	}

	// Bail : il passe devant les adresses statiques, où qu'il arrive.
	lease := static("33333333333333333333333333333333", "", "192.0.2.51/24", "192.0.2.52/24")
	lease.IPv4.DHCP = true
	b.save("vtnet0", lease)
	b.wan = []string{"192.0.2.15/24", "192.0.2.51/24", "192.0.2.52/24"}
	b.refresh()
	b.refresh()
	if b.at("alias") >= 0 || b.at("/sbin/route") >= 0 {
		t.Errorf("ordre conforme, repris sans raison\n%s", strings.Join(b.log, "\n"))
	}
	b.wan = []string{"192.0.2.52/24", "192.0.2.15/24"}
	b.refresh()
	b.has("route -j edge -n get -inet default", "vtnet0 inet 192.0.2.52 -alias", "vtnet0 inet 192.0.2.51/24 alias", "vtnet0 inet 192.0.2.52/24 alias",
		"add -inet default 192.0.2.254", "-F states")
	if b.at("192.0.2.15 -alias") >= 0 {
		t.Error("bail retiré")
	}
	// Passerelle statique : le noyau l'a retirée avec l'alias que le bail a remplacé.
	lease.Change, lease.IPv4.Gateway = change1, "192.0.2.1"
	b.save("vtnet0", lease)
	b.wan = []string{"192.0.2.15/24", "192.0.2.51/24", "192.0.2.52/24"}
	b.refresh()
	b.wan = []string{"192.0.2.15/24", "192.0.2.52/24"}
	b.refresh()
	b.has("vtnet0 inet 192.0.2.52 -alias", "vtnet0 inet 192.0.2.51/24 alias", "vtnet0 inet 192.0.2.52/24 alias", "add -inet default 192.0.2.1")
	if b.at("route -j edge -n get") >= 0 {
		t.Error("passerelle du bail lue malgré une passerelle statique")
	}
}
