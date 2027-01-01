// SPDX-License-Identifier: BSD-2-Clause

package enclavectl

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/cinit"
	"github.com/Cloison-OS/cloisonos/internal/enclavestate"
	"github.com/Cloison-OS/cloisonos/internal/netclass"
)

// lanBench : edge n'a qu'un réseau local, vtnet0, et deux tunnels.
func lanBench(t *testing.T) (b *bench, lan string) {
	af := dual()
	af.Network[0] = cinit.InterfaceNetwork{Name: "vtnet0", Addresses: prefixes("172.16.50.1/24")}
	af.Enclaves[2] = cinit.EnclaveRoute{Name: "edge", DefaultRoute: cinit.RouteNone}
	b = newBench(t, af)
	b.wan = []string{"172.16.50.1/24"}
	b.Tunnels = func() ([]netclass.Tunnel, error) {
		return []netclass.Tunnel{{Enclave: 2, ID: 1, UUID: "lyon", Name: "lyon", Interface: "ipsec1"},
			{Enclave: 2, ID: 2, UUID: "paris", Name: "paris", Interface: "ipsec2"},
			{Enclave: 2, ID: 3, UUID: "nomades", Name: "nomades", Pool: prefixes("10.250.0.0/24")}}, nil
	}
	b.up()
	n, err := enclavestate.LoadNetwork(b.networkFile())
	if err != nil {
		t.Fatal(err)
	}
	i, _ := n.Find("vtnet0")
	if i.UUID == "" || i.FIB != 1 {
		t.Fatalf("interface publiée : %+v", i)
	}
	return b, i.UUID
}

func (b *bench) store(a *netclass.Addressing, ps ...netclass.Perimeter) {
	b.t.Helper()
	c := netclass.Config{Version: 1, Perimeters: ps}
	if a != nil {
		c.SetAddressing("vtnet0", *a)
	}
	j, _, err := c.Encode()
	if err == nil {
		err = os.WriteFile(b.Config, j, 0o600)
	}
	if err != nil {
		b.t.Fatal(err)
	}
}

func perimeter(id uint32, tunnel, remote, lan, local, binat string) netclass.Perimeter {
	p := netclass.Perimeter{Enclave: 2, ID: id, UUID: fmt.Sprintf("019b7000-0000-7000-8000-%012d", id), Name: fmt.Sprint("p", id), Version: 1,
		CreatedAt: time.Unix(1, 0).UTC(), UpdatedAt: time.Unix(1, 0).UTC(),
		Bindings: []netclass.Binding{{Tunnel: tunnel}}, Exposures: []netclass.Exposure{{Interface: lan, Local: local, Binat: binat}},
		Policies: []netclass.Allow{{From: "remote", To: "exposures", Services: []netclass.Service{{Protocol: "tcp", Ports: []string{"443"}}}}}}
	if remote != "" {
		p.Bindings[0].RemotePrefixes = []string{remote}
	}
	return p
}

// perimetersOf rend l'état publié : « id:état », default d'abord.
func (b *bench) perimetersOf() (string, *enclavestate.Network) {
	b.t.Helper()
	n, err := enclavestate.LoadNetwork(b.networkFile())
	if err != nil {
		b.t.Fatal(err)
	}
	var s []string
	for _, p := range n.Perimeters {
		if p.Enclave == 2 {
			s = append(s, fmt.Sprintf("%d:%s", p.ID, p.State))
		}
	}
	return strings.Join(s, " "), n
}

func TestPerimeters(t *testing.T) {
	b, lan := lanBench(t)
	const one, two = "cloison/enclaves/2/perimeters/1", "cloison/enclaves/2/perimeters/2"
	expect := func(want string) *enclavestate.Network {
		t.Helper()
		got, n := b.perimetersOf()
		if got != want {
			t.Errorf("publié %q, attendu %q : %+v", got, want, n.Perimeters)
		}
		return n
	}
	if n := expect("0:applied"); len(n.Perimeters) != 3 || n.Perimeters[2].UUID == "" || len(n.Tunnels) != 3 {
		t.Errorf("default de chaque Enclave : %+v", n.Perimeters)
	}
	p1, p2 := perimeter(1, "lyon", "10.1.0.0/16", lan, "172.16.50.0/24", "10.184.1.0/24"), perimeter(2, "paris", "10.2.0.9/32", lan, "172.16.50.0/24", "")
	b.store(nil, p1, p2)
	b.refresh()
	b.has("add -fib 1 -inet 10.184.1.0/24 -iface vtnet0", "add -fib 1 -inet 10.1.0.0/16 -iface ipsec1", "-o none -a "+one+" -nvf -", "-a "+one+" -F rules", "-k label -k perimeter:1", "-o none -a "+one+" -f -",
		"add -fib 1 -inet 10.2.0.9/32 -iface ipsec2", "-a "+two+" -f -")
	n := expect("0:applied 1:applied 2:applied")
	if r := b.perims[one]; !strings.Contains(r, "pass in quick on ipsec1 inet proto tcp from 10.1.0.0/16 to 10.184.1.0/24 port 443 ") || !strings.Contains(r, " rtable 1 ") {
		t.Errorf("règles :\n%s", r)
	}
	// Deux « block » de refus et un d'adresse de l'appliance, deux paquets chacun ; une entrée.
	if p := n.Perimeters[3]; p.Refused != 6 || p.Connections != 1 || p.Version != 1 || p.UUID != p1.UUID {
		t.Errorf("compteurs : %+v", p)
	}
	quiet := func() {
		t.Helper()
		b.refresh()
		for _, l := range []string{"-k label", "-F rules", "-iface", "delete -fib"} {
			if b.at(l) >= 0 {
				t.Errorf("sans changement : %s", b.log[b.at(l)])
			}
		}
	}
	quiet()
	p1.Description, p1.Version = "autre", 2 // rien qui touche le trafic
	b.store(nil, p1, p2)
	quiet()
	if n := expect("0:applied 1:applied 2:applied"); n.Perimeters[3].Version != 2 {
		t.Error("version publiée")
	}

	// Un changement coupe ses connexions, pas celles de l'autre ; les règles partent d'abord.
	p1.Bindings[0].RemotePrefixes = []string{"10.3.0.0/16"}
	b.store(nil, p1, p2)
	b.refresh()
	b.has("-a "+one+" -F rules", "-k label -k perimeter:1", "delete -fib 1 -inet 10.1.0.0/16", "add -fib 1 -inet 10.3.0.0/16 -iface ipsec1", "-a "+one+" -f -")
	if b.at("perimeter:2") >= 0 || b.at("-a "+two+" -F") >= 0 || b.events("perimeter.drift") != 0 {
		t.Error("l'autre Perimeter est touché")
	}
	// Altération : remise en place, avec une alerte.
	b.perims[two] = "pass quick all\n"
	b.routes = append(b.routes, "1 10.99.0.0/16 ipsec1")
	b.refresh()
	b.has("delete -fib 1 -inet 10.99.0.0/16", "-a "+two+" -F rules", "-k label -k perimeter:2", "-a "+two+" -f -")
	if b.events("perimeter.drift") != 1 || strings.Contains(b.perims[two], "quick all") {
		t.Error("altération non corrigée")
	}

	// Ce que l'API n'aurait pas dû admettre n'est pas appliqué, et ne gêne pas les autres.
	bad, nomads, gone := perimeter(3, "lyon", "10.3.7.0/24", lan, "172.16.50.0/24", ""), perimeter(4, "nomades", "", lan, "172.16.50.0/24", "10.184.9.0/24"), perimeter(5, "disparu", "10.9.0.0/16", lan, "172.16.50.0/24", "")
	b.store(nil, p1, p2, bad, nomads, gone)
	b.refresh()
	expect("0:applied 1:applied 2:applied 3:failed 4:failed 5:failed")
	if len(b.perims) != 2 || b.events("perimeter.failed") != 3 {
		t.Errorf("ancres : %v", b.perims)
	}
	b.refresh()
	if b.events("perimeter.failed") != 3 {
		t.Error("échec répété dans l'audit")
	}

	// Un adressage qui ferait tomber un Perimeter est refusé ; un autre les ferme d'abord.
	out := static(change1, "", "172.16.51.1/24")
	b.store(&out, p1, p2)
	b.refresh()
	if a := b.expect("vtnet0", "reverted", "172.16.50.1/24"); !strings.Contains(a.Detail, "Perimeter p1") {
		t.Errorf("détail : %s", a.Detail)
	}
	more := static(change2, "", "172.16.50.1/24", "172.16.50.2/24")
	b.store(&more, p1, p2)
	b.refresh()
	b.has("-a "+one+" -F rules", "-k label -k perimeter:1", "172.16.50.2/24 alias", "-a "+one+" -f -")
	if r := b.perims[one]; !strings.Contains(r, "to 10.184.1.2 label") {
		t.Errorf("adresse ajoutée non gardée :\n%s", r)
	}

	// Une route refusée, des tunnels illisibles : fermé.
	p2.Bindings[0].RemotePrefixes = []string{"10.4.0.0/16"}
	b.store(&more, p1, p2)
	b.fail = func(l string) bool { return strings.Contains(l, "-iface ipsec2") }
	b.refresh()
	expect("0:applied 1:applied 2:failed")
	if b.perims[two] != "" {
		t.Error("règles sans leurs routes")
	}
	b.fail = nil
	b.Tunnels = func() ([]netclass.Tunnel, error) { return nil, errors.New("illisible") }
	b.refresh()
	expect("0:applied 1:failed 2:failed")
	if len(b.perims) != 0 || len(b.routes) != 0 {
		t.Errorf("restes : %v %v", b.perims, b.routes)
	}
	// Supprimés : plus rien.
	b.store(&more)
	b.refresh()
	expect("0:applied")
}

// Au démarrage, les Perimeters reviennent sans passer pour altérés.
func TestPerimetersReboot(t *testing.T) {
	b, lan := lanBench(t)
	b.store(nil, perimeter(1, "lyon", "10.1.0.0/16", lan, "172.16.50.0/24", ""))
	b.refresh()
	before, _ := b.perimetersOf()
	b.perims, b.routes = map[string]string{}, nil
	b.reboot()
	if got, _ := b.perimetersOf(); got != before || got != "0:applied 1:applied" || len(b.perims) != 1 || b.events("perimeter.drift") != 0 {
		t.Errorf("%s, %d ancre, %d alerte", got, len(b.perims), b.events("perimeter.drift"))
	}
}

func TestInterfaceRoutes(t *testing.T) {
	for _, bad := range []string{"", "x", `{"statistics":{"route-information":{"route-table":{"rt-family":[{"rt-entry":[{"destination":"x","flags":"US"}]}]}}}}`} {
		if _, err := interfaceRoutes([]byte(bad), 1); err == nil {
			t.Errorf("%q admis", bad)
		}
	}
}
