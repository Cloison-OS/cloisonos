// SPDX-License-Identifier: BSD-2-Clause

package cinit

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Cloison-OS/cloisonos/internal/audit"
	"github.com/Cloison-OS/cloisonos/internal/cinit/plan"
)

// Avec les Enclaves, l'hôte ne reçoit ni adresse ni route, et l'adressage est dans
// interfaces.json. Sans elles, le fichier porte le même adressage.
func TestLocalEnclaves(t *testing.T) {
	want := []InterfaceNetwork{
		{Name: "vtnet0", DHCP4: true, Addresses: []netip.Prefix{}},
		{Name: "vtnet1", Addresses: []netip.Prefix{netip.MustParsePrefix("10.0.3.20/24"), netip.MustParsePrefix("fd00:0:0:3::20/64")},
			Routes: []Route{{To: netip.MustParsePrefix("10.9.0.0/16"), Via: netip.MustParseAddr("10.0.3.254")}}},
	}
	for _, enclaves := range []bool{true, false} {
		in := &plan.Input{Kind: plan.KindNoCloud, MetaData: []byte(seedMeta), NetworkConfig: []byte(seedNet)}
		e := newEnv(t, Flex, twoIfs, in)
		e.r.Enclaves = enclaves
		if err := e.r.Local(context.Background()); err != nil {
			t.Fatal(err)
		}
		af, err := LoadAssignments(e.r.StateDir)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(af.Network, want) {
			t.Errorf("Enclaves %v : adressage %+v", enclaves, af.Network)
		}
		host := e.read("rc.conf.d/network") + e.read("rc.conf.d/routing")
		if clean := !strings.Contains(host, "vtnet") && !strings.Contains(host, "10.0.3"); clean != enclaves {
			t.Errorf("Enclaves %v : réseau de l'hôte =\n%s", enclaves, host)
		}
		if enclaves && (e.read("rc.conf.d/network") != hostOnlyNetwork || e.read("rc.conf.d/routing") != hostOnlyRouting) {
			t.Errorf("fichiers de l'hôte =\n%s", host)
		}
	}
}

// Une appliance initialisée sans les Enclaves perd le réseau de l'hôte dès le démarrage
// suivant ; un datasource refusé n'en rend pas non plus.
func TestLocalEnclavesCleansHost(t *testing.T) {
	in := &plan.Input{Kind: plan.KindNoCloud, MetaData: []byte(seedMeta), NetworkConfig: []byte(seedNet)}
	e := newEnv(t, Flex, twoIfs, in)
	if err := e.r.Local(context.Background()); err != nil {
		t.Fatal(err)
	}
	e.r.Enclaves = true
	if err := e.r.Local(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := e.read("rc.conf.d/network"); got != hostOnlyNetwork {
		t.Errorf("network =\n%s", got)
	}
	e = newEnv(t, Flex, twoIfs, nil)
	e.r.Enclaves, e.r.Source = true, &fakeSource{err: errors.New("illisible")}
	if err := e.r.Local(context.Background()); !errors.Is(err, ErrRefused) {
		t.Fatal(err)
	}
	if got := e.read("rc.conf.d/network"); got != hostOnlyNetwork {
		t.Errorf("datasource refusé : network =\n%s", got)
	}
}

func TestInterfaceNetworksGlobalRoutes(t *testing.T) {
	j := &audit.Memory{}
	hosts := []*hostInterface{
		{name: "vtnet0", dhcp4: true},
		{name: "vtnet1", v4: []netip.Prefix{netip.MustParsePrefix("10.0.3.20/24")}, mtu: 1400},
	}
	got := interfaceNetworks(hosts, []plan.Route{{To: "10.9.0.0/16", Via: "10.0.3.1"}, {To: "10.8.0.0/16", Via: "192.0.2.1"}}, j)
	if len(got[0].Routes) != 0 || len(got[1].Routes) != 1 || got[1].MTU != 1400 {
		t.Errorf("adressage : %+v", got)
	}
	if ev := j.Snapshot(); len(ev) != 1 || !contains(ev, "event=network.route.ignored", "to=10.8.0.0/16") {
		t.Errorf("route sans interface : %v", ev)
	}
}

func TestLoadAssignmentsNetwork(t *testing.T) {
	const head = `{"version":1,"interfaces":[{"name":"vtnet1","enclave":"mgmt","selector":{"byOrder":0}}],"network":`
	dir := t.TempDir()
	load := func(network string) (*AssignmentFile, error) {
		if err := os.WriteFile(filepath.Join(dir, interfacesFile), []byte(head+network+"}"), 0o600); err != nil {
			t.Fatal(err)
		}
		return LoadAssignments(dir)
	}
	// Absent : fichier d'une version antérieure, distinct d'un adressage vide.
	if af, err := load("null"); err != nil || af.Network != nil {
		t.Errorf("absent : %v", err)
	}
	if af, err := load("[]"); err != nil || af.Network == nil {
		t.Errorf("vide : %v", err)
	}
	for _, bad := range []string{
		`[{"name":"vtnet0","addresses":[]}]`,
		`[{"name":"vtnet1","addresses":[]},{"name":"vtnet1","addresses":[]}]`,
		`[{"name":"vtnet1","addresses":["10.0.0.1"]}]`,
		`[{"name":"vtnet1","addresses":[""]}]`,
		`[{"name":"vtnet1","addresses":[],"mtu":-1}]`,
		`[{"name":"vtnet1","addresses":[],"routes":[{"to":"10.0.0.0/8","via":"fe80::1"}]}]`,
		`[{"name":"vtnet1","addresses":[],"routes":[{"to":"10.0.0.0/8"}]}]`,
	} {
		if _, err := load(bad); err == nil {
			t.Errorf("accepté : %s", bad)
		}
	}
}
