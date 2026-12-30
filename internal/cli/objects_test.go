// SPDX-License-Identifier: BSD-2-Clause

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/apiclient"
	"github.com/Cloison-OS/cloisonos/internal/cinit/ifsel"
	"github.com/Cloison-OS/cloisonos/internal/enclavestate"
	"github.com/Cloison-OS/cloisonos/internal/netclass"
	"github.com/Cloison-OS/cloisonos/internal/pfd"
	"github.com/Cloison-OS/cloisonos/internal/session"
)

func TestEnclaveAndInterface(t *testing.T) {
	b := newBench(t, session.DefaultTTL)
	b.login(t)
	b.tty = false
	check := func(code int, want string, args ...string) {
		t.Helper()
		r := b.run("", args...)
		out := r.out
		if code != ExitOK {
			out = r.errOut
		}
		if r.code != code || (code == ExitOK && out != want) || !strings.Contains(out, want) {
			t.Errorf("%v : code %d\n%s%s", args, r.code, r.out, r.errOut)
		}
	}
	// Image sans Enclaves.
	check(ExitOK, "ID  NOM     ÉTAT     INTERFACES\n0   system  inconnu  -\n1   mgmt    inconnu  -\n2   edge    inconnu  -\n", "enclave", "list")
	check(ExitFailure, "Interfaces inconnues", "interface", "list")

	if err := enclavestate.Write(b.enclaves, &enclavestate.File{Version: enclavestate.Version,
		UpdatedAt: time.Date(2026, 12, 28, 15, 0, 0, 0, time.UTC), Enclaves: []enclavestate.Enclave{
			{ID: 0, Name: "system", Status: "up"},
			{ID: 1, Name: "mgmt", Status: "up", Interfaces: []enclavestate.Interface{
				{UUID: "019b59e8-2c42-7109-b4d2-6e9a1f8c3b75", Name: "vtnet1", Selector: &ifsel.Selector{Kind: ifsel.ByOrder}, Source: "default", MAC: "52:54:00:12:34:57", Up: true, Addresses: []netip.Prefix{netip.MustParsePrefix("10.0.3.15/24")}},
				{Name: "epair0a", EnclaveLink: true, Up: true}}},
			{ID: 2, UUID: "019b59e8-2c41-7e82-8a19-3c7b5d0f2a41", Name: "edge", Status: "failed", Error: "interface introuvable"},
		}}); err != nil {
		t.Fatal(err)
	}
	check(ExitOK, "ID  NOM     ÉTAT      INTERFACES\n0   system  en place  -\n1   mgmt    en place  epair0a, vtnet1\n2   edge    en échec  -\n", "enclave", "list")
	check(ExitOK, "Enclave     : edge\nIdentifiant : 2\nUUID        : 019b59e8-2c41-7e82-8a19-3c7b5d0f2a41\nÉtat        : en échec\nCause       : interface introuvable\n"+
		"Interfaces  : -\nConstat     : 2026-12-28T15:00:00Z\n", "enclave", "show", "019B59E82C417E828A193C7B5D0F2A41")
	check(ExitOK, "Enclave     : system\nIdentifiant : 0\nUUID        : -\nÉtat        : en place\nInterfaces  : -\nConstat     : 2026-12-28T15:00:00Z\n",
		"enclave", "show", "0")
	check(ExitOK, "NOM      ENCLAVE  ÉTAT    TYPE                 ADRESSES\nepair0a  mgmt     active  lien entre Enclaves  -\n"+
		"vtnet1   mgmt     active  rattachée            10.0.3.15/24\n", "interface", "list")
	check(ExitOK, "Interface : vtnet1\nUUID      : 019b59e8-2c42-7109-b4d2-6e9a1f8c3b75\nEnclave   : mgmt (1)\nÉtat      : active\nType      : rattachée\n"+
		"Sélecteur : byOrder: 0\nOrigine   : attribution par défaut\nMAC       : 52:54:00:12:34:57\n"+
		"Adresses  : 10.0.3.15/24\nConstat   : 2026-12-28T15:00:00Z\n", "interface", "show", "vtnet1")
	check(ExitOK, "Interface : epair0a\nUUID      : -\nEnclave   : mgmt (1)\nÉtat      : active\nType      : lien entre Enclaves\n"+
		"Sélecteur : -\nOrigine   : -\nMAC       : -\nAdresses  : -\nConstat   : 2026-12-28T15:00:00Z\n", "interface", "show", "epair0a")
	const edge = `{"id":2,"uuid":"019b59e8-2c41-7e82-8a19-3c7b5d0f2a41","name":"edge","status":{"state":"failed","error":"interface introuvable","interfaces":[],"observed_at":"2026-12-28T15:00:00Z"}}`
	check(ExitOK, edge+"\n", "enclave", "show", "edge", "-json")
	check(ExitOK, edge+"\n", "-json", "enclave", "show", "edge")
	if r := b.run("", "enclave", "-json", "list"); r.code != ExitOK || !strings.HasPrefix(r.out, `{"items":[{"id":0,`) || !strings.Contains(r.out, edge) {
		t.Errorf("list -json : code %d\n%s%s", r.code, r.out, r.errOut)
	}
	check(ExitFailure, "Enclave inconnue.", "enclave", "show", "client")
	check(ExitFailure, "Interface inconnue.", "interface", "show", "vtnet7")

	// Erreurs d'usage : aucune connexion.
	conns := b.conns.Load()
	for _, args := range [][]string{{"enclave"}, {"interface", "show"}, {"enclave", "list", "mgmt"}, {"enclave", "delete", "mgmt"},
		{"interface", "show", "../whoami"}, {"enclave", "show", "65536"}, {"interface", "show", "automatic"}, {"-public", "enclave", "list"},
		{"enclave", "rules"}, {"enclave", "set", "edge"}, {"interface", "set", "vtnet0"}, {"interface", "set", "vtnet0", "block_lan=true"},
		{"interface", "set", "vtnet0", "block_bogon_networks"}, {"interface", "set", "vtnet0", "block_bogon_networks=oui"},
		{"interface", "set", "vtnet0", "block_bogon_networks=true", "block_bogon_networks=false"}, {"interface", "list", "-dry-run"},
		{"interface", "set", "vtnet0", "dhcp4=oui"}, {"interface", "set", "vtnet0", "ipv4=10.0.0.1/8", "ipv4="}, {"interface", "confirm"},
		{"interface", "confirm", "-dry-run", "vtnet0"}, {"interface", "confirm", "vtnet0", "ipv4="},
		{"interface", "reset", "vtnet0"}, {"alias"}, {"alias", "show"}, {"alias", "show", "../x"}, {"alias", "show", "net_bogon"},
		{"alias", "set", "NET_BOGON"}, {"alias", "reset", "NET_BOGON", "RFC_1918"}, {"alias", "set", "-enclave", "edge", "NET_BOGON", "RFC_1918"},
		{"alias", "list", "-enclave", "automatic"}, {"alias", "delete", "NET_BOGON"}} {
		if r := b.run("", args...); r.code != ExitUsage || r.out != "" {
			t.Errorf("%v : code %d\n%s", args, r.code, r.errOut)
		}
	}
	if r := b.run("", "interface", "-h"); r.code != ExitOK || !strings.Contains(r.errOut, "interface set [-dry-run] <interface>") {
		t.Errorf("-h : code %d\n%s", r.code, r.errOut)
	}
	if b.conns.Load() != conns {
		t.Error("connexion malgré une erreur d'usage")
	}
}

func TestBlockNames(t *testing.T) {
	fields := (netclass.Blocks{}).Schema().Fields
	for _, n := range blockNames {
		if _, ok := fields[n]; !ok || len(fields) != len(blockNames) {
			t.Errorf("%s : cases de la CLI et de l'API différentes", n)
		}
	}
}

func TestSelectorText(t *testing.T) {
	for raw, want := range map[string]string{
		`{"by_order":0}`: "byOrder: 0", `{"by_name":"vtnet1"}`: "byName: vtnet1", `{"by_mac":"52:54:00:12:34:57"}`: "byMAC: 52:54:00:12:34:57",
		`{"by_address":"10.0.0.0/8"}`: "byAddress: 10.0.0.0/8", `{}`: "-", `null`: "-", `{"by_name":"\u001b[2J"}`: "byName: ?[2J",
	} {
		var i apiclient.Interface
		if err := json.Unmarshal([]byte(`{"status":{"selector":`+raw+`}}`), &i); err != nil {
			t.Fatal(err)
		}
		if got := selector(i); got != want {
			t.Errorf("%s : %q", raw, got)
		}
	}
	for s, want := range map[string]string{"": "-", "default": "attribution par défaut", "declared": "déclarée", "console": "console"} {
		if got := origin(s); got != want {
			t.Errorf("%q : %q", s, got)
		}
	}
}

type fakePF struct{ down atomic.Bool }

func (f *fakePF) SetClass(context.Context, uint32, string, pfd.Class, []pfd.ClassEntry) error {
	if f.down.Load() {
		return errors.New("cloison-pfd : injoignable\x1b[2J")
	}
	return nil
}

func TestAliasAndBlocks(t *testing.T) {
	b := newBench(t, session.DefaultTTL)
	b.login(t)
	b.tty = false
	if err := enclavestate.Write(b.enclaves, &enclavestate.File{Version: enclavestate.Version, UpdatedAt: time.Now(), Enclaves: []enclavestate.Enclave{
		{ID: 2, Name: "edge", Status: "up", Interfaces: []enclavestate.Interface{
			{Name: "vtnet0", Up: true, Addresses: []netip.Prefix{netip.MustParsePrefix("8.8.4.4/24")}}}}}}); err != nil {
		t.Fatal(err)
	}
	run := func(code int, out, errOut string, args ...string) {
		t.Helper()
		r := b.run("", args...)
		if r.code != code || !strings.Contains(r.out, out) || !strings.Contains(r.errOut, errOut) || strings.Contains(r.out+r.errOut, "\x1b") {
			t.Errorf("%v : code %d\n%s%s", args, r.code, r.out, r.errOut)
		}
	}
	run(ExitFailure, "", "règles inconnues", "enclave", "rules", "edge")
	if err := enclavestate.WriteNetwork(b.network.Published, &enclavestate.Network{Version: enclavestate.Version, Applied: netclass.Config{Version: 1},
		Interfaces: []enclavestate.NetworkInterface{{Name: "vtnet0", Enclave: 2}},
		Rules:      []enclavestate.Rule{{Enclave: 2, Section: "ether", Origin: "system", Reason: "refus par défaut", Text: "ether block all"}}}); err != nil {
		t.Fatal(err)
	}
	run(ExitOK, "  1  [ether, system] refus par défaut\n     ether block all\n", "", "enclave", "rules", "edge")
	run(ExitOK, "NET_BOGON", "", "alias", "list")
	run(ExitOK, "lecture seule", "", "alias", "list", "-enclave", "edge")
	run(ExitOK, "Accès       : calculé", "", "alias", "show", "NET_PUBLIC")
	run(ExitOK, "198.18.7.0/24", "Essai : admis", "alias", "set", "-dry-run", "NET_BOGON", "198.18.7.0/24")
	run(ExitOK, "Accès       : d'origine", "", "alias", "show", "NET_BOGON")
	run(ExitOK, "Membres     : RFC_1122, 198.18.7.0/24", "Enregistré et appliqué.", "alias", "set", "NET_BOGON", "RFC_1122", "198.18.7.0/24")
	run(ExitOK, "Accès       : modifié", "", "alias", "show", "NET_BOGON")
	run(ExitOK, `"modified":false`, "Enregistré et appliqué.", "alias", "reset", "NET_BOGON", "-json")
	run(ExitFailure, "", "lecture seule", "alias", "reset", "RFC_1918")
	run(ExitFailure, "", "préfixe non canonique", "alias", "set", "NET_BOGON", "10.0.0.1/8")
	run(ExitOK, "Refuse    : block_bogon_networks\nAppliqué  : en vigueur\n", "Avertissement : Interface à adresse publique", "interface", "show", "vtnet0")
	run(ExitOK, "Refuse    : block_public_networks, block_private_networks\n", "Avertissement : Réseaux publics et privés", "interface", "set", "vtnet0",
		"block_private_networks=true", "block_public_networks=true", "block_bogon_networks=false")
	// Enregistrée mais pas appliquée : dit, et code de sortie 1.
	b.pf.down.Store(true)
	run(ExitFailure, "Refuse    : block_public_networks\n", "configuration enregistrée, mais pas encore appliquée : vtnet0, PRIVATE : cloison-pfd : injoignable?[2J",
		"interface", "set", "vtnet0", "block_private_networks=false")
}

func TestInterfaceAddressing(t *testing.T) {
	b := newBench(t, session.DefaultTTL)
	b.login(t)
	b.tty = false
	if err := enclavestate.Write(b.enclaves, &enclavestate.File{Version: enclavestate.Version, UpdatedAt: time.Now(), Enclaves: []enclavestate.Enclave{
		{ID: 1, Name: "mgmt", Status: "up", Interfaces: []enclavestate.Interface{{Name: "vtnet1", Up: true}}}}}); err != nil {
		t.Fatal(err)
	}
	publish := func(a enclavestate.Addressing) {
		t.Helper()
		if err := enclavestate.WriteNetwork(b.network.Published, &enclavestate.Network{Version: enclavestate.Version, Applied: netclass.Config{Version: 1},
			Interfaces: []enclavestate.NetworkInterface{{Name: "vtnet1", Enclave: 1, Addressing: &a}}}); err != nil {
			t.Fatal(err)
		}
	}
	run := func(code int, out, errOut string, args ...string) {
		t.Helper()
		r := b.run("", append([]string{"interface"}, args...)...)
		if r.code != code || !strings.Contains(r.out, out) || !strings.Contains(r.errOut, errOut) || strings.Contains(r.out+r.errOut, "\x1b") {
			t.Errorf("%v : code %d\n%s%s", args, r.code, r.out, r.errOut)
		}
	}
	dhcp := netclass.Addressing{IPv4: netclass.IPv4{DHCP: true, Addresses: []string{}}, IPv6: netclass.IPv6{Addresses: []string{}}}
	publish(enclavestate.Addressing{State: "applied", InForce: dhcp})
	run(ExitOK, "IPv4      : DHCP\nIPv6      : aucune\nAdressage : en vigueur\n", "", "show", "vtnet1")
	run(ExitFailure, "", "adresse donnée deux fois", "set", "vtnet1", "ipv4=10.0.3.7/24,10.0.3.7/24")
	run(ExitFailure, "", "à confirmer", "confirm", "vtnet1")
	run(ExitOK, "IPv4      : 10.0.3.77/24, 10.0.3.78/24, passerelle 10.0.3.2\nIPv6      : fd12::7/64\nAdressage : enregistré",
		"« cloison interface confirm vtnet1 »", "set", "vtnet1", "dhcp4=false", "ipv4=10.0.3.77/24,10.0.3.78/24", "gateway4=10.0.3.2", "ipv6=fd12::7/64")
	run(ExitOK, "IPv4      : 10.0.3.77/24\nIPv6      : aucune\n", "", "set", "vtnet1", "ipv4=10.0.3.77/24", "gateway4=", "ipv6=")
	publish(enclavestate.Addressing{State: "unconfirmed", InForce: dhcp, Change: "x", Deadline: time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)})
	if err := os.Remove(b.network.Path); err != nil {
		t.Fatal(err)
	}
	run(ExitOK, "Adressage : à l'essai jusqu'à 2026-12-30T12:00:00Z", "", "show", "vtnet1")
	publish(enclavestate.Addressing{State: "reverted", InForce: dhcp, Detail: "cause\x1b[2J"})
	run(ExitOK, "Adressage : dernier changement annulé (cause?[2J)", "", "show", "vtnet1")
}
