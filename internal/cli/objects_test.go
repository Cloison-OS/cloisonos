// SPDX-License-Identifier: BSD-2-Clause

package cli

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/apiclient"
	"github.com/Cloison-OS/cloisonos/internal/cinit/ifsel"
	"github.com/Cloison-OS/cloisonos/internal/enclavestate"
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
		{"interface", "show", "../whoami"}, {"enclave", "show", "65536"}, {"interface", "show", "automatic"}, {"-public", "enclave", "list"}} {
		if r := b.run("", args...); r.code != ExitUsage || r.out != "" {
			t.Errorf("%v : code %d\n%s", args, r.code, r.errOut)
		}
	}
	if r := b.run("", "interface", "-h"); r.code != ExitOK || !strings.Contains(r.errOut, "interface show <interface>") {
		t.Errorf("-h : code %d\n%s", r.code, r.errOut)
	}
	if b.conns.Load() != conns {
		t.Error("connexion malgré une erreur d'usage")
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
