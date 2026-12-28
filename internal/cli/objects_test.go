// SPDX-License-Identifier: BSD-2-Clause

package cli

import (
	"net/netip"
	"strings"
	"testing"
	"time"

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
				{Name: "vtnet1", MAC: "52:54:00:12:34:57", Up: true, Addresses: []netip.Prefix{netip.MustParsePrefix("10.0.3.15/24")}},
				{Name: "epair0a", Link: true, Up: true}}},
			{ID: 2, Name: "edge", Status: "failed", Error: "interface introuvable"},
		}}); err != nil {
		t.Fatal(err)
	}
	check(ExitOK, "ID  NOM     ÉTAT      INTERFACES\n0   system  en place  -\n1   mgmt    en place  epair0a, vtnet1\n2   edge    en échec  -\n", "enclave", "list")
	check(ExitOK, "Enclave     : edge\nIdentifiant : 2\nÉtat        : en échec\nCause       : interface introuvable\n"+
		"Interfaces  : -\nConstat     : 2026-12-28T15:00:00Z\n", "enclave", "show", "2")
	check(ExitOK, "NOM      ENCLAVE  ÉTAT    TYPE                 ADRESSES\nepair0a  mgmt     active  lien entre Enclaves  -\n"+
		"vtnet1   mgmt     active  rattachée            10.0.3.15/24\n", "interface", "list")
	check(ExitOK, "Interface : vtnet1\nEnclave   : mgmt (1)\nÉtat      : active\nType      : rattachée\nMAC       : 52:54:00:12:34:57\n"+
		"Adresses  : 10.0.3.15/24\nConstat   : 2026-12-28T15:00:00Z\n", "interface", "show", "vtnet1")
	const edge = `{"id":2,"name":"edge","status":{"state":"failed","error":"interface introuvable","interfaces":[],"observed_at":"2026-12-28T15:00:00Z"}}`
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
