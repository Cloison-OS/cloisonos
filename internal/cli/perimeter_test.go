// SPDX-License-Identifier: BSD-2-Clause

package cli

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/enclavestate"
	"github.com/Cloison-OS/cloisonos/internal/netclass"
	"github.com/Cloison-OS/cloisonos/internal/session"
)

func TestPerimeter(t *testing.T) {
	b := newBench(t, session.DefaultTTL)
	b.login(t)
	b.tty = false
	const lan = "019b59e8-2c42-7109-b4d2-6e9a1f8c3b75"
	if err := enclavestate.Write(b.enclaves, &enclavestate.File{Version: enclavestate.Version, UpdatedAt: time.Now(), Enclaves: []enclavestate.Enclave{
		{ID: 2, Name: "edge", Status: "up", Interfaces: []enclavestate.Interface{{UUID: lan, Name: "vtnet2", Up: true}}}}}); err != nil {
		t.Fatal(err)
	}
	if err := enclavestate.WriteNetwork(b.network.Published, &enclavestate.Network{Version: enclavestate.Version, Applied: netclass.Config{Version: 1},
		Interfaces: []enclavestate.NetworkInterface{{UUID: lan, Name: "vtnet2", Enclave: 2, FIB: 1, Addressing: &enclavestate.Addressing{State: "applied",
			InForce: netclass.Addressing{IPv4: netclass.IPv4{Addresses: []string{"172.16.50.1/24"}}, IPv6: netclass.IPv6{Addresses: []string{}}}}}},
		Tunnels:    []netclass.Tunnel{{Enclave: 2, ID: 1, UUID: "019b59e8-2c42-7109-b4d2-6e9a1f8c3b76", Name: "lyon", Interface: "ipsec1"}},
		Perimeters: []enclavestate.Perimeter{{Enclave: 2, State: "applied", Refused: 5}}}); err != nil {
		t.Fatal(err)
	}
	run := func(code int, out, errOut string, args ...string) {
		t.Helper()
		r := b.run("", append([]string{"perimeter"}, args...)...)
		if r.code != code || !strings.Contains(r.out, out) || !strings.Contains(r.errOut, errOut) {
			t.Errorf("%v : code %d\n%s%s", args, r.code, r.out, r.errOut)
		}
	}
	run(ExitOK, "ID  NOM      TUNNELS  INTERFACES  APPLICATION  REFUSÉS\n0   default  -        -           en vigueur   5\n", "", "list")
	create := []string{"create", "agences", "tunnel=lyon:10.1.0.0/16", "expose=vtnet2:172.16.50.0/24=10.184.201.0/24", "allow=remote:tcp/443,tcp/8000-8010,icmp"}
	run(ExitOK, "Perimeter   : agences", "Essai : admis", append(create, "-dry-run")...)
	run(ExitFailure, "", "Perimeter inconnu", "show", "agences")
	run(ExitOK, "Tunnel      : lyon, 10.1.0.0/16\nExpose      : vtnet2, 172.16.50.0/24, vu 10.184.201.0/24\n"+
		"Autorise    : réseaux distants vers réseaux exposés, tcp/443, tcp/8000-8010, icmp\nApplication : dans la minute\n", "appliqué dans la minute", create...)
	run(ExitFailure, "", "Déjà pris", create...)
	run(ExitOK, "Route : table 1, 10.1.0.0/16 par ipsec1", "", "rules", "1")
	run(ExitOK, "Autorise    : rien", "Enregistré", "set", "agences", "allow=", "name=sites")
	run(ExitOK, "Identifiant : 1", "", "show", "sites")
	run(ExitFailure, "", "se heurte", "set", "sites", "expose=vtnet2:172.16.51.0/24")
	if r := b.run("", "interface", "show", "vtnet2"); !strings.Contains(r.out, "Perimeters: sites") {
		t.Errorf("%s", r.out)
	}
	run(ExitOK, "Connexions  : 0", "rien n'est supprimé", "delete", "-dry-run", "sites")
	run(ExitOK, "", "Supprimé", "delete", "sites")
	run(ExitFailure, "", "Perimeter inconnu", "delete", "sites")
	run(ExitFailure, "", "lecture seule", "delete", "default")

	conns := b.conns.Load()
	for _, args := range []string{"", "show", "list x", "create", "create Agences tunnel=a:b expose=c:d", "create a tunnel=lyon:10.1.0.0/16", "create a expose=vtnet2:172.16.50.0/24",
		"set a", "set a fib=3", "set a tunnel", "set a allow=tcp/443", "set a allow=remote:", "set a allow= allow=remote:any", "set a allow=remote:tcp,tcp/443", "set a name=b name=c",
		"create a name=b tunnel=x:y expose=c:d", "delete", "delete a b", "list -dry-run", "show automatic", "list -enclave ../x", "rename a"} {
		if r := b.run("", append([]string{"perimeter"}, strings.Fields(args)...)...); r.code != ExitUsage || r.out != "" {
			t.Errorf("%q : code %d\n%s", args, r.code, r.errOut)
		}
	}
	if b.conns.Load() != conns {
		t.Error("connexion ouverte pour une erreur d'usage")
	}
	got, err := parsePerimeterFields(strings.Fields("tunnel=nomades expose=vtnet2:fd00:50::/64=fd00:99::/64 allow=exposures:any"), true)
	j, _ := json.Marshal(got)
	if want := `{"spec":{"bindings":[{"tunnel":"nomades"}],"exposures":[{"binat":"fd00:99::/64","interface":"vtnet2","local":"fd00:50::/64"}],` +
		`"policies":[{"from":"exposures","services":[{"protocol":"any"}],"to":"remote"}]}}`; err != nil || string(j) != want {
		t.Errorf("%v %s", err, j)
	}
}
