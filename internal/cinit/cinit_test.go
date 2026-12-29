// SPDX-License-Identifier: BSD-2-Clause

package cinit

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/audit"
	"github.com/Cloison-OS/cloisonos/internal/cinit/ifsel"
	"github.com/Cloison-OS/cloisonos/internal/cinit/plan"
	"github.com/Cloison-OS/cloisonos/internal/cinit/source"
	"github.com/Cloison-OS/cloisonos/internal/sandbox"
)

// TestMain : relancé avec l'argument du processus d'analyse, le binaire d'essai
// joue ce processus (cloisonnement compris).
func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == ParseArg {
		os.Exit(ParseChild(os.Stdin, os.Stdout))
	}
	if len(os.Args) == 2 && os.Args[1] == probeArg {
		os.Exit(sandboxProbe())
	}
	os.Exit(m.Run())
}

// probeArg : le binaire d'essai s'enferme puis tente d'ouvrir un fichier.
const probeArg = "sandbox-probe"

// sandboxProbe rend 0 si l'ouverture d'un fichier est refusée une fois enfermé.
func sandboxProbe() int {
	if err := sandbox.Enter(); err != nil {
		return 2
	}
	if f, err := os.Open("/etc/passwd"); err == nil {
		f.Close()
		return 1
	}
	if _, err := net.Dial("tcp", "127.0.0.1:9"); err == nil {
		return 1
	}
	return 0
}

// fakeSource rend des données fixes, ou une erreur.
type fakeSource struct {
	in  *plan.Input
	err error
}

func (f *fakeSource) Name() string { return "essai" }
func (f *fakeSource) Read(context.Context) (*source.Found, error) {
	if f.err != nil {
		return nil, f.err
	}
	if f.in == nil {
		return nil, source.ErrNotFound
	}
	return &source.Found{Input: *f.in, Device: "/dev/iso9660/cidata", FSType: "cd9660"}, nil
}

func iface(name, mac string) ifsel.Interface {
	hw, err := net.ParseMAC(mac)
	if err != nil {
		panic(err)
	}
	c, ok := ifsel.Candidate(name, hw)
	if !ok {
		panic(name)
	}
	return c
}

var twoIfs = []ifsel.Interface{iface("vtnet0", "52:54:00:00:00:01"), iface("vtnet1", "52:54:00:00:00:02")}

type env struct {
	t      *testing.T
	r      *Runner
	root   string
	sys    *audit.Memory
	flavor string
}

// newEnv prépare un Runner dans un répertoire temporaire. flavor vide : pas de
// fichier de flavor.
func newEnv(t *testing.T, flavor string, ifs []ifsel.Interface, in *plan.Input) *env {
	t.Helper()
	root := t.TempDir()
	e := &env{t: t, root: root, sys: &audit.Memory{}, flavor: flavor}
	ff := filepath.Join(root, "etc", "cloison", "flavor")
	if flavor != "" {
		if err := os.MkdirAll(filepath.Dir(ff), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(ff, []byte(flavor+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	uid, gid := os.Geteuid(), os.Getegid()
	e.r = &Runner{
		Version:     "essai",
		StateDir:    filepath.Join(root, "state"),
		RcConfDir:   filepath.Join(root, "rc.conf.d"),
		FlavorFile:  ff,
		OutputLog:   filepath.Join(root, "output.log"),
		Source:      &fakeSource{in: in},
		Parse:       ParseInProcess,
		Interfaces:  func() ([]ifsel.Interface, error) { return ifs, nil },
		Applier:     &APISocket{},
		Now:         func() time.Time { return time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC) },
		LookupOwner: func(string, string) (int, int, error) { return uid, gid, nil },
	}
	return e
}

func (e *env) read(rel string) string {
	e.t.Helper()
	b, err := os.ReadFile(filepath.Join(e.root, rel))
	if err != nil {
		e.t.Fatal(err)
	}
	return string(b)
}

func (e *env) exists(rel string) bool {
	_, err := os.Lstat(filepath.Join(e.root, rel))
	return err == nil
}

// pending rend les événements en attente, au format du journal.
func (e *env) pending() []string {
	e.t.Helper()
	b, err := os.ReadFile(filepath.Join(e.r.StateDir, journalFile))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		e.t.Fatal(err)
	}
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if line == "" {
			continue
		}
		var r record
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			e.t.Fatal(err)
		}
		s := audit.Format(r.Name, r.KV...)
		if r.Alert {
			s += " level=alert"
		}
		out = append(out, s)
	}
	return out
}

func contains(events []string, parts ...string) bool {
	for _, e := range events {
		ok := true
		for _, p := range parts {
			ok = ok && strings.Contains(e+" ", p+" ")
		}
		if ok {
			return true
		}
	}
	return false
}

const seedMeta = "instance-id: iid-essai-01\nlocal-hostname: meta\n"

const seedUser = `#cloud-config
hostname: fw-par1-a
ssh_authorized_keys:
  - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIsecretkeymaterial essai
password: hunter2-secret
packages: [doas]
write_files:
  - path: @ROOT@/out/exemple.conf
    content: |
      valeur-sensible
    permissions: '0600'
bootcmd:
  - echo boot-secret-1 > @ROOT@/out/bootcmd
runcmd:
  - [sh, -c, "echo run > @ROOT@/out/runcmd"]
  - exit 3
cloison:
  enclaves:
    - name: edge
      interfaces:
        - byOrder: 0
          block_private_networks: true
          block_bogon_networks: false
      tunnels:
        - name: ipsec-lyon
          profile: fortinet-fortigate-route@7.4
    - name: mgmt
      interfaces:
        - byMAC: 52:54:00:00:00:02
    - name: agences
`

const seedNet = `network:
  version: 2
  ethernets:
    wan:
      match: {name: vtnet0}
      dhcp4: true
    admin:
      match: {macaddress: "52:54:00:00:00:02"}
      addresses: [10.0.3.20/24, 192.0.2.7/24, "fd00:0:0:3::20/64"]
      gateway4: 10.0.3.2
      nameservers: {addresses: [192.0.2.53]}
      routes:
        - {to: 10.9.0.0/16, via: 10.0.3.254}
`

func seed(root string) *plan.Input {
	return &plan.Input{Kind: plan.KindNoCloud, MetaData: []byte(seedMeta),
		UserData: []byte(strings.ReplaceAll(seedUser, "@ROOT@", root)), NetworkConfig: []byte(seedNet)}
}

func TestLocalAndFinalFlex(t *testing.T) {
	if compiledLocked {
		t.Skip("binaire Locked")
	}
	e := newEnv(t, Flex, twoIfs, nil)
	e.r.Source = &fakeSource{in: seed(e.root)}
	err := e.r.Local(context.Background())
	// Partiel : l'adresse publique de mgmt est refusée, le reste est appliqué.
	if err != nil {
		t.Fatalf("Local : %v\n%s", err, strings.Join(e.pending(), "\n"))
	}
	ev := e.pending()

	wantNet := "# Écrit par cloison-init pour l'instance iid-essai-01 : ne pas modifier.\n" +
		"ifconfig_DEFAULT=\"\"\n" +
		"ifconfig_vtnet0=\"SYNCDHCP\"\n" +
		"ifconfig_vtnet1=\"inet 10.0.3.20/24\"\n" +
		"ifconfig_vtnet1_ipv6=\"inet6 fd00:0:0:3::20/64\"\n"
	if got := e.read("rc.conf.d/network"); got != wantNet {
		t.Errorf("network =\n%s", got)
	}
	// Hôte : la route par défaut reste celle de edge, donnée par son bail DHCP. La
	// passerelle de mgmt n'y entre pas ; elle est gardée pour l'Enclave (interfaces.json).
	wantRt := "# Écrit par cloison-init pour l'instance iid-essai-01 : ne pas modifier.\n" +
		"static_routes=\"cinit0\"\n" +
		"route_cinit0=\"-net 10.9.0.0/16 10.0.3.254\"\n"
	if got := e.read("rc.conf.d/routing"); got != wantRt {
		t.Errorf("routing =\n%s", got)
	}
	if got := e.read("rc.conf.d/hostname"); !strings.HasSuffix(got, "hostname=\"fw-par1-a\"\n") {
		t.Errorf("hostname =\n%s", got)
	}

	var af AssignmentFile
	if err := json.Unmarshal([]byte(e.read("state/interfaces.json")), &af); err != nil {
		t.Fatal(err)
	}
	if af.Version != 1 || af.Mode != ifsel.ModeDeclared || len(af.Interfaces) != 2 ||
		af.Interfaces[0].Name != "vtnet0" || af.Interfaces[0].Enclave != "edge" ||
		af.Interfaces[1].Name != "vtnet1" || af.Interfaces[1].Enclave != "mgmt" || af.Interfaces[1].Selector.Kind != ifsel.ByMAC {
		t.Errorf("attribution = %+v", af)
	}
	// Cases de la déclaration ; sans case, l'interface garde les défauts, absents du fichier.
	if a, b := af.Interfaces[0].Refused(), af.Interfaces[1].Refused(); a != "PRIVATE" || b != "BOGON" {
		t.Errorf("classes refusées : %q, %q", a, b)
	}
	if n := strings.Count(e.read("state/interfaces.json"), "block_"); n != 2 {
		t.Errorf("%d cases écrites", n)
	}
	// Route par défaut de chaque Enclave, pour le jalon Enclaves : system sans route,
	// mgmt par sa passerelle, edge par son bail DHCP, toute autre Enclave par edge.
	wantRoutes := []EnclaveRoute{
		{Name: "system", DefaultRoute: RouteNone},
		{Name: "mgmt", DefaultRoute: RouteGateway, Interface: "vtnet1", Gateway4: "10.0.3.2"},
		{Name: "edge", DefaultRoute: RouteGateway, Interface: "vtnet0", DHCP4: true},
		{Name: "agences", DefaultRoute: RouteEdge},
	}
	if !reflect.DeepEqual(af.Enclaves, wantRoutes) {
		t.Errorf("routes par Enclave = %+v", af.Enclaves)
	}
	if !Initialized(e.r.StateDir) {
		t.Error("appliance non marquée initialisée")
	}
	var pd PendingDeclaration
	if err := json.Unmarshal([]byte(e.read("state/cloison-pending.json")), &pd); err != nil {
		t.Fatal(err)
	}
	if pd.InstanceID != "iid-essai-01" || pd.Declaration.TunnelCount() != 1 || pd.Declaration.Enclaves[0].Tunnels[0].Profile != "fortinet-fortigate-route@7.4" {
		t.Errorf("déclaration en attente = %+v", pd)
	}
	for _, f := range []string{"state/cloison-pending.json", "state/interfaces.json", "state/state.json", "state/final.json", "state/audit.pending", "out/exemple.conf"} {
		fi, err := os.Stat(filepath.Join(e.root, f))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s : %v %v", f, fi, err)
		}
	}
	if fi, _ := os.Stat(e.r.StateDir); fi.Mode().Perm() != 0o700 {
		t.Errorf("répertoire d'état en %o", fi.Mode().Perm())
	}
	if e.read("out/exemple.conf") != "valeur-sensible\n" || strings.TrimSpace(e.read("out/bootcmd")) != "boot-secret-1" {
		t.Error("write_files ou bootcmd non appliqués")
	}
	if e.exists("out/runcmd") {
		t.Error("runcmd exécuté par l'étape locale")
	}

	for _, want := range [][]string{
		{"event=init.started", "stage=local", "flavor=Flex"},
		{"event=datasource.found", "kind=nocloud"},
		{"event=instance.new", "instance=iid-essai-01", "datasource=nocloud"},
		{"event=key.refused", "key=ssh_authorized_keys", "reason=credential", "level=alert"},
		{"event=key.refused", "key=password", "reason=credential"},
		{"event=key.ignored", "key=packages", "reason=unsupported"},
		{"event=cloison.validated", "tunnels=1"},
		{"event=cloison.stored", "enclaves=3"},
		{"event=enclave.route", "enclave=system", "default_route=none"},
		{"event=enclave.route", "enclave=mgmt", "default_route=gateway", "gateway4=10.0.3.2"},
		{"event=enclave.route", "enclave=edge", "default_route=gateway", "dhcp4=true"},
		{"event=enclave.route", "enclave=agences", "default_route=edge"},
		{"event=interface.assigned", "interface=vtnet0", "enclave=edge", "selector=byOrder:0", "source=declared"},
		{"event=interface.assigned", "interface=vtnet1", "enclave=mgmt", "selector=byMAC:52:54:00:00:00:02"},
		{"event=network.address.refused", "interface=vtnet1", "address=192.0.2.7/24", "reason=not_private_range", "level=alert"},
		{"event=network.applied", "interface=vtnet1", "ipv4=1", "ipv6=1"},
		{"event=network.dns.ignored", "reason=dns_over_tls_only"},
		{"event=network.gateway.ignored", "interface=vtnet1", "family=ipv4", "reason=single_default_route", "level=alert"},
		{"event=hostname.applied", "hostname=fw-par1-a", "source=datasource"},
		{"event=write_file.applied", "mode=0600", "size=16"},
		{"event=command.executed", "kind=bootcmd", "index=0", "status=0"},
		{"event=commands.deferred", "kind=runcmd", "count=2"},
		{"event=init.completed", "stage=local", "result=ok"},
	} {
		if !contains(ev, want...) {
			t.Errorf("événement absent : %v", want)
		}
	}
	all := strings.Join(ev, "\n")
	for _, secret := range []string{"hunter2", "AAAAC3", "secretkeymaterial", "valeur-sensible", "boot-secret", "192.0.2.53"} {
		if strings.Contains(all, secret) {
			t.Errorf("le journal reprend %q", secret)
		}
	}

	// Second démarrage : rien n'est refait.
	if err := os.Remove(filepath.Join(e.root, "out/bootcmd")); err != nil {
		t.Fatal(err)
	}
	if err := e.r.Local(context.Background()); err != nil {
		t.Fatal(err)
	}
	if e.exists("out/bootcmd") || !contains(e.pending(), "event=instance.unchanged", "instance=iid-essai-01") {
		t.Error("instance déjà traitée rejouée")
	}

	// Étape finale : rejeu vers syslog, runcmd, déclaration présentée à l'API.
	e.r.Syslog = e.sys
	if err := e.r.Final(context.Background()); !errors.Is(err, ErrRefused) {
		t.Fatalf("Final : %v (la seconde commande échoue)", err)
	}
	sys := e.sys.Snapshot()
	if len(e.pending()) != 0 {
		t.Error("journal en attente non vidé")
	}
	for _, want := range [][]string{
		{"event=key.refused", "key=password", "at=2026-12-26T10:00:00Z"},
		{"event=audit.replayed"},
		{"event=command.executed", "kind=runcmd", "index=0", "status=0"},
		{"event=command.failed", "kind=runcmd", "index=1", "status=3", "level=alert"},
		{"event=cloison.pending", "enclaves=3", "tunnels=1", "reason=api_route_missing"},
		{"event=init.completed", "stage=final", "result=partial"},
	} {
		if !contains(sys, want...) {
			t.Errorf("syslog, événement absent : %v\n%s", want, strings.Join(sys, "\n"))
		}
	}
	if strings.TrimSpace(e.read("out/runcmd")) != "run" || e.exists("state/final.json") {
		t.Error("runcmd non exécuté, ou plan final conservé")
	}
	if !e.exists("state/cloison-pending.json") {
		t.Error("déclaration en attente perdue")
	}
	// Démarrage suivant : runcmd n'est pas rejoué, la déclaration est présentée de nouveau.
	if err := os.Remove(filepath.Join(e.root, "out/runcmd")); err != nil {
		t.Fatal(err)
	}
	e.sys = &audit.Memory{}
	e.r.Syslog = e.sys
	if err := e.r.Final(context.Background()); err != nil {
		t.Fatal(err)
	}
	if e.exists("out/runcmd") || !contains(e.sys.Snapshot(), "event=cloison.pending") {
		t.Error("étape finale rejouée, ou déclaration non présentée")
	}

	// Autre identifiant d'instance (VM clonée, seed modifié) : cloison-init
	// n'intervient qu'au démarrage initial. Alerte, et rien n'est appliqué.
	before := map[string]string{}
	for _, f := range []string{"rc.conf.d/network", "rc.conf.d/routing", "rc.conf.d/hostname", "state/interfaces.json", "state/state.json", "state/cloison-pending.json"} {
		before[f] = e.read(f)
	}
	in := seed(e.root)
	in.MetaData = []byte("instance-id: iid-essai-02\n")
	in.UserData = []byte("#cloud-config\nhostname: autre\nbootcmd:\n  - echo rejoue > " + e.root + "/out/bootcmd\n")
	in.NetworkConfig = nil
	e.r.Source = &fakeSource{in: in}
	e.r.Syslog = nil
	if err := e.r.Local(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !contains(e.pending(), "event=instance.ignored", "instance=iid-essai-02", "initialized=iid-essai-01", "reason=already_initialized", "level=alert") {
		t.Errorf("changement d'instance non signalé : %v", e.pending())
	}
	if contains(e.pending(), "event=instance.new") || contains(e.pending(), "event=hostname.applied") || e.exists("out/bootcmd") {
		t.Error("instance rejouée alors que l'appliance est initialisée")
	}
	for f, want := range before {
		if e.read(f) != want {
			t.Errorf("%s modifié par un changement d'instance", f)
		}
	}
	e.r.Syslog = &audit.Memory{}
	if err := e.r.Final(context.Background()); err != nil || e.exists("out/runcmd") {
		t.Errorf("étape finale après un changement d'instance : %v", err)
	}

	// Réinitialisation (retour usine, hors cloison-init) : l'état effacé, le
	// démarrage suivant redevient un démarrage initial.
	if err := os.RemoveAll(e.r.StateDir); err != nil {
		t.Fatal(err)
	}
	if Initialized(e.r.StateDir) {
		t.Fatal("état effacé mais appliance dite initialisée")
	}
	e.r.Syslog = nil
	if err := e.r.Local(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !contains(e.pending(), "event=instance.new", "instance=iid-essai-02") || !strings.HasSuffix(e.read("rc.conf.d/hostname"), "hostname=\"autre\"\n") ||
		strings.TrimSpace(e.read("out/bootcmd")) != "rejoue" || e.exists("state/cloison-pending.json") {
		t.Error("démarrage initial non rejoué après la réinitialisation")
	}
	if got := e.read("rc.conf.d/network"); !strings.Contains(got, "ifconfig_vtnet0=\"SYNCDHCP\"\nifconfig_vtnet1=\"SYNCDHCP\"\n") {
		t.Errorf("réseau par défaut =\n%s", got)
	}
}

// applierOK accepte la déclaration.
type applierOK struct{ got *plan.Declaration }

func (a *applierOK) Apply(_ context.Context, _ string, d *plan.Declaration) error {
	a.got = d
	return nil
}

func TestFinalAppliesDeclaration(t *testing.T) {
	e := newEnv(t, Flex, twoIfs, &plan.Input{Kind: plan.KindNoCloud, MetaData: []byte(seedMeta),
		UserData: []byte("#cloud-config\ncloison:\n  enclaves:\n    - name: agences\n      tunnels:\n        - {name: t1, profile: p@1}\n")})
	if err := e.r.Local(context.Background()); err != nil {
		t.Fatal(err)
	}
	a := &applierOK{}
	e.r.Applier, e.r.Syslog = a, e.sys
	if err := e.r.Final(context.Background()); err != nil {
		t.Fatal(err)
	}
	if a.got == nil || a.got.TunnelCount() != 1 || e.exists("state/cloison-pending.json") || !e.exists("state/cloison-applied.json") {
		t.Fatal("déclaration non appliquée")
	}
	if !contains(e.sys.Snapshot(), "event=cloison.applied", "tunnels=1") {
		t.Error("application non journalisée")
	}
}

func TestLocked(t *testing.T) {
	for _, flavor := range []string{Locked, "", "flex", "Autre"} {
		e := newEnv(t, flavor, twoIfs, nil)
		e.r.Source = &fakeSource{in: seed(e.root)}
		if err := e.r.Local(context.Background()); !errors.Is(err, ErrRefused) {
			t.Fatalf("flavor %q : %v", flavor, err)
		}
		ev := e.pending()
		for _, want := range [][]string{
			{"event=init.started", "flavor=Locked"},
			{"event=write_files.refused", "count=1", "reason=locked", "level=alert"},
			{"event=commands.refused", "kind=bootcmd", "count=1", "reason=locked"},
			{"event=commands.refused", "kind=runcmd", "count=2", "reason=locked"},
			{"event=hostname.applied"},
			{"event=init.completed", "result=partial"},
		} {
			if !contains(ev, want...) {
				t.Errorf("flavor %q, événement absent : %v", flavor, want)
			}
		}
		if e.exists("out") || e.exists("state/final.json") {
			t.Errorf("flavor %q : write_files ou commandes appliqués", flavor)
		}
		// Le socle reste appliqué.
		if !strings.Contains(e.read("rc.conf.d/network"), "ifconfig_vtnet1=\"inet 10.0.3.20/24\"") {
			t.Errorf("flavor %q : réseau non appliqué", flavor)
		}
		e.r.Syslog = e.sys
		if err := e.r.Final(context.Background()); err != nil {
			t.Fatalf("flavor %q, Final : %v", flavor, err)
		}
	}
}

func TestNoDatasource(t *testing.T) {
	// Deux interfaces : rang 0 edge, rang 1 mgmt, DHCP sur les deux.
	e := newEnv(t, Flex, twoIfs, nil)
	if err := e.r.Local(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := e.read("rc.conf.d/network"); !strings.HasSuffix(got, "ifconfig_DEFAULT=\"\"\nifconfig_vtnet0=\"SYNCDHCP\"\nifconfig_vtnet1=\"SYNCDHCP\"\n") {
		t.Errorf("network =\n%s", got)
	}
	ev := e.pending()
	if !contains(ev, "event=datasource.none") || !contains(ev, "event=instance.new", "instance=iid-datasource-none") ||
		!contains(ev, "event=interface.assigned", "interface=vtnet0", "enclave=edge", "source=default") ||
		!contains(ev, "event=interface.assigned", "interface=vtnet1", "enclave=mgmt") {
		t.Errorf("événements = %v", ev)
	}
	// Sans datasource : nom par défaut, jamais celui de l'image FreeBSD.
	if got := e.read("rc.conf.d/hostname"); !strings.HasSuffix(got, "hostname=\""+DefaultHostname+"\"\n") {
		t.Errorf("hostname =\n%s", got)
	}
	if !contains(ev, "event=hostname.applied", "hostname=cloisonos", "source=default") {
		t.Errorf("nom par défaut non journalisé : %v", ev)
	}
	if err := e.r.Local(context.Background()); err != nil || !contains(e.pending(), "event=instance.unchanged", "datasource=none") {
		t.Errorf("second démarrage : %v", err)
	}

	// Une seule interface : mgmt.
	e = newEnv(t, Flex, twoIfs[:1], nil)
	if err := e.r.Local(context.Background()); err != nil {
		t.Fatal(err)
	}
	var af AssignmentFile
	_ = json.Unmarshal([]byte(e.read("state/interfaces.json")), &af)
	if af.Mode != ifsel.ModeSingle || len(af.Interfaces) != 1 || af.Interfaces[0].Enclave != "mgmt" {
		t.Errorf("mono-interface = %+v", af)
	}

	// Trois interfaces : la troisième reste sans Enclave et inactive.
	three := append(append([]ifsel.Interface(nil), twoIfs...), iface("vtnet2", "52:54:00:00:00:03"))
	e = newEnv(t, Flex, three, nil)
	if err := e.r.Local(context.Background()); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(e.read("rc.conf.d/network"), "vtnet2") || !contains(e.pending(), "event=interface.unassigned", "interface=vtnet2") {
		t.Error("troisième interface configurée ou non signalée")
	}

	// Aucune interface.
	e = newEnv(t, Flex, nil, nil)
	if err := e.r.Local(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !contains(e.pending(), "event=interfaces.none", "level=alert") {
		t.Error("absence d'interface non signalée")
	}
}

func TestRefusals(t *testing.T) {
	meta := []byte(seedMeta)
	cases := []struct {
		name  string
		ifs   []ifsel.Interface
		in    *plan.Input
		want  []string
		check func(t *testing.T, e *env)
	}{
		{"pilotes différents sans déclaration", []ifsel.Interface{twoIfs[0], iface("ix0", "52:54:00:00:00:09")},
			&plan.Input{Kind: plan.KindNoCloud, MetaData: meta},
			[]string{"event=interfaces.refused", "reason=byorder_mixed_drivers", "level=alert"}, nil},
		{"byAddress", twoIfs, &plan.Input{Kind: plan.KindNoCloud, MetaData: meta,
			UserData: []byte("#cloud-config\ncloison:\n  enclaves:\n    - name: mgmt\n      interfaces: [{byAddress: 172.16.0.0/12}]\n")},
			[]string{"event=interfaces.refused", "reason=byaddress_unsupported"}, nil},
		{"sélecteur sans correspondance", twoIfs, &plan.Input{Kind: plan.KindNoCloud, MetaData: meta,
			UserData: []byte("#cloud-config\ncloison:\n  enclaves:\n    - name: mgmt\n      interfaces: [{byName: ix0}]\n")},
			[]string{"event=interfaces.refused", "reason=selector_no_match"}, nil},
		{"déclaration invalide", twoIfs, &plan.Input{Kind: plan.KindNoCloud, MetaData: meta,
			UserData: []byte("#cloud-config\ncloison:\n  enclaves:\n    - name: mgmt\n      psk: x\n")},
			[]string{"event=interfaces.refused", "reason=secret_refused"}, nil},
		{"réseau invalide", twoIfs, &plan.Input{Kind: plan.KindNoCloud, MetaData: meta, NetworkConfig: []byte("version: 2\nbonds: {b: {}}\n")},
			[]string{"event=network.refused", "reason=device_type_unsupported"}, nil},
	}
	for _, c := range cases {
		e := newEnv(t, Flex, c.ifs, c.in)
		if err := e.r.Local(context.Background()); !errors.Is(err, ErrRefused) {
			t.Errorf("%s : %v", c.name, err)
		}
		if !contains(e.pending(), c.want...) {
			t.Errorf("%s : événement absent %v\n%s", c.name, c.want, strings.Join(e.pending(), "\n"))
		}
		// Aucun repli : aucune interface n'est configurée.
		if got := e.read("rc.conf.d/network"); !strings.HasSuffix(got, "ne pas modifier.\nifconfig_DEFAULT=\"\"\n") {
			t.Errorf("%s : network =\n%s", c.name, got)
		}
		// L'instance est enregistrée : le refus n'est pas rejoué à chaque démarrage.
		if st := loadState(e.r.StateDir); st.InstanceID != "iid-essai-01" {
			t.Errorf("%s : état = %+v", c.name, st)
		}
	}
}

func TestHostnameDefault(t *testing.T) {
	// Datasource sans nom d'hôte, ou avec un nom refusé : nom par défaut. Un nom
	// valide du datasource l'emporte (voir TestFlex, TestNoDatasource).
	for name, ud := range map[string]string{
		"sans nom":      "#cloud-config\nruncmd: []\n",
		"nom refusé":    "#cloud-config\nhostname: \"x; reboot\"\n",
		"nom complet":   "#cloud-config\nfqdn: fw.example.net\n",
		"nom trop long": "#cloud-config\nhostname: " + strings.Repeat("a", 32) + "\n",
	} {
		e := newEnv(t, Flex, twoIfs, &plan.Input{Kind: plan.KindNoCloud, MetaData: []byte("instance-id: iid-sans-nom\n"), UserData: []byte(ud)})
		_ = e.r.Local(context.Background())
		if got := e.read("rc.conf.d/hostname"); !strings.HasSuffix(got, "hostname=\"cloisonos\"\n") {
			t.Errorf("%s : hostname =\n%s", name, got)
		}
		if !contains(e.pending(), "event=hostname.applied", "hostname=cloisonos", "source=default") {
			t.Errorf("%s : nom par défaut non journalisé", name)
		}
	}
	// local-hostname de meta-data seul : prioritaire sur le nom par défaut.
	e := newEnv(t, Flex, twoIfs, &plan.Input{Kind: plan.KindNoCloud, MetaData: []byte(seedMeta)})
	if err := e.r.Local(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := e.read("rc.conf.d/hostname"); !strings.HasSuffix(got, "hostname=\"meta\"\n") ||
		!contains(e.pending(), "event=hostname.applied", "hostname=meta", "source=datasource") {
		t.Errorf("hostname =\n%s", got)
	}
}

func TestDatasourceRefused(t *testing.T) {
	for name, src := range map[string]*fakeSource{
		"illisible":            {err: errors.New("montage impossible")},
		"sans instance":        {in: &plan.Input{Kind: plan.KindNoCloud, MetaData: []byte("local-hostname: x\n"), UserData: []byte("#cloud-config\nhostname: y\n")}},
		"meta-data avec alias": {in: &plan.Input{Kind: plan.KindNoCloud, MetaData: []byte("a: &x 1\ninstance-id: *x\n")}},
	} {
		e := newEnv(t, Flex, twoIfs, nil)
		e.r.Source = src
		if err := e.r.Local(context.Background()); !errors.Is(err, ErrRefused) {
			t.Errorf("%s : %v", name, err)
		}
		if got := e.read("rc.conf.d/network"); !strings.HasSuffix(got, "ifconfig_DEFAULT=\"\"\n") || e.exists("rc.conf.d/hostname") {
			t.Errorf("%s : configuration appliquée malgré le refus\n%s", name, got)
		}
		if st := loadState(e.r.StateDir); st.InstanceID != "" {
			t.Errorf("%s : instance enregistrée", name)
		}
		if !contains(e.pending(), "event=init.completed", "result=refused", "level=alert") {
			t.Errorf("%s : refus non journalisé", name)
		}
	}
	// Instance déjà initialisée : sa configuration reste en place.
	e := newEnv(t, Flex, twoIfs, &plan.Input{Kind: plan.KindNoCloud, MetaData: []byte(seedMeta)})
	if err := e.r.Local(context.Background()); err != nil {
		t.Fatal(err)
	}
	before := e.read("rc.conf.d/network")
	e.r.Source = &fakeSource{err: errors.New("montage impossible")}
	if err := e.r.Local(context.Background()); !errors.Is(err, ErrRefused) {
		t.Fatal(err)
	}
	if e.read("rc.conf.d/network") != before {
		t.Error("configuration d'une instance initialisée modifiée par un datasource illisible")
	}
}

func TestSingleInterfacePublicAddress(t *testing.T) {
	// Mono-interface : mgmt, adresses privées seulement (ADR-0025 § 2, B13).
	nc := "version: 2\nethernets:\n  vtnet0:\n    addresses: [203.0.113.10/24, 100.64.1.10/24, '2001:db8::10/64', 'fd00::10/64']\n    gateway4: 100.64.1.1\n"
	e := newEnv(t, Flex, twoIfs[:1], &plan.Input{Kind: plan.KindNoCloud, MetaData: []byte(seedMeta), NetworkConfig: []byte(nc)})
	if err := e.r.Local(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := e.read("rc.conf.d/network")
	if !strings.HasSuffix(got, "ifconfig_vtnet0=\"inet 100.64.1.10/24\"\nifconfig_vtnet0_ipv6=\"inet6 fd00::10/64\"\n") {
		t.Errorf("network =\n%s", got)
	}
	ev := e.pending()
	if !contains(ev, "event=network.address.refused", "address=203.0.113.10/24", "enclave=mgmt") ||
		!contains(ev, "event=network.address.refused", "address=2001:db8::10/64") {
		t.Errorf("refus absents : %v", ev)
	}
	// Seule adresse publique : l'interface reste inactive.
	nc = "version: 2\nethernets:\n  vtnet0:\n    addresses: [203.0.113.10/24]\n"
	e = newEnv(t, Flex, twoIfs[:1], &plan.Input{Kind: plan.KindNoCloud, MetaData: []byte(seedMeta), NetworkConfig: []byte(nc)})
	if err := e.r.Local(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := e.read("rc.conf.d/network"); strings.Contains(got, "ifconfig_vtnet0") {
		t.Errorf("network =\n%s", got)
	}
}

func TestLeaseCheck(t *testing.T) {
	e := newEnv(t, Flex, twoIfs, nil)
	// Attribution inconnue : seules les adresses privées passent.
	if err := ensureStateDir(e.r.StateDir); err != nil {
		t.Fatal(err)
	}
	if err := e.r.LeaseCheck("vtnet1", "10.0.3.15"); err != nil {
		t.Errorf("adresse privée refusée : %v", err)
	}
	if err := e.r.LeaseCheck("vtnet0", "203.0.113.5"); !errors.Is(err, ErrRefused) {
		t.Errorf("attribution inconnue : %v", err)
	}
	if err := e.r.Local(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		ifname, addr string
		ok           bool
	}{
		{"vtnet0", "203.0.113.5", true},  // edge : adresse publique admise
		{"vtnet1", "203.0.113.5", false}, // mgmt : refusée
		{"vtnet1", "100.64.0.9", true},
		{"vtnet1", "192.168.1.9", true},
		{"vtnet1", "pas-une-adresse", false},
		{"vtnet1", "fd00::1", false}, // dhclient ne donne que de l'IPv4
		{"vtnet1; reboot", "10.0.0.1", false},
		{"vtnet7", "203.0.113.5", true}, // interface sans Enclave : pas d'administration
	} {
		err := e.r.LeaseCheck(c.ifname, c.addr)
		if (err == nil) != c.ok {
			t.Errorf("LeaseCheck(%q, %q) = %v", c.ifname, c.addr, err)
		}
	}
	if !contains(e.pending(), "event=network.lease.refused", "interface=vtnet1", "address=203.0.113.5", "reason=not_private_range", "level=alert") {
		t.Errorf("refus de bail non journalisé : %v", e.pending())
	}

	// Réattribution par un autre outil (console) : le fichier est relu à chaque
	// bail, sans sélecteur ni champs connus de cloison-init seul.
	rewritten := `{"version":1,"instance_id":"iid-datasource-none","mode":"declared","ecrit_par":"console",
	  "interfaces":[{"name":"vtnet0","mac":"52:54:00:00:00:01","enclave":"mgmt","source":"console"},
	                {"name":"vtnet1","enclave":"edge","source":"console","selector":null,"champ_futur":true}],
	  "unassigned":[]}`
	if err := os.WriteFile(filepath.Join(e.r.StateDir, interfacesFile), []byte(rewritten), 0o600); err != nil {
		t.Fatal(err)
	}
	af, err := LoadAssignments(e.r.StateDir)
	if err != nil || len(af.Interfaces) != 2 || af.Interfaces[0].Source != "console" || af.Interfaces[0].Enclave != "mgmt" {
		t.Fatalf("attribution réécrite : %+v %v", af, err)
	}
	if err := e.r.LeaseCheck("vtnet0", "203.0.113.5"); !errors.Is(err, ErrRefused) {
		t.Errorf("vtnet0 est devenue mgmt : bail public admis (%v)", err)
	}
	if err := e.r.LeaseCheck("vtnet1", "203.0.113.5"); err != nil {
		t.Errorf("vtnet1 est devenue edge : bail public refusé (%v)", err)
	}
	// Fichier réécrit de travers : aucune confiance, seuls les baux privés passent.
	for _, bad := range []string{`{"version":2,"interfaces":[]}`, `{"version":1,"interfaces":[{"name":"vtnet0; reboot","enclave":"mgmt"}]}`,
		`{"version":1,"interfaces":[{"name":"vtnet0","enclave":"system"}]}`,
		`{"version":1,"interfaces":[{"name":"vtnet0","enclave":"mgmt"},{"name":"vtnet0","enclave":"edge"}]}`, `{`} {
		if err := os.WriteFile(filepath.Join(e.r.StateDir, interfacesFile), []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadAssignments(e.r.StateDir); err == nil {
			t.Errorf("attribution %q acceptée", bad)
		}
		if err := e.r.LeaseCheck("vtnet1", "203.0.113.5"); !errors.Is(err, ErrRefused) {
			t.Errorf("attribution %q : bail public admis", bad)
		}
		if err := e.r.LeaseCheck("vtnet1", "10.0.3.15"); err != nil {
			t.Errorf("attribution %q : bail privé refusé", bad)
		}
	}
}

func TestHostDefaultRoute(t *testing.T) {
	render := func(nw *plan.Network, ifs []ifsel.Interface) string {
		a, _, _ := ifsel.Default(ifs)
		return renderNetwork("i-1", nw, a, ifs, &audit.Memory{}).routing
	}
	// Mono-interface (mgmt) avec passerelle statique : c'est la route de l'hôte.
	got := render(&plan.Network{Interfaces: []plan.NetInterface{{ID: "a", Name: "vtnet0", Addresses: []string{"10.0.3.20/24"}, Gateway4: "10.0.3.2"}}}, twoIfs[:1])
	if !strings.Contains(got, "defaultrouter=\"10.0.3.2\"\n") {
		t.Errorf("mono-interface : routing =\n%s", got)
	}
	// edge sans configuration, mgmt avec passerelle : mgmt donne la route de l'hôte.
	got = render(&plan.Network{Interfaces: []plan.NetInterface{{ID: "a", Name: "vtnet1", Addresses: []string{"10.0.3.20/24"}, Gateway4: "10.0.3.2"}}}, twoIfs)
	if !strings.Contains(got, "defaultrouter=\"10.0.3.2\"\n") {
		t.Errorf("mgmt seule configurée : routing =\n%s", got)
	}
	// edge en DHCP : sa route vient du bail, la passerelle statique de mgmt n'est pas écrite.
	got = render(&plan.Network{Interfaces: []plan.NetInterface{
		{ID: "a", Name: "vtnet1", Addresses: []string{"10.0.3.20/24"}, Gateway4: "10.0.3.2"},
		{ID: "b", Name: "vtnet0", DHCP4: true}}}, twoIfs)
	if strings.Contains(got, "defaultrouter") {
		t.Errorf("edge en DHCP : routing =\n%s", got)
	}
	// edge avec passerelle statique : elle l'emporte sur mgmt, même en DHCP.
	got = render(&plan.Network{Interfaces: []plan.NetInterface{
		{ID: "a", Name: "vtnet1", DHCP4: true},
		{ID: "b", Name: "vtnet0", Addresses: []string{"203.0.113.10/24"}, Gateway4: "203.0.113.1"}}}, twoIfs)
	if !strings.Contains(got, "defaultrouter=\"203.0.113.1\"\n") {
		t.Errorf("edge statique : routing =\n%s", got)
	}
}

func TestEnclaveRoutes(t *testing.T) {
	g := func(s string) netip.Addr { return netip.MustParseAddr(s) }
	hosts := []*hostInterface{
		{name: "vtnet0", enclave: "edge", gw4: g("203.0.113.1"), gw6: g("fe80::1")},
		{name: "vtnet3", enclave: "edge", gw4: g("198.51.100.1")},
		{name: "vtnet1", enclave: "mgmt", dhcp4: true},
		{name: "vtnet2", enclave: "agences", gw4: g("10.9.0.1")},
	}
	got := enclaveRoutes(hosts, []string{"agences", "edge", "dmz", "agences"})
	want := []EnclaveRoute{
		{Name: "system", DefaultRoute: RouteNone},
		{Name: "mgmt", DefaultRoute: RouteGateway, Interface: "vtnet1", DHCP4: true},
		{Name: "edge", DefaultRoute: RouteGateway, Interface: "vtnet0", Gateway4: "203.0.113.1", Gateway6: "fe80::1%vtnet0"},
		// Une Enclave autre que system, mgmt et edge sort par edge, même si son
		// interface déclare une passerelle.
		{Name: "agences", DefaultRoute: RouteEdge},
		{Name: "dmz", DefaultRoute: RouteEdge},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("routes = %+v", got)
	}
	// Sans interface : mgmt et edge existent, sans route.
	got = enclaveRoutes(nil, nil)
	want = []EnclaveRoute{{Name: "system", DefaultRoute: RouteNone}, {Name: "mgmt", DefaultRoute: RouteNone}, {Name: "edge", DefaultRoute: RouteNone}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("routes sans interface = %+v", got)
	}
}

func TestRenderNetworkGatewaysAndRoutes(t *testing.T) {
	j := &audit.Memory{}
	nw := &plan.Network{
		Interfaces: []plan.NetInterface{
			{ID: "a", Name: "vtnet1", Addresses: []string{"10.0.3.20/24", "10.0.3.21/24", "fd00::20/64", "fd00::21/64"}, Gateway4: "10.0.3.2", Gateway6: "fe80::1", MTU: 1400},
			{ID: "b", MAC: "52:54:00:00:00:01", Addresses: []string{"203.0.113.10/24", "2001:db8::10/64"}, Gateway4: "203.0.113.1", Gateway6: "fe80::2",
				Routes: []plan.Route{{To: "2001:db8:9::/48", Via: "fe80::9"}, {To: "198.51.100.0/24", Via: "203.0.113.254"}}},
			{ID: "c", Name: "vtnet9", DHCP4: true},
			{ID: "d", Name: "vtnet2", DHCP4: true},
			{ID: "e", MAC: "52:54:00:00:00:02", DHCP4: true},
		},
		Routes: []plan.Route{{To: "10.10.0.0/16", Via: "10.0.3.253"}},
	}
	three := append(append([]ifsel.Interface(nil), twoIfs...), iface("vtnet2", "52:54:00:00:00:03"))
	a, _, _ := ifsel.Default(three)
	files := renderNetwork("i-1", nw, a, three, j)
	wantNet := "# Écrit par cloison-init pour l'instance i-1 : ne pas modifier.\n" +
		"ifconfig_DEFAULT=\"\"\n" +
		"ifconfig_vtnet1=\"inet 10.0.3.20/24 mtu 1400\"\n" +
		"ifconfig_vtnet1_alias0=\"inet 10.0.3.21/24\"\n" +
		"ifconfig_vtnet1_ipv6=\"inet6 fd00::20/64\"\n" +
		"ifconfig_vtnet1_alias1=\"inet6 fd00::21/64\"\n" +
		"ifconfig_vtnet0=\"inet 203.0.113.10/24\"\n" +
		"ifconfig_vtnet0_ipv6=\"inet6 2001:db8::10/64\"\n"
	if files.network != wantNet {
		t.Errorf("network =\n%s", files.network)
	}
	// La route par défaut de l'hôte est celle de edge (vtnet0).
	wantRt := "# Écrit par cloison-init pour l'instance i-1 : ne pas modifier.\n" +
		"defaultrouter=\"203.0.113.1\"\n" +
		"ipv6_defaultrouter=\"fe80::2%vtnet0\"\n" +
		"static_routes=\"cinit0 cinit1\"\n" +
		"ipv6_static_routes=\"cinit0\"\n" +
		"ipv6_route_cinit0=\"2001:db8:9::/48 fe80::9%vtnet0\"\n" +
		"route_cinit0=\"-net 198.51.100.0/24 203.0.113.254\"\n" +
		"route_cinit1=\"-net 10.10.0.0/16 10.0.3.253\"\n"
	if files.routing != wantRt {
		t.Errorf("routing =\n%s", files.routing)
	}
	ev := j.Snapshot()
	for _, want := range [][]string{
		{"event=network.interface.refused", "id=vtnet9", "reason=not_found"},
		{"event=network.interface.refused", "interface=vtnet2", "reason=no_enclave"},
		{"event=network.interface.refused", "id=52:54:00:00:00:02", "reason=configured_twice"},
		{"event=network.gateway.ignored", "interface=vtnet1", "family=ipv4"},
		{"event=network.gateway.ignored", "interface=vtnet1", "family=ipv6"},
		{"event=network.routes.applied", "count=3"},
	} {
		if !contains(ev, want...) {
			t.Errorf("événement absent : %v\n%s", want, strings.Join(ev, "\n"))
		}
	}
}

func TestWriteFileReplacesSymlink(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victime")
	if err := os.WriteFile(victim, []byte("intact"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "sous", "cible")
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, link); err != nil {
		t.Fatal(err)
	}
	uid, gid := os.Geteuid(), os.Getegid()
	lookup := func(string, string) (int, int, error) { return uid, gid, nil }
	if err := writeFile(plan.WriteFile{Path: link, Content: []byte("nouveau"), Mode: 0o640, Owner: "root", Group: "wheel"}, lookup); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "intact" {
		t.Error("le lien symbolique a été suivi")
	}
	fi, err := os.Lstat(link)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o640 {
		t.Errorf("destination = %v %v", fi, err)
	}
	// Ajout : un lien symbolique est refusé, un fichier ordinaire est complété.
	if err := os.Symlink(victim, filepath.Join(dir, "lien")); err != nil {
		t.Fatal(err)
	}
	if err := writeFile(plan.WriteFile{Path: filepath.Join(dir, "lien"), Content: []byte("x"), Mode: 0o600, Owner: "root", Group: "wheel", Append: true}, lookup); err == nil {
		t.Error("ajout à travers un lien symbolique accepté")
	}
	if err := writeFile(plan.WriteFile{Path: link, Content: []byte("+suite"), Mode: 0o600, Owner: "root", Group: "wheel", Append: true}, lookup); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(link); string(b) != "nouveau+suite" {
		t.Errorf("ajout = %q", b)
	}
	if err := writeFile(plan.WriteFile{Path: link, Owner: "absent", Group: "wheel"}, func(string, string) (int, int, error) { return 0, 0, errors.New("inconnu") }); err == nil {
		t.Error("propriétaire inconnu accepté")
	}
}

func TestParseSandboxed(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("le processus d'analyse des essais ne change pas d'utilisateur")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	in := *seed("/tmp")
	p, err := ParseSandboxed(context.Background(), exe, in)
	if err != nil {
		t.Fatalf("analyse cloisonnée (%s) : %v", sandbox.Kind, err)
	}
	q, err := ParseInProcess(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(p)
	b, _ := json.Marshal(q)
	if string(a) != string(b) || p.InstanceID != "iid-essai-01" || p.Cloison == nil {
		t.Fatalf("plans différents :\n%s\n%s", a, b)
	}
	if _, err := ParseSandboxed(context.Background(), "/nonexistent/cloison-init", in); err == nil {
		t.Error("binaire absent accepté")
	}
}

func TestSandboxDeniesFiles(t *testing.T) {
	if sandbox.Kind != "capsicum" {
		t.Skip("pas de mode capacité sur ce système")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, probeArg)
	if err := cmd.Run(); err != nil {
		t.Fatalf("le processus enfermé a pu ouvrir un fichier ou une connexion : %v", err)
	}
}

func TestDecodePlanRejects(t *testing.T) {
	for _, b := range []string{``, `{`, `{"instance_id":"i","inconnu":1}`, `{"instance_id":"a b"}`, `{"instance_id":"i"} {"instance_id":"j"}`,
		`{"instance_id":"i","hostname":"x\";reboot"}`} {
		if _, err := decodePlan([]byte(b)); err == nil {
			t.Errorf("plan %q accepté", b)
		}
	}
	if _, err := decodePlan([]byte(`{"instance_id":"i","hostname":"h"}`)); err != nil {
		t.Error(err)
	}
}

func TestJournalToSyslogDirect(t *testing.T) {
	dir := t.TempDir()
	sys := &audit.Memory{}
	j := &Journal{Pending: filepath.Join(dir, "p"), Sys: sys}
	j.Event("a.b", "k", "v")
	j.Alert("c.d")
	got := sys.Snapshot()
	if len(got) != 2 || got[0] != "event=a.b k=v" || got[1] != "event=c.d level=alert" {
		t.Errorf("syslog = %v", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "p")); !os.IsNotExist(err) {
		t.Error("fichier d'attente créé alors que syslog répond")
	}
	if n, err := j.Replay(); n != 0 || err != nil {
		t.Errorf("rejeu sans attente : %d %v", n, err)
	}
}
