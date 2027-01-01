// SPDX-License-Identifier: BSD-2-Clause

package enclavectl

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/audit"
	"github.com/Cloison-OS/cloisonos/internal/cinit"
	"github.com/Cloison-OS/cloisonos/internal/cinit/ifsel"
	"github.com/Cloison-OS/cloisonos/internal/enclavestate"
	"github.com/Cloison-OS/cloisonos/internal/netclass"
)

// bench simule l'hôte : il garde les commandes et l'existence des jails.
type bench struct {
	*Tool
	t       *testing.T
	mu      sync.Mutex // dhclient et son attente sont simultanés
	log     []string
	jails   map[string]bool
	mounts  []string
	pfOff   map[string]bool
	pf      map[string]string // jeu chargé dans chaque jail
	anchors int               // limite d'ancres de pf
	stuck   bool              // les rechargements restent sans effet
	admin   string            // adresse de l'interface de mgmt
	fail    func(string) bool // commande à faire échouer
	dhcp    bool              // dhclient en cours
	noLink  bool              // interface de mgmt sans lien
	noEther bool              // règles Ethernet absentes
	refused string            // note de refus DHCP dans edge
	level   string            // kern.securelevel de l'hôte
	wan     []string          // adresses de vtnet0 dans edge, dans l'ordre du noyau
	// Réglages du noyau relevés dans une jail neuve ; vides : conformes.
	tunnel, lo0 string
	limits      []string            // règles rctl ; elles survivent aux jails
	posed       func(string) string // altère une règle posée ; vide : perdue
	clock       time.Time
	perims      map[string]string // règles de l'ancre de chaque Perimeter
	routes      []string          // « table destination interface », posées vers une interface
}

func newBench(t *testing.T, af *cinit.AssignmentFile) *bench {
	t.Helper()
	dir := t.TempDir()
	b := &bench{t: t, jails: map[string]bool{}, pfOff: map[string]bool{}, pf: map[string]string{}, perims: map[string]string{}, anchors: 512, admin: "10.0.3.15/24", dhcp: true, level: "-1", wan: []string{"203.0.113.10/24", "fe80::1:2/64"},
		clock: time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)}
	b.Tool = &Tool{StateDir: filepath.Join(dir, "state"), StateFile: filepath.Join(dir, "run/enclaves/state.json"),
		Roots: filepath.Join(dir, "roots"), Run: filepath.Join(dir, "run"), Anchors: filepath.Join(dir, "anchors"),
		Config: filepath.Join(dir, "network.json"), Audit: &audit.Memory{}, NoChown: true, Exec: b.exec,
		Interfaces: func() ([]ifsel.Interface, error) { return both, nil },
		JailID: func(n string) (int, error) {
			if b.jails[n] {
				return map[string]int{"mgmt": 1, "edge": 2}[n], nil
			}
			return 0, errors.New("absente")
		},
		HasIface: func(string) bool { return true },
		Now:      func() time.Time { return b.clock }}
	for _, e := range []string{"mgmt", "edge"} {
		for _, d := range []string{"dev", "var/run", "var/empty", "var/db/unbound", "sbin", "bin"} {
			if err := os.MkdirAll(filepath.Join(b.Roots, e, d), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		for _, f := range []string{"sbin/pfctl", "sbin/dhclient", "sbin/dhclient-script", "bin/sh"} {
			if err := os.WriteFile(filepath.Join(b.Roots, e, f), nil, 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := os.MkdirAll(b.StateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if af != nil {
		j, _ := json.Marshal(af)
		if err := os.WriteFile(filepath.Join(b.StateDir, "interfaces.json"), j, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return b
}

func (b *bench) exec(_ context.Context, c Command) ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	l := strings.Join(c.Args, " ")
	b.log = append(b.log, l)
	if b.fail != nil && b.fail(l) {
		return nil, errors.New("échec simulé")
	}
	a := c.Args
	if a[0] == "/usr/sbin/setaudit" {
		a = a[4:]
	}
	has := func(s string) bool { return strings.Contains(l, s) }
	switch {
	case l == "/sbin/sysctl -n kern.securelevel":
		return []byte(b.level + "\n"), nil
	case has(" -n net.inet.ipsec.filtertunnel"):
		return []byte(cmp.Or(b.tunnel, "1\n1\n")), nil
	case strings.HasSuffix(l, "ifconfig -j edge lo0"), strings.HasSuffix(l, "ifconfig -j mgmt lo0"):
		return []byte(cmp.Or(b.lo0, "lo0: flags=8008<LOOPBACK,MULTICAST>\n\toptions=280001<RXCSUM,LINKSTATE,RXCSUM_IPV6>\n")), nil
	case has("/rctl -a"):
		for _, r := range a[2:] {
			if b.posed != nil {
				r = b.posed(r)
			}
			if r != "" {
				b.limits = append(b.limits, r)
			}
		}
	case has("/rctl -r"):
		b.limits = slices.DeleteFunc(b.limits, func(r string) bool { return strings.HasPrefix(r, a[2]+":") })
	case has("/rctl "):
		var out string
		for _, r := range slices.Backward(b.limits) {
			if strings.HasPrefix(r, a[1]+":") {
				out += r + "\n"
			}
		}
		return []byte(out), nil
	case has("/mount -p"):
		return []byte(strings.Join(b.mounts, "\n")), nil
	case has("/mount -t"):
		b.mounts = append(b.mounts, "x "+a[len(a)-1]+" t o 0 0")
	case has("/umount"):
		_ = os.RemoveAll(a[len(a)-1]) // le tmpfs disparaît avec son contenu
		b.mounts = slices.DeleteFunc(b.mounts, func(m string) bool { return strings.Fields(m)[1] == a[len(a)-1] })
	case has("/jail -c"):
		b.jails[strings.TrimPrefix(a[2], "name=")] = true
	case has("/jail -r"):
		delete(b.jails, a[2])
	case has(" -a cloison/enclaves/2/perimeters"):
		return b.perimeter(a, string(c.Input)), nil
	case has("-iface"): // add -fib N -inet réseau -iface interface
		b.routes = append(b.routes, a[6]+" "+a[8]+" "+a[10])
	case has("route -j edge -n delete -fib"):
		b.routes = slices.DeleteFunc(b.routes, func(r string) bool { return strings.HasPrefix(r, a[6]+" "+a[8]+" ") })
	case has("/netstat -j edge"):
		rows := []string{`{"destination":"default","flags":"UGS","interface-name":"vtnet0"}`, `{"destination":"172.16.50.0/24","flags":"U","interface-name":"vtnet0"}`}
		for _, r := range b.routes {
			if f := strings.Fields(r); f[0] == a[5] {
				rows = append(rows, fmt.Sprintf(`{"destination":%q,"flags":"US","interface-name":%q}`, strings.TrimSuffix(f[1], "/32"), f[2]))
			}
		}
		return []byte(`{"statistics":{"route-information":{"route-table":{"rt-family":[{"rt-entry":[` + strings.Join(rows, ",") + `]}]}}}}`), nil
	case has("-s info"):
		if b.pfOff[a[1]] {
			return []byte("Status: Disabled"), nil
		}
		return []byte("Status: Enabled for 0 days"), nil
	case has("pfctl") && has("-nvf -"):
		return []byte(normal(string(c.Input))), nil
	case has("pfctl") && has(" -f -"):
		if !b.stuck {
			b.pf[a[1]] = normal(string(c.Input))
		}
	case has("-s rules"):
		return b.section(a[1], SectionFilter), nil
	case has("-s nat"):
		return b.section(a[1], SectionNAT), nil
	case has("-s ether"):
		if b.noEther {
			return nil, nil
		}
		return b.section(a[1], SectionEther), nil
	case has("-s memory"):
		return fmt.Appendf(nil, "states        hard limit   100000\nanchors       hard limit %8d\n", b.anchors), nil
	case has("-s Tables"):
		var out string
		for l := range strings.Lines(b.pf[a[1]]) {
			if n, ok := strings.CutPrefix(l, "table <"); ok {
				n, _, _ = strings.Cut(n, ">")
				out += n + "\n"
			}
		}
		return []byte(out), nil
	case has("-T show"):
		for l := range strings.Lines(b.pf[a[1]]) {
			if strings.HasPrefix(l, "table <"+a[len(a)-3]+">") {
				_, l, _ = strings.Cut(l, "{")
				return []byte(strings.ReplaceAll(strings.TrimRight(l, " }\n"), " ", "\n   ")), nil
			}
		}
		return nil, errors.New("table absente")
	case has(" .priv"): // né du dhclient lancé, donc après lui
		if !slices.ContainsFunc(b.log, func(l string) bool { return strings.Contains(l, "/sbin/dhclient -c") }) {
			return nil, errors.New("aucun")
		}
	case has("/bin/pkill"): // arrêté aussitôt
		return nil, errors.New("aucun")
	case has("pgrep") && !b.dhcp:
		return nil, errors.New("aucun")
	case has(" " + ProbeArg + " 1"):
		return []byte(`[{"name":"epair0a","up":true,"addrs":[]},{"name":"vtnet0","up":true,"addrs":["` + b.admin + `"]},{"name":"vtnet1","up":true,"addrs":["` + b.admin + `"]}]`), nil
	case has(" " + ProbeArg + " 2"):
		wan, _ := json.Marshal(append([]string{}, b.wan...))
		return []byte(`[{"name":"epair0b","up":true,"addrs":[]},{"name":"vtnet0","up":true,"addrs":` + string(wan) + `,"refused":"` + b.refused + `"}]`), nil
	case b.noLink && strings.HasSuffix(l, "ifconfig -j mgmt vtnet1"):
		return []byte("vtnet1: flags=...\n\tstatus: no carrier\n"), nil
	case strings.HasSuffix(l, " -alias"):
		b.wan = slices.DeleteFunc(slices.Clone(b.wan), func(p string) bool {
			at, _, _ := strings.Cut(a[len(a)-2], "%")
			return a[3] == "vtnet0" && strings.HasPrefix(p, at+"/")
		})
	case has("route -j edge -n get -inet default"):
		return []byte("   route to: default\n    gateway: 192.0.2.254\n  interface: vtnet0\n"), nil
	case has("ifconfig -j mgmt -l"):
		return []byte("lo0 epair0a vtnet1"), nil
	case has("ifconfig -j edge -l"):
		return []byte("lo0 epair0b vtnet0"), nil
	}
	return nil, nil
}

// perimeter imite pfctl sur les ancres des Perimeters.
func (b *bench) perimeter(a []string, input string) []byte {
	at := a[slices.Index(a, "-a")+1]
	has := func(s string) bool { return slices.Contains(a, s) }
	switch {
	case has("Anchors"):
		var out string
		for n, r := range b.perims {
			if r != "" {
				out += "  " + n + "\n"
			}
		}
		return []byte(out)
	case has("-nvf"):
		return []byte(input)
	case has("-F"):
		delete(b.perims, at)
	case has("-f"):
		b.perims[at] = input
	case has("rules"):
		var out string
		for l := range strings.Lines(b.perims[at]) {
			out += l + "  [ Evaluations: 9         Packets: 2         Bytes: 84          States: 1     ]\n  [ Inserted: uid 0 pid 1 State Creations: 0 ]\n"
		}
		return []byte(out)
	}
	return nil
}

// normal imite la réécriture des règles par pfctl.
func normal(text string) string {
	_, text, _ = strings.Cut(text, "\n") // commentaire de tête
	return strings.NewReplacer("ether block out\n", "ether block out l3 all\n", "block in ", "block drop in ").Replace(text)
}

func (b *bench) section(jail string, s Section) []byte {
	out := strings.Join(sections([]byte(b.pf[jail]))[s], "\n")
	if out != "" {
		out += "\n"
	}
	return []byte(out)
}

// events compte les événements d'un nom.
func (b *bench) events(name string) int {
	n := 0
	for _, l := range b.Audit.(*audit.Memory).Snapshot() {
		if strings.HasPrefix(l, "event="+name+" ") || l == "event="+name {
			n++
		}
	}
	return n
}

func (b *bench) at(part string) int {
	return slices.IndexFunc(b.log, func(l string) bool { return strings.Contains(l, part) })
}

func (b *bench) state() *enclavestate.File {
	b.t.Helper()
	st, err := enclavestate.Load(b.StateFile)
	if err != nil {
		b.t.Fatal(err)
	}
	return st
}

func (b *bench) statuses() string {
	var s []string
	for _, e := range b.state().Enclaves {
		s = append(s, e.Name+"="+e.Status)
	}
	return strings.Join(s, " ")
}

// Ce qui change le réseau d'une jail, pf compris, porte l'identité de l'hôte ; rien d'autre
// ne la porte, et aucune jail ne peut la poser.
func TestHostIdentity(t *testing.T) {
	b := newBench(t, dual())
	if err := b.Up(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := b.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, l := range b.log {
		if strings.Contains(l, "/jail -c") && !strings.Contains(l+" ", " allow.nosetaudit ") {
			t.Errorf("jail : %s", l)
		}
		cmd, host := strings.CutPrefix(l, "/usr/sbin/setaudit -U -a 64001 ")
		f := strings.Fields(cmd)
		jail := slices.Contains(f, "-j") || f[0] == "/usr/sbin/jexec"
		want := jail
		switch {
		case f[0] == "/bin/pgrep", f[0] == "/bin/pkill", f[0] == "/usr/bin/netstat":
			want = false
		case f[0] == "/sbin/route" && slices.Contains(f, "get"): // lecture
			want = false
		case f[0] == "/sbin/ifconfig" && len(f) == 4: // lecture
			want = false
		case f[0] == "/sbin/sysctl" && slices.Contains(f, "-n"): // lecture
			want = false
		}
		if host != want {
			t.Errorf("identité de l'hôte %v, attendu %v : %s", host, want, l)
		}
		if host {
			n++
		}
	}
	if n == 0 {
		t.Error("aucune commande sous l'identité de l'hôte")
	}
	// dhclient porte cette identité : il ne relit rien que la jail puisse écrire.
	if b.at("/sbin/dhclient -c /var/run/cloison/dhcp/dhclient.conf.vtnet1 -l /dev/null ") < 0 {
		t.Error("dhclient relit ses baux dans la jail")
	}
}

// Une jail dont le noyau ne garantit pas les réglages n'est pas gardée.
func TestUpKernelSettings(t *testing.T) {
	for name, set := range map[string]func(*bench){
		"filtertunnel IPv4 à 0": func(b *bench) { b.tunnel = "0\n1\n" },
		"filtertunnel IPv6 à 0": func(b *bench) { b.tunnel = "1\n0\n" },
		"filtertunnel absent":   func(b *bench) { b.fail = func(l string) bool { return strings.Contains(l, "filtertunnel") } },
		"txcsum refusé":         func(b *bench) { b.fail = func(l string) bool { return strings.Contains(l, "-txcsum") } },
		"txcsum sans effet":     func(b *bench) { b.lo0 = "lo0: flags=8008<LOOPBACK>\n\toptions=1<RXCSUM,TXCSUM>\n" },
		"txcsum6 sans effet":    func(b *bench) { b.lo0 = "lo0: flags=8008<LOOPBACK>\n\toptions=1<TXCSUM_IPV6>\n" },
		"lo0 illisible":         func(b *bench) { b.lo0 = "?" },
	} {
		b := newBench(t, dual())
		set(b)
		if err := b.Up(t.Context()); !errors.Is(err, ErrFailed) || len(b.jails) != 0 {
			t.Errorf("%s : %v, jails %v", name, err, b.jails)
		}
		if b.at(" vnet edge") >= 0 || b.at("/sbin/dhclient -c") >= 0 {
			t.Errorf("%s : interface donnée malgré l'échec", name)
		}
	}
}

// Chaque jail reçoit ses limites avant toute autre commande qui y entre, à la place de
// celles d'une Enclave précédente.
func TestUpLimits(t *testing.T) {
	want := []string{
		"jail:edge:maxproc:deny=128", "jail:edge:memoryuse:sigkill=268435456",
		"jail:edge:openfiles:deny=2048", "jail:edge:swapuse:deny=268435456",
		"jail:mgmt:maxproc:deny=256", "jail:mgmt:memoryuse:sigkill=1610612736",
		"jail:mgmt:openfiles:deny=4096", "jail:mgmt:swapuse:deny=1610612736",
	}
	b := newBench(t, dual())
	b.limits = []string{"jail:edge:maxproc:deny=9999", "jail:edge:nthr:deny=1", "jail:autre:maxproc:deny=5"}
	for _, when := range []string{"création", "Enclaves refaites"} {
		b.log = nil
		if err := b.Up(t.Context()); err != nil {
			t.Fatalf("%s : %v", when, err)
		}
		got := slices.Sorted(slices.Values(b.limits))
		if !slices.Equal(got, append([]string{"jail:autre:maxproc:deny=5"}, want...)) {
			t.Errorf("%s : %q", when, got)
		}
		for _, e := range []string{"mgmt", "edge"} {
			made, posed := b.at("/jail -c name="+e+" "), b.at("/rctl -a jail:"+e+":")
			in := slices.IndexFunc(b.log, func(l string) bool {
				return strings.Contains(l, " -j "+e+" ") || strings.Contains(l, "/jexec "+e+" ")
			})
			if made < 0 || posed < made || in < posed {
				t.Errorf("%s : %s : jail %d, limites %d, première entrée %d", when, e, made, posed, in)
			}
		}
		if err := b.Down(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
}

// Sans limites posées et relues à l'identique, aucune Enclave.
func TestUpWithoutLimits(t *testing.T) {
	failing := func(part string) func(*bench) {
		return func(b *bench) { b.fail = func(l string) bool { return strings.Contains(l, part) } }
	}
	altered := func(from, to string) func(*bench) {
		return func(b *bench) { b.posed = func(r string) string { return strings.Replace(r, from, to, 1) } }
	}
	for name, set := range map[string]func(*bench){
		"comptage absent":        failing("/rctl "),
		"pose refusée":           failing("/rctl -a"),
		"pose refusée pour mgmt": failing("/rctl -a jail:mgmt:"),
		"retrait refusé": func(b *bench) {
			b.limits = []string{"jail:edge:maxproc:deny=9999"}
			failing("/rctl -r")(b)
		},
		"valeur différente": altered("maxproc:deny=128", "maxproc:deny=1280"),
		"action différente": altered("swapuse:deny", "swapuse:log"),
		"règle perdue": func(b *bench) {
			b.posed = func(r string) string {
				if strings.Contains(r, "openfiles") {
					return ""
				}
				return r
			}
		},
	} {
		b := newBench(t, dual())
		set(b)
		err := b.Up(t.Context())
		if !errors.Is(err, ErrFailed) || !strings.Contains(err.Error(), "limites de ressources") || len(b.jails) != 0 {
			t.Errorf("%s : %v, jails %v", name, err, b.jails)
		}
		if b.at(" vnet edge") >= 0 || b.at(" vnet mgmt") >= 0 || b.at("/sbin/dhclient -c") >= 0 {
			t.Errorf("%s : interface donnée malgré l'échec", name)
		}
		if b.events("enclaves.failed") != 1 || len(b.state().Failures()) != 2 {
			t.Errorf("%s : refus non signalé", name)
		}
	}
}

func TestUpOrder(t *testing.T) {
	b := newBench(t, dual())
	if err := b.Up(t.Context()); err != nil {
		t.Fatal(err)
	}
	if s := b.statuses(); s != "system=up mgmt=up edge=up" {
		t.Errorf("état : %s", s)
	}
	// pf actif partout avant la première interface montée ; dhclient, qui monte celle de
	// mgmt, en dernier.
	pf := max(b.at("jexec mgmt /sbin/pfctl -q -p /dev/stdin -e"), b.at("jexec edge /sbin/pfctl -q -p /dev/stdin -e"))
	if pf < 0 {
		t.Fatal("pf jamais activé")
	}
	for i, l := range b.log {
		if strings.HasSuffix(l, " up") && !strings.Contains(l, " lo0 ") && i < pf {
			t.Errorf("interface montée avant pf : %s", l)
		}
	}
	if d := b.at("/sbin/dhclient"); d < b.at("-inet6 default fe80::1%vtnet0") || d < 0 {
		t.Errorf("dhclient lancé trop tôt (%d)", d)
	}
	// Privilèges horaires : mgmt seule ; bpf : aucune jail n'est créée avec.
	for _, l := range b.log {
		if strings.Contains(l, "/jail -c") {
			mgmt := strings.Contains(l, "name=mgmt")
			if strings.Contains(l, "allow.settime") != mgmt || !strings.Contains(l, "devfs_ruleset="+ruleset+" ") {
				t.Errorf("jail : %s", l)
			}
		}
		// L'hôte n'adresse et ne monte aucune interface.
		if strings.HasPrefix(l, "/sbin/ifconfig ") && !strings.Contains(l, " -j ") && (strings.HasSuffix(l, " up") || strings.Contains(l, "inet")) {
			t.Errorf("interface configurée sur l'hôte : %s", l)
		}
	}
	// Relancé : rien n'est refait.
	b.log = nil
	if err := b.Up(t.Context()); err != nil {
		t.Fatal(err)
	}
	if b.at("jail -c") >= 0 || b.at("jail -r") >= 0 {
		t.Errorf("relance : Enclaves refaites\n%s", strings.Join(b.log, "\n"))
	}
}

// Les jails sont au securelevel de l'hôte, au moins 1 : le noyau refuse une jail moins
// stricte que l'hôte. Illisible, aucune jail n'est créée.
func TestUpSecureLevel(t *testing.T) {
	for host, want := range map[string]string{"-1": "1", "0": "1", "1": "1", "2": "2", "3": "3"} {
		b := newBench(t, dual())
		b.level = host
		if err := b.Up(t.Context()); err != nil {
			t.Fatalf("hôte à %s : %v", host, err)
		}
		n := 0
		for _, l := range b.log {
			if strings.Contains(l, "/jail -c") {
				n++
				if !strings.Contains(l, " securelevel="+want+" ") {
					t.Errorf("hôte à %s : %s", host, l)
				}
			}
		}
		if n != 2 {
			t.Errorf("hôte à %s : %d jails", host, n)
		}
	}
	b := newBench(t, dual())
	b.level = ""
	if err := b.Up(t.Context()); !errors.Is(err, ErrFailed) || b.at("jail -c") >= 0 {
		t.Errorf("securelevel illisible : %v", err)
	}
}

// Un module requis qui ne se charge pas : aucune jail, aucune interface touchée, une
// alerte qui le nomme.
func TestUpWithoutModule(t *testing.T) {
	for _, m := range []string{"mac_cloisonpf", "pf"} {
		b := newBench(t, dual())
		b.fail = func(l string) bool {
			return strings.HasSuffix(l, "kldstat -q -m "+m) || strings.HasSuffix(l, "kldload -n "+m)
		}
		err := b.Up(t.Context())
		if !errors.Is(err, ErrFailed) || !strings.Contains(err.Error(), "module "+m+" non chargé") {
			t.Errorf("%s : %v", m, err)
		}
		if b.at("jail -c") >= 0 || b.at(" vnet ") >= 0 {
			t.Errorf("%s : jail ou interface touchée", m)
		}
		if b.events("enclaves.failed") != 1 || len(b.state().Failures()) != 2 {
			t.Errorf("%s : refus non signalé", m)
		}
	}
}

// Un échec à n'importe quelle commande ne laisse rien d'ouvert : ni jail, ni montage,
// et un état en échec, avec sa cause.
func TestUpFailsClosed(t *testing.T) {
	ref := newBench(t, dual())
	if err := ref.Up(t.Context()); err != nil {
		t.Fatal(err)
	}
	created := ref.at("devfs rule")
	// Dernière commande avant la phase DHCP, dont l'échec n'est pas celui de l'Enclave.
	last := slices.Index(ref.log, "/sbin/ifconfig -j mgmt vtnet1")
	if last < created {
		t.Fatal("phase DHCP introuvable")
	}
	for n := created; n < last; n++ {
		b := newBench(t, dual())
		b.fail = func(string) bool { return len(b.log) == n+1 }
		err := b.Up(t.Context())
		if !errors.Is(err, ErrFailed) {
			t.Fatalf("échec de %q : %v", ref.log[n], err)
		}
		if len(b.jails) != 0 || len(b.mounts) != 0 {
			t.Errorf("échec de %q : jails %v, montages %v", ref.log[n], b.jails, b.mounts)
		}
		if s := b.statuses(); s != "system=up mgmt=failed edge=failed" {
			t.Errorf("échec de %q : %s", ref.log[n], s)
		}
	}
}

func TestUpRefused(t *testing.T) {
	af := dual()
	af.Mode, af.Refused = cinit.ModeRefused, "ambiguous"
	for name, b := range map[string]*bench{"refus": newBench(t, af), "sans attribution": newBench(t, nil)} {
		if err := b.Up(t.Context()); !errors.Is(err, ErrFailed) {
			t.Errorf("%s : %v", name, err)
		}
		if b.at("jail -c") >= 0 || b.at(" vnet ") >= 0 {
			t.Errorf("%s : jail ou interface touchée", name)
		}
		if f := b.state().Failures(); len(f) != 2 {
			t.Errorf("%s : causes %v", name, f)
		}
	}
	// Racine de jail incomplète.
	b := newBench(t, dual())
	os.Remove(filepath.Join(b.Roots, "mgmt/sbin/dhclient"))
	if err := b.Up(t.Context()); err == nil || !strings.Contains(err.Error(), "racine incomplète") {
		t.Errorf("racine incomplète : %v", err)
	}
}

// Ce que mgmt écrit et que l'hôte peut parcourir : aucun lien suivi, ou aucun accès.
func TestJailWritableDirs(t *testing.T) {
	b := newBench(t, dual())
	if err := b.Up(t.Context()); err != nil {
		t.Fatal(err)
	}
	ntp := filepath.Join(b.Run, "ntp")
	host := b.at(" tmpfs " + ntp)
	if host < 0 || !strings.Contains(b.log[host], "nosymfollow") || !strings.Contains(b.log[host], "nosuid,noexec") {
		t.Fatalf("répertoire partagé avec le démon de temps : %d", host)
	}
	if jail := b.at(" " + ntp + " " + filepath.Join(b.Run, "jails/mgmt/var/run/ntpd-rs")); jail < host {
		t.Errorf("monté dans la jail (%d) avant sa protection (%d)", jail, host)
	}
	if fi, err := os.Stat(b.Anchors); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("ancres ouvertes à l'hôte : %v %v", fi, err)
	}
	if b.at(" "+filepath.Join(b.Anchors, "data")+" ") < 0 {
		t.Error("ancres non montées")
	}
	b.log = nil
	if err := b.Down(t.Context()); err != nil {
		t.Fatal(err)
	}
	inner, outer := b.at("umount "+filepath.Join(b.Run, "jails/mgmt/var/run/ntpd-rs")), b.at("umount "+ntp)
	if inner < 0 || outer < inner || len(b.mounts) != 0 {
		t.Errorf("démontage : jail %d, hôte %d, restes %v", inner, outer, b.mounts)
	}
}

func TestDownAndRefresh(t *testing.T) {
	b := newBench(t, dual())
	if err := b.Up(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := b.Down(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(b.jails) != 0 || len(b.mounts) != 0 {
		t.Errorf("restes : %v %v", b.jails, b.mounts)
	}
	if b.at("ifconfig vtnet1 -vnet mgmt") > b.at("jail -r mgmt") {
		t.Error("interface non reprise avant l'arrêt de la jail")
	}
	// Le relevé garde la cause connue tant que la jail manque.
	if err := b.Refresh(t.Context()); !errors.Is(err, ErrFailed) {
		t.Fatal(err)
	}
	if f := b.state().Failures(); len(f) != 2 || f[0] != "mgmt : Enclave arrêtée" {
		t.Errorf("causes : %v", f)
	}
}

func TestRefreshRestartsOnAddressChange(t *testing.T) {
	b := newBench(t, dual())
	b.Restart = []string{"cloison_secretd", "cloison_relayd"}
	if err := b.Up(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		admin   string
		restart bool
	}{{"10.0.3.15/24", false}, {"10.0.3.99/24", true}, {"10.0.3.99/24", false},
		{"203.0.113.9/24", true}, {"198.51.100.1/24", false}} { // hors plages : plus aucune adresse, puis rien de neuf
		b.log, b.admin = nil, c.admin
		if err := b.Refresh(t.Context()); err != nil {
			t.Fatal(err)
		}
		if got := b.at("service cloison_secretd restart") >= 0 && b.at("service cloison_relayd restart") >= 0; got != c.restart {
			t.Errorf("%s : relance %v", c.admin, got)
		}
	}
}

// Un relevé en échec n'est pas un changement d'adresses ; un vrai changement relance les
// services au premier relevé réussi de mgmt.
func TestRefreshRestartsAfterFailure(t *testing.T) {
	const a, b2, none = "10.0.3.15/24", "10.0.3.99/24", "203.0.113.9/24" // none : hors plages
	mgmt, edge := " "+ProbeArg+" 1", " "+ProbeArg+" 2"
	type step struct {
		fail, admin string // relevé en échec ; adresse de mgmt
		restart     bool
	}
	for name, steps := range map[string][]step{
		"mêmes adresses":              {{mgmt, a, false}, {"", a, false}},
		"adresses différentes":        {{mgmt, b2, false}, {"", b2, true}, {"", b2, false}},
		"plusieurs échecs":            {{mgmt, a, false}, {mgmt, a, false}, {mgmt, a, false}, {"", a, false}},
		"plusieurs échecs, différent": {{mgmt, a, false}, {mgmt, b2, false}, {mgmt, b2, false}, {"", b2, true}, {"", b2, false}},
		"changement juste après":      {{mgmt, a, false}, {"", a, false}, {"", b2, true}, {"", b2, false}},
		"changement avant l'échec":    {{"", b2, true}, {mgmt, b2, false}, {"", b2, false}, {"", a, true}},
		"adresse perdue":              {{mgmt, none, false}, {"", none, true}, {mgmt, a, false}, {"", a, true}},
		"sans échec":                  {{"", a, false}, {"", b2, true}, {"", b2, false}},
		"échec d'edge":                {{edge, a, false}, {edge, b2, true}, {edge, b2, false}, {"", b2, false}},
	} {
		b := newBench(t, dual())
		b.Restart = []string{"cloison_secretd", "cloison_relayd"}
		b.up()
		for i, s := range steps {
			b.log, b.admin = nil, s.admin
			b.fail = func(l string) bool { return s.fail != "" && strings.HasSuffix(l, s.fail) }
			err := b.Refresh(t.Context())
			want := "system=up mgmt=up edge=up"
			switch s.fail {
			case mgmt:
				want = "system=up mgmt=failed edge=up"
			case edge:
				want = "system=up mgmt=up edge=failed"
			}
			if errors.Is(err, ErrFailed) != (s.fail != "") || b.statuses() != want {
				t.Errorf("%s, relevé %d : %v, %s", name, i, err, b.statuses())
			}
			if s.fail == mgmt && len(b.state().AdminAddrs()) != 0 {
				t.Errorf("%s, relevé %d : adresses publiées malgré l'échec", name, i)
			}
			if got := b.at("service cloison_secretd restart") >= 0 && b.at("service cloison_relayd restart") >= 0; got != s.restart {
				t.Errorf("%s, relevé %d : relance %v", name, i, got)
			}
		}
	}
}

// Le relevé qui suit la relance de dhclient échoue : la référence reste celle d'avant.
func TestRefreshRestartsAfterDHCPFailure(t *testing.T) {
	for admin, want := range map[string]bool{"10.0.3.15/24": false, "10.0.3.99/24": true} {
		b := newBench(t, dual())
		b.Restart = []string{"cloison_relayd"}
		b.up()
		b.log, b.dhcp, b.admin = nil, false, "203.0.113.9/24"
		probes := 0
		b.fail = func(l string) bool {
			if strings.HasSuffix(l, " "+ProbeArg+" 1") {
				probes++
			}
			return probes == 2
		}
		if err := b.Refresh(t.Context()); !errors.Is(err, ErrFailed) || probes != 2 || b.at("service ") >= 0 {
			t.Errorf("%s : %v, %d relevés de mgmt, ou relance", admin, err, probes)
		}
		b.fail, b.dhcp, b.admin = nil, true, admin
		if b.refresh(); (b.at("service cloison_relayd restart") >= 0) != want {
			t.Errorf("%s : relance %v", admin, !want)
		}
	}
}

// Une Enclave refaite donne la référence : c'est avec elle que les services démarrent. Sans
// relevé réussi à ce moment, ils n'ont aucune adresse, et le premier les relance.
func TestRefreshRestartsAfterUp(t *testing.T) {
	for _, failed := range []bool{false, true} {
		b := newBench(t, dual())
		b.Restart = []string{"cloison_relayd"}
		b.up()
		for _, admin := range []string{"10.0.3.15/24", "10.0.3.99/24"} { // redémarrage, à la même adresse ou à une autre
			if err := b.Down(t.Context()); err != nil {
				t.Fatal(err)
			}
			b.admin = admin
			b.fail = func(l string) bool { return failed && strings.HasSuffix(l, " "+ProbeArg+" 1") }
			if err := b.Up(t.Context()); errors.Is(err, ErrFailed) != failed {
				t.Fatal(err)
			}
			b.fail = nil
			for _, want := range []bool{failed, false} {
				if b.refresh(); (b.at("service cloison_relayd restart") >= 0) != want {
					t.Errorf("%s, premier relevé en échec %v : relance %v", admin, failed, !want)
				}
			}
		}
	}
}

// Un service qui démarre pendant un échec lit les adresses du dernier relevé réussi, sauf si les
// Enclaves ont été défaites.
func TestLastAdminAddrs(t *testing.T) {
	b := newBench(t, dual())
	last := func(when, want string) {
		t.Helper()
		if got := fmt.Sprint(enclavestate.LastAdminAddrs(b.StateFile)); got != want {
			t.Errorf("%s : %s, attendu %s", when, got, want)
		}
	}
	last("avant création", "[]")
	b.up()
	b.fail = func(l string) bool { return strings.HasSuffix(l, " "+ProbeArg+" 1") }
	if err := b.Refresh(t.Context()); !errors.Is(err, ErrFailed) || len(b.state().AdminAddrs()) != 0 {
		t.Fatalf("relevé en échec : %v", err)
	}
	last("en échec", "[10.0.3.15]")
	b.fail, b.admin = nil, "10.0.3.99/24"
	b.refresh()
	last("adresse changée", "[10.0.3.99]")
	if err := b.Down(t.Context()); err != nil {
		t.Fatal(err)
	}
	last("arrêt", "[]")
}

// Un arrêt incomplet laisse la jail : le relevé suivant relance les services, à la même adresse.
func TestRefreshRestartsAfterPartialDown(t *testing.T) {
	b := newBench(t, dual())
	b.Restart = []string{"cloison_relayd"}
	b.up()
	b.fail = func(l string) bool { return strings.Contains(l, "/jail -r") }
	if err := b.Down(t.Context()); err == nil || len(b.jails) != 2 {
		t.Fatalf("arrêt : %v, jails %v", err, b.jails)
	}
	b.fail = nil
	if b.refresh(); b.at("service cloison_relayd restart") < 0 {
		t.Error("services non relancés")
	}
}

func TestRefreshRevivesDHCP(t *testing.T) {
	b := newBench(t, dual())
	if err := b.Up(t.Context()); err != nil {
		t.Fatal(err)
	}
	b.log = nil
	if err := b.Refresh(t.Context()); err != nil || b.at("/sbin/dhclient") >= 0 {
		t.Errorf("dhclient relancé sans raison : %v", err)
	}
	b.dhcp = false
	if err := b.Refresh(t.Context()); err != nil || b.at("jexec mgmt /sbin/dhclient") < 0 || b.at("jexec edge /sbin/dhclient") >= 0 {
		t.Errorf("dhclient de mgmt non relancé : %v\n%s", err, strings.Join(b.log, "\n"))
	}
}

// Un refus DHCP est journalisé une fois, puis à chaque changement.
func TestRefusedAudited(t *testing.T) {
	b := newBench(t, dual())
	if err := b.Up(t.Context()); err != nil {
		t.Fatal(err)
	}
	for i, c := range []struct {
		note string
		want int
	}{{"", 0}, {`route 80.67.169.12/32 par 10.0.0.66\n`, 1}, {`route 80.67.169.12/32 par 10.0.0.66\n`, 1}, {"", 1},
		{`bail 192.0.0.3\n`, 2}, {`pas une note\n`, 2}} {
		b.refused = c.note
		if err := b.Refresh(t.Context()); err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, l := range b.Audit.(*audit.Memory).Snapshot() {
			if strings.Contains(l, "enclave.dhcp.refused") {
				n++
			}
		}
		if n != c.want {
			t.Errorf("relevé %d : %d événements, attendu %d", i, n, c.want)
		}
	}
}

// bpf n'est ouvert dans une jail que le temps de lancer son dhclient.
func TestBPFWindow(t *testing.T) {
	b := newBench(t, dual())
	if err := b.Up(t.Context()); err != nil {
		t.Fatal(err)
	}
	dev := func(e string) string {
		return "devfs -m " + filepath.Join(b.Run, "jails", e, "dev") + " rule apply path bpf* "
	}
	order := func(when string) {
		t.Helper()
		open, start, seen, hide := b.at(dev("mgmt")+"unhide"), b.at("jexec mgmt /sbin/dhclient"), b.at("dhclient: vtnet1 .priv"), -1
		for i, l := range b.log {
			if i > open && strings.HasSuffix(l, dev("mgmt")+"hide") {
				hide = i
				break
			}
		}
		if open < 0 || start < open || seen < open || hide < start || hide < seen {
			t.Errorf("%s : ouverture %d, lancement %d, attente %d, masquage %d", when, open, start, seen, hide)
		}
		if b.at(dev("edge")+"unhide") >= 0 {
			t.Errorf("%s : bpf ouvert dans edge, sans DHCP", when)
		}
	}
	order("création")
	for _, l := range b.log {
		if strings.Contains(l, "devfs rule -s") && strings.Contains(l, "bpf") {
			t.Errorf("bpf dans le jeu de règles : %s", l)
		}
	}

	// Relevé ordinaire : masqué partout, jamais ouvert.
	b.log = nil
	if err := b.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	if b.at(dev("mgmt")+"hide") < 0 || b.at(dev("edge")+"hide") < 0 || b.at(" unhide") >= 0 {
		t.Errorf("relevé :\n%s", strings.Join(b.log, "\n"))
	}

	// Lancement impossible : masqué quand même.
	b.log, b.dhcp = nil, false
	b.fail = func(l string) bool { return strings.Contains(l, "/sbin/dhclient -c") }
	if err := b.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	order("échec de dhclient")

	// Masquage impossible : l'Enclave est coupée.
	b.log, b.dhcp = nil, true
	b.fail = func(l string) bool { return strings.HasSuffix(l, dev("mgmt")+"hide") }
	if err := b.Refresh(t.Context()); !errors.Is(err, ErrFailed) {
		t.Fatal(err)
	}
	if b.at("ifconfig -j mgmt vtnet1 down") < 0 || b.statuses() != "system=up mgmt=failed edge=up" {
		t.Errorf("Enclave exposée laissée ouverte : %s", b.statuses())
	}
}

// Sans lien, dhclient n'est pas lancé et bpf n'est pas ouvert.
func TestDHCPNoCarrier(t *testing.T) {
	b := newBench(t, dual())
	b.noLink = true
	synctest.Test(t, func(t *testing.T) {
		if err := b.Up(t.Context()); err != nil {
			t.Fatal(err)
		}
	})
	if b.at("/sbin/dhclient -c") >= 0 || b.at("bpf* unhide") >= 0 {
		t.Errorf("dhclient lancé ou bpf ouvert sans lien")
	}
}

// Une Enclave dont pf ne filtre plus est coupée, puis recréée par Up.
func TestRefreshClosesUnfiltered(t *testing.T) {
	b := newBench(t, dual())
	if err := b.Up(t.Context()); err != nil {
		t.Fatal(err)
	}
	b.pfOff["mgmt"], b.log = true, nil
	if err := b.Refresh(t.Context()); !errors.Is(err, ErrFailed) {
		t.Fatal(err)
	}
	if b.at("ifconfig -j mgmt vtnet1 down") < 0 || b.statuses() != "system=up mgmt=failed edge=up" {
		t.Errorf("Enclave sans filtre laissée ouverte : %s\n%s", b.statuses(), strings.Join(b.log, "\n"))
	}
	b.pfOff["mgmt"], b.noEther = false, true
	if err := b.Refresh(t.Context()); !errors.Is(err, ErrFailed) || b.statuses() != "system=up mgmt=failed edge=failed" {
		t.Errorf("sans règles Ethernet : %v, %s", err, b.statuses())
	}
	b.noEther = false
	if err := b.Up(t.Context()); err != nil || b.at("jail -c name=mgmt") < 0 {
		t.Errorf("non recréée : %v", err)
	}
}

// Un jeu altéré est remis en place au relevé suivant, avec une alerte, sans couper
// l'Enclave.
func TestRefreshRepairsPF(t *testing.T) {
	const saved = `{"version":1,"aliases":[{"name":"NET_BOGON","members":["8.8.8.0/24"]}],"interfaces":[{"name":"vtnet0","blocks":{"block_private_networks":true}}]}`
	synctest.Test(t, func(t *testing.T) {
		b := newBench(t, dual())
		b.anchors = 1024
		if err := b.Up(t.Context()); err != nil {
			t.Fatal(err)
		}
		if n := b.events("enclave.pf.drift"); n != 0 {
			t.Fatalf("écart dès la création : %d", n)
		}
		edge := func() string { return b.pf["edge"] }
		for i, c := range []struct {
			name  string
			alter func()
		}{
			{"règle ajoutée en fin", func() { b.pf["edge"] += "pass quick all\n" }},
			{"règle ajoutée après le refus", func() {
				b.pf["edge"] = strings.Replace(edge(), "block drop all\n", "block drop all\npass in quick all\n", 1)
			}},
			{"règle retirée", func() {
				b.pf["edge"] = strings.Replace(edge(), "block drop in log quick on vtnet0 from <IF_BOGON_vtnet0> to any label \"class:vtnet0:BOGON\"\n", "", 1)
			}},
			{"traduction ajoutée", func() {
				b.pf["edge"] = strings.Replace(edge(), "block drop all\n", "rdr pass all\nblock drop all\n", 1)
			}},
			{"règle Ethernet", func() {
				b.pf["edge"] = strings.Replace(edge(), "ether block out", "ether pass out all\nether block out", 1)
			}},
			{"préfixe retiré d'une table", func() { b.pf["edge"] = strings.Replace(edge(), " 127.0.0.0/8", "", 1) }},
			{"préfixe nié", func() { b.pf["edge"] = strings.Replace(edge(), " 127.0.0.0/8", " !127.0.0.0/8", 1) }},
			{"table absente", func() { b.pf["edge"] = strings.Replace(edge(), "table <IF_PUBLIC_vtnet0>", "table <autre>", 1) }},
		} {
			before := edge()
			c.alter()
			if edge() == before {
				t.Fatalf("%s : essai sans objet", c.name)
			}
			b.log = nil
			if err := b.Refresh(t.Context()); err != nil {
				t.Fatalf("%s : %v", c.name, err)
			}
			if !strings.Contains(edge(), "anchors 1024,") || strings.Contains(edge(), "pass quick all") {
				t.Errorf("%s : non réparé, ou limite d'ancres abaissée", c.name)
			}
			if again := strings.Replace(edge(), "anchors 1024,", "anchors 512,", 1); again != strings.Replace(before, "anchors 1024,", "anchors 512,", 1) {
				t.Errorf("%s : jeu différent après réparation", c.name)
			}
			if b.events("enclave.pf.drift") != i+1 || b.events("enclave.pf.restored") != i+1 || b.at(" down") >= 0 || b.statuses() != "system=up mgmt=up edge=up" {
				t.Errorf("%s : %d alertes, %d retours, %s", c.name, b.events("enclave.pf.drift"), b.events("enclave.pf.restored"), b.statuses())
			}
			b.log = nil
			if err := b.Refresh(t.Context()); err != nil || b.at(" -f -") >= 0 {
				t.Errorf("%s : rechargé encore (%v)", c.name, err)
			}
		}

		// Configuration enregistrée depuis : appliquée au plus tard au relevé.
		if err := os.WriteFile(b.Config, []byte(saved), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := b.Refresh(t.Context()); err != nil || !strings.Contains(edge(), "<IF_BOGON_vtnet0> persist { 8.8.8.0/24 }") ||
			!strings.Contains(edge(), "<IF_PRIVATE_vtnet0> persist { 10.0.0.0/8 ") {
			t.Errorf("configuration non appliquée : %v\n%s", err, edge())
		}
	})
}

// Une case appliquée pendant le contrôle n'est pas un écart : la seconde lecture suit.
func TestDriftConfirmed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBench(t, dual())
		if err := b.Up(t.Context()); err != nil {
			t.Fatal(err)
		}
		good := b.pf["edge"]
		b.pf["edge"] = strings.Replace(good, " 127.0.0.0/8", "", 1)
		go func() {
			time.Sleep(driftDelay / 2)
			b.mu.Lock()
			b.pf["edge"] = good
			b.mu.Unlock()
		}()
		b.log = nil
		if err := b.Refresh(t.Context()); err != nil || b.events("enclave.pf.drift") != 0 || b.at(" -f -") >= 0 {
			t.Errorf("écart passager : %v, %d alertes", err, b.events("enclave.pf.drift"))
		}
	})
}

// Une erreur passagère ne coupe rien ; un jeu que rien ne remet en place, si.
func TestGuardPFErrors(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBench(t, dual())
		if err := b.Up(t.Context()); err != nil {
			t.Fatal(err)
		}
		for _, cmd := range []string{"-nvf -", "-s nat", "-s Tables", "-T show", "-s memory"} {
			b.log, b.fail = nil, func(l string) bool { return strings.Contains(l, cmd) && strings.Contains(l, " edge ") }
			before := b.events("enclave.pf.unchecked")
			for range 2 {
				if err := b.Refresh(t.Context()); err != nil {
					t.Fatalf("%s : %v", cmd, err)
				}
			}
			// La cause est la même d'une commande à l'autre : une seule alerte par retour à la normale.
			if b.at(" down") >= 0 || b.statuses() != "system=up mgmt=up edge=up" || b.events("enclave.pf.unchecked") != before+1 {
				t.Errorf("%s en échec : %s, %d alertes", cmd, b.statuses(), b.events("enclave.pf.unchecked")-before)
			}
			b.fail = nil
			if err := b.Refresh(t.Context()); err != nil {
				t.Fatal(err)
			}
		}

		// Rechargement en échec : Enclave en échec, mais pas coupée ; reprise ensuite.
		good := b.pf["edge"]
		b.pf["edge"] = strings.Replace(good, " 127.0.0.0/8", "", 1)
		b.log, b.fail = nil, func(l string) bool { return strings.HasSuffix(l, " -f -") }
		if err := b.Refresh(t.Context()); !errors.Is(err, ErrFailed) || b.at(" down") >= 0 || b.statuses() != "system=up mgmt=up edge=failed" {
			t.Errorf("rechargement en échec : %v, %s", err, b.statuses())
		}
		b.fail = nil
		if err := b.Refresh(t.Context()); err != nil || b.pf["edge"] != good || b.statuses() != "system=up mgmt=up edge=up" {
			t.Errorf("reprise : %v, %s", err, b.statuses())
		}

		// Rechargements réussis, sans effet : coupée.
		b.pf["edge"], b.stuck, b.log = good+"pass quick all\n", true, nil
		if err := b.Refresh(t.Context()); !errors.Is(err, ErrFailed) || b.at("ifconfig -j edge vtnet0 down") < 0 || b.at("ifconfig -j mgmt vtnet1 down") >= 0 {
			t.Errorf("jeu irréparable : %v, %s", err, b.statuses())
		}
	})
}

// Attribution devenue illisible : le contrôle de base demeure.
func TestGuardPFWithoutAssignment(t *testing.T) {
	b := newBench(t, dual())
	if err := b.Up(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(b.StateDir, "interfaces.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := b.Refresh(t.Context()); err != nil || b.events("enclave.pf.unchecked") != 2 {
		t.Errorf("%v, %d alertes", err, b.events("enclave.pf.unchecked"))
	}
	b.pfOff["edge"] = true
	if err := b.Refresh(t.Context()); !errors.Is(err, ErrFailed) || b.at("ifconfig -j edge epair0b down") < 0 {
		t.Errorf("pf inactif : %v", err)
	}
}

// Configuration refusée alors qu'aucune n'a été valide : valeurs d'origine, une alerte par
// changement de cause.
func TestConfigRefused(t *testing.T) {
	b := newBench(t, dual())
	if err := os.WriteFile(b.Config, []byte(`{"version":1,"interfaces":[{"name":"vtnet0","blocks":{"block_bogon_networks":false}}],"autre":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := b.Up(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.pf["edge"], "<IF_BOGON_vtnet0> persist { 0.0.0.0/8 ") || b.events("network.config.refused") != 1 {
		t.Errorf("valeurs d'origine non appliquées, ou %d alertes :\n%s", b.events("network.config.refused"), b.pf["edge"])
	}
	for range 2 {
		if err := b.Refresh(t.Context()); err != nil || b.events("network.config.refused") != 1 {
			t.Errorf("%v, %d alertes", err, b.events("network.config.refused"))
		}
	}
	os.Remove(b.Config)
	if err := b.Refresh(t.Context()); err != nil || b.events("network.config.accepted") != 1 || b.events("enclave.pf.drift") != 0 {
		t.Errorf("retour : %v", err)
	}
	b = newBench(t, dual())
	if err := b.Up(t.Context()); err != nil || b.events("network.config.refused")+b.events("network.config.accepted") != 0 {
		t.Errorf("configuration absente : %v", err)
	}
}

// Fichier refusé, disparu ou illisible : la dernière configuration valide reste en
// vigueur, avec alerte, y compris après un redémarrage.
func TestLastConfigKept(t *testing.T) {
	const saved = `{"version":1,"interfaces":[{"name":"vtnet0","blocks":{"block_private_networks":true}}]}`
	synctest.Test(t, func(t *testing.T) {
		b := newBench(t, dual())
		write := func(s string) {
			t.Helper()
			if err := os.WriteFile(b.Config, []byte(s), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		kept := func(name string, alerts int) {
			t.Helper()
			if !strings.Contains(b.pf["edge"], "<IF_PRIVATE_vtnet0> persist { 10.0.0.0/8 ") || b.events("network.config.refused") != alerts {
				t.Errorf("%s : %d alertes\n%s", name, b.events("network.config.refused"), b.pf["edge"])
			}
		}
		if err := b.Up(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := b.Refresh(t.Context()); err != nil {
			t.Fatal(err)
		}
		write(saved)
		if err := b.Refresh(t.Context()); err != nil {
			t.Fatal(err)
		}
		kept("valide", 0)
		// Changement voulu : dit, sans alerte d'altération.
		if b.events("enclave.pf.updated") != 1 || b.events("enclave.pf.drift") != 0 {
			t.Errorf("changement pris pour une altération : %v", b.Audit.(*audit.Memory).Snapshot())
		}
		write("{")
		if err := b.Refresh(t.Context()); err != nil {
			t.Fatal(err)
		}
		kept("refusée", 1)
		os.Remove(b.Config)
		if err := b.Refresh(t.Context()); err != nil {
			t.Fatal(err)
		}
		kept("disparue", 2)
		if err := b.Down(t.Context()); err != nil {
			t.Fatal(err)
		}
		b.pf = map[string]string{}
		if err := b.Up(t.Context()); err != nil {
			t.Fatal(err)
		}
		kept("après redémarrage", 2)
		// Une altération reste une altération.
		b.pf["edge"] = strings.Replace(b.pf["edge"], " 127.0.0.0/8", "", 1)
		if err := b.Refresh(t.Context()); err != nil || b.events("enclave.pf.drift") != 1 {
			t.Errorf("altération : %v, %d alertes", err, b.events("enclave.pf.drift"))
		}
		if fi, err := os.Stat(filepath.Join(b.StateDir, LastConfig)); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("dernière configuration : %v", err)
		}
	})
}

// Ce que l'API lit : configuration en vigueur, cases déclarées, règles dans l'ordre.
func TestPublish(t *testing.T) {
	b := newBench(t, dual())
	if err := b.Up(t.Context()); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(filepath.Dir(b.StateFile), "network.json")
	n, err := enclavestate.LoadNetwork(path)
	if err != nil {
		t.Fatal(err)
	}
	if i, ok := n.Find("vtnet0"); !ok || i.Enclave != 2 {
		t.Errorf("vtnet0 : %+v", n.Interfaces)
	}
	if _, ok := n.Find("epair0a"); ok {
		t.Error("lien publié")
	}
	last, order := map[uint32]string{}, map[string]int{"": 0, "ether": 1, "nat": 2, "filter": 3}
	seen := map[string]bool{}
	for _, r := range n.Rules {
		if order[r.Section] == 0 || order[r.Section] < order[last[r.Enclave]] || r.Origin == "" || r.Reason == "" || r.Text == "" {
			t.Errorf("règle %+v", r)
		}
		last[r.Enclave] = r.Section
		seen[fmt.Sprint(r.Enclave, " ", r.Section)] = true
	}
	if !seen["1 ether"] || !seen["2 ether"] || !seen["2 nat"] || !seen["1 filter"] || !seen["2 filter"] {
		t.Errorf("sections : %v", seen)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o640 {
		t.Errorf("droits : %v", fi.Mode())
	}
	// Règles laissées par un démarrage précédent.
	b = newBench(t, dual())
	path = filepath.Join(filepath.Dir(b.StateFile), "network.json")
	if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o755), enclavestate.WriteNetwork(path, n)); err != nil {
		t.Fatal(err)
	}
	b.fail = func(c string) bool { return strings.Contains(c, "pfctl") }
	if err := b.Up(t.Context()); err == nil {
		t.Fatal("échec attendu")
	}
	if _, err := enclavestate.LoadNetwork(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("règles publiées sans Enclave : %v", err)
	}
}

func TestSameTable(t *testing.T) {
	want := netclass.Table{{Prefix: netip.MustParsePrefix("0.0.0.0/0")}, {Prefix: netip.MustParsePrefix("10.0.0.0/8"), Not: true},
		{Prefix: netip.MustParsePrefix("192.0.2.1/32")}, {Prefix: netip.MustParsePrefix("::1/128")}}
	for shown, ok := range map[string]bool{
		"   ::1\n   0.0.0.0/0\n  !10.0.0.0/8\n   192.0.2.1\n":             true,
		"   ::1\n   0.0.0.0/0\n   10.0.0.0/8\n   192.0.2.1\n":             false,
		"   ::1\n   0.0.0.0/0\n  !10.0.0.0/8\n":                           false,
		"   ::1\n   0.0.0.0/0\n  !10.0.0.0/8\n   192.0.2.1\n   1.1.1.1\n": false,
		"   ::1\n   0.0.0.0/0\n  !10.0.0.0/8\n   n'importe\n":             false,
		"": false,
	} {
		if sameTable(want, shown) != ok {
			t.Errorf("%q : attendu %v", shown, ok)
		}
	}
	if !sameTable(nil, "") {
		t.Error("table vide")
	}
}

func TestLockExcludes(t *testing.T) {
	b := newBench(t, nil)
	unlock, ok, err := b.Lock(true)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	if _, ok, err := b.Lock(false); ok || err != nil {
		t.Errorf("second verrou : %v %v", ok, err)
	}
	unlock()
	if u, ok, _ := b.Lock(false); !ok {
		t.Error("verrou non rendu")
	} else {
		u()
	}
}

func TestClip(t *testing.T) {
	if got := clip("é\né é", 4); got != "é " && got != "é é" {
		t.Errorf("%q", got)
	}
	if got := clip("ab\xffc", 10); got != "ab?c" {
		t.Errorf("%q", got)
	}
}
