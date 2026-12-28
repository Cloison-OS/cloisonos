// SPDX-License-Identifier: BSD-2-Clause

package enclavectl

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/Cloison-OS/cloisonos/internal/cinit"
	"github.com/Cloison-OS/cloisonos/internal/cinit/ifsel"
	"github.com/Cloison-OS/cloisonos/internal/mgmtnet"
)

var (
	vtnet0 = ifsel.Interface{Name: "vtnet0", Driver: "vtnet", MAC: "52:54:00:00:00:01"}
	vtnet1 = ifsel.Interface{Name: "vtnet1", Driver: "vtnet", Unit: 1, MAC: "52:54:00:00:00:02"}
	both   = []ifsel.Interface{vtnet0, vtnet1}
)

func prefixes(s ...string) []netip.Prefix {
	out := []netip.Prefix{}
	for _, p := range s {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}

func assign(i ifsel.Interface, encl string) ifsel.Assignment {
	return ifsel.Assignment{Interface: i, Enclave: encl, Selector: ifsel.Selector{Kind: ifsel.ByName, Name: i.Name}}
}

// dual : edge en IPv4 et IPv6 statiques, mgmt en DHCP.
func dual() *cinit.AssignmentFile {
	return &cinit.AssignmentFile{Version: 1, Mode: ifsel.ModeDual,
		Interfaces: []ifsel.Assignment{assign(vtnet0, "edge"), assign(vtnet1, "mgmt")},
		Enclaves: []cinit.EnclaveRoute{
			{Name: "system", DefaultRoute: cinit.RouteNone},
			{Name: "mgmt", DefaultRoute: cinit.RouteGateway, Interface: "vtnet1", DHCP4: true},
			{Name: "edge", DefaultRoute: cinit.RouteGateway, Interface: "vtnet0", Gateway4: "203.0.113.1", Gateway6: "fe80::1%vtnet0"},
		},
		Network: []cinit.InterfaceNetwork{
			{Name: "vtnet0", Addresses: prefixes("203.0.113.10/24", "2001:db8::10/64"),
				Routes: []cinit.Route{{To: netip.MustParsePrefix("198.51.100.7/24"), Via: netip.MustParseAddr("203.0.113.9")}}},
			{Name: "vtnet1", DHCP4: true, Addresses: prefixes()},
		}}
}

// single : une interface, à mgmt, en IPv4 et ULA statiques.
func single() *cinit.AssignmentFile {
	return &cinit.AssignmentFile{Version: 1, Mode: ifsel.ModeSingle,
		Interfaces: []ifsel.Assignment{assign(vtnet0, "mgmt")},
		Enclaves: []cinit.EnclaveRoute{
			{Name: "mgmt", DefaultRoute: cinit.RouteGateway, Interface: "vtnet0", Gateway4: "10.0.3.2"},
			{Name: "edge", DefaultRoute: cinit.RouteNone},
		},
		Network: []cinit.InterfaceNetwork{{Name: "vtnet0", Addresses: prefixes("10.0.3.20/24", "fd00::20/64")}}}
}

func mustPlan(t *testing.T, af *cinit.AssignmentFile, present []ifsel.Interface) *plan {
	t.Helper()
	p, err := newPlan(af, present)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPlanRefuses(t *testing.T) {
	for name, c := range map[string]struct {
		alter   func(*cinit.AssignmentFile)
		present []ifsel.Interface
		want    string
	}{
		"sélection refusée":      {func(af *cinit.AssignmentFile) { af.Mode, af.Refused = cinit.ModeRefused, "ambiguous" }, both, "ambiguous"},
		"interface absente":      {func(*cinit.AssignmentFile) {}, both[:1], "vtnet1"},
		"adresse publique, mgmt": {func(af *cinit.AssignmentFile) { af.Network[1].Addresses = prefixes("203.0.113.5/24") }, both, "hors des plages"},
		"adresse du lien":        {func(af *cinit.AssignmentFile) { af.Network[0].Addresses = prefixes("192.0.0.6/24") }, both, "conflit"},
		"passerelle illisible":   {func(af *cinit.AssignmentFile) { af.Enclaves[2].Gateway4 = "x" }, both, "passerelle"},
		"zone d'une autre":       {func(af *cinit.AssignmentFile) { af.Enclaves[2].Gateway6 = "fe80::1%vtnet1" }, both, "passerelle"},
		"attribution antérieure": {func(af *cinit.AssignmentFile) { af.Network = nil }, both, "version antérieure"},
		"autre carte, par sa MAC": {func(af *cinit.AssignmentFile) {
			af.Interfaces[1].Selector.Kind = ifsel.ByMAC
			af.Interfaces[1].MAC = "52:54:00:00:00:09"
		}, both, "MAC"},
	} {
		af := dual()
		c.alter(af)
		if _, err := newPlan(af, c.present); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s : %v", name, err)
		}
	}
}

func TestPlanNotes(t *testing.T) {
	af := dual()
	af.Interfaces[1].MAC = "52:54:00:00:00:09" // carte changée, désignée par son nom : signalé
	third := ifsel.Interface{Name: "vtnet2", MAC: "52:54:00:00:00:03"}
	af.Interfaces = append(af.Interfaces, assign(third, "agences"))
	p := mustPlan(t, af, append(slices.Clone(both), third))
	if len(p.Notes) != 2 || p.Notes[0][0] != "enclave.interface.changed" || p.Notes[1][0] != "enclave.interface.unused" {
		t.Errorf("constats : %v", p.Notes)
	}
	if len(p.Mgmt.Ports) != 1 || len(p.Edge.Ports) != 1 {
		t.Errorf("plan : %+v", p)
	}
}

// Attribution d'une version antérieure en DHCP : l'adressage se déduit des routes.
func TestPlanOldAssignmentDHCP(t *testing.T) {
	af := dual()
	af.Network = nil
	af.Enclaves[2] = cinit.EnclaveRoute{Name: "edge", DefaultRoute: cinit.RouteGateway, Interface: "vtnet0", DHCP4: true}
	p := mustPlan(t, af, both)
	if !p.Edge.dhcp() || !p.Mgmt.dhcp() {
		t.Errorf("DHCP perdu : %+v", p)
	}
}

func TestPlanNoInterface(t *testing.T) {
	p := mustPlan(t, &cinit.AssignmentFile{Version: 1, Mode: ifsel.ModeNone, Network: []cinit.InterfaceNetwork{}}, nil)
	for _, e := range p.enclaves() {
		if r := p.pfRules(e); strings.Contains(r, "pass") || !strings.Contains(r, "\nether block out\nblock drop all\n") {
			t.Errorf("%s sans interface :\n%s", e.Name, r)
		}
		if len(p.routes(e)) != 0 {
			t.Errorf("%s : routes %v", e.Name, p.routes(e))
		}
	}
}

func TestSysctls(t *testing.T) {
	p := mustPlan(t, dual(), both)
	if s := p.Edge.sysctls(); !slices.Contains(s, "net.inet.ip.forwarding=1") || !slices.Contains(s, "net.inet6.ip6.forwarding=1") {
		t.Errorf("edge : %v", s)
	}
	if s := p.Mgmt.sysctls(); !slices.Contains(s, "net.inet.ip.forwarding=0") || !slices.Contains(s, "net.inet6.ip6.forwarding=0") || !slices.Contains(s, "net.inet.tcp.blackhole=2") {
		t.Errorf("mgmt : %v", s)
	}
}

func TestRoutes(t *testing.T) {
	str := func(rs []route) string {
		var b strings.Builder
		for _, r := range rs {
			fmt.Fprintf(&b, "%s>%s ", r.to, r.via)
		}
		return b.String()
	}
	p := mustPlan(t, dual(), both)
	if got, want := str(p.routes(&p.Mgmt)), "80.67.169.12/32>192.0.0.1 80.67.169.40/32>192.0.0.1 45.13.156.0/29>192.0.0.1 "+
		"2001:910:800::12/128>fd6b:3e91:c4d7::1 2001:910:800::40/128>fd6b:3e91:c4d7::1 2a00:6420:ffff:ffff::/125>fd6b:3e91:c4d7::1 "; got != want {
		t.Errorf("mgmt : %s", got)
	}
	if got, want := str(p.routes(&p.Edge)), "198.51.100.0/24>203.0.113.9 default>203.0.113.1 default>fe80::1%vtnet0 "; got != want {
		t.Errorf("edge : %s", got)
	}
	// Une seule interface : aucune route par le lien, tout par la passerelle de mgmt.
	p = mustPlan(t, single(), both)
	if got := str(p.routes(&p.Mgmt)); got != "default>10.0.3.2 " {
		t.Errorf("mono-interface : %s", got)
	}
	// edge en IPv4 seule : aucune route IPv6 par le lien, où elle se perdrait.
	af := dual()
	af.Network[0].Addresses, af.Enclaves[2].Gateway6 = prefixes("203.0.113.10/24"), ""
	p = mustPlan(t, af, both)
	if got := str(p.routes(&p.Mgmt)); strings.Contains(got, "2001:") {
		t.Errorf("edge sans IPv6 : %s", got)
	}
}

func lines(s string) []string { return strings.Split(strings.TrimSpace(s), "\n") }

func TestPFDual(t *testing.T) {
	p := mustPlan(t, dual(), both)
	want := `# Écrit par cloison-enclave pour l'Enclave mgmt : ne pas modifier.
set block-policy drop
set state-policy if-bound
set skip on lo0
ether pass out quick proto 0x0806
ether pass out quick on vtnet1 proto 0x0800 to ff:ff:ff:ff:ff:ff l3 from any to 255.255.255.255
ether pass out quick tagged ENCLAVE
ether block out
block drop all
pass out quick on vtnet1 inet proto udp from any port 68 to any port 67 tag ENCLAVE
pass in quick on vtnet1 inet proto udp from any port 67 to any port 68 tag ENCLAVE
pass in on vtnet1 inet proto tcp from { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 } to (vtnet1) port 443 flags S/SA tag ENCLAVE
pass quick on epair0a inet6 proto ipv6-icmp icmp6-type { neighbrsol, neighbradv } no state tag ENCLAVE
pass out on epair0a inet proto tcp from 192.0.0.2 to { 80.67.169.12/32, 80.67.169.40/32 } port 853 user 59 tag ENCLAVE
pass out on epair0a inet proto tcp from 192.0.0.2 to { 45.13.156.0/29 } port 4460 user 123 tag ENCLAVE
pass out on epair0a inet proto udp from 192.0.0.2 to { 45.13.156.0/29 } port 123 user 123 tag ENCLAVE
pass out on epair0a inet6 proto tcp from fd6b:3e91:c4d7::2 to { 2001:910:800::12/128, 2001:910:800::40/128 } port 853 user 59 tag ENCLAVE
pass out on epair0a inet6 proto tcp from fd6b:3e91:c4d7::2 to { 2a00:6420:ffff:ffff::/125 } port 4460 user 123 tag ENCLAVE
pass out on epair0a inet6 proto udp from fd6b:3e91:c4d7::2 to { 2a00:6420:ffff:ffff::/125 } port 123 user 123 tag ENCLAVE
`
	if got := p.pfRules(&p.Mgmt); got != want {
		t.Errorf("mgmt :\n%s", got)
	}
	edge := p.pfRules(&p.Edge)
	// Toute règle qui laisse passer marque, sans quoi rien ne sort ; edge, en statique, ne
	// diffuse pas ; Ethernet avant la traduction, ordre imposé par pfctl.
	if strings.Contains(edge, "255.255.255.255") || !strings.Contains(edge, "\nether block out\nnat on ") {
		t.Errorf("edge : filtrage Ethernet :\n%s", edge)
	}
	for _, l := range lines(edge) {
		if strings.HasPrefix(l, "pass") && !strings.HasSuffix(l, " tag "+pfTag) {
			t.Errorf("edge : règle sans marque : %s", l)
		}
	}
	for _, l := range lines(edge) {
		// Aucun flux ne part vers mgmt, et rien n'entre par le WAN hors voisinage IPv6.
		if strings.HasPrefix(l, "pass out on epair0b") || strings.HasPrefix(l, "pass in on vtnet0") {
			t.Errorf("edge : flux interdit : %s", l)
		}
		if strings.HasPrefix(l, "pass") && !strings.Contains(l, "icmp6-type") && !strings.Contains(l, " to { ") {
			t.Errorf("edge : règle sans destination : %s", l)
		}
	}
	for _, l := range []string{
		"nat on vtnet0 inet from 192.0.0.2 to any -> (vtnet0)",
		"nat on vtnet0 inet6 from fd6b:3e91:c4d7::2 to any -> (vtnet0)",
		"pass in on epair0b inet proto tcp from 192.0.0.2 to { 80.67.169.12/32, 80.67.169.40/32 } port 853 tag ENCLAVE",
		"pass out on vtnet0 inet proto udp from (vtnet0) to { 45.13.156.0/29 } port 123 tag ENCLAVE",
	} {
		if !slices.Contains(lines(edge), l) {
			t.Errorf("edge : règle absente : %s\n%s", l, edge)
		}
	}
}

// Une seule interface : mêmes destinations, mêmes ports, par l'interface de mgmt, et
// rien par le lien ni dans edge.
func TestPFSingle(t *testing.T) {
	p := mustPlan(t, single(), both)
	if r := p.pfRules(&p.Edge); strings.Contains(r, "pass") || strings.Contains(r, "nat") {
		t.Errorf("edge sans interface :\n%s", r)
	}
	r := p.pfRules(&p.Mgmt)
	if strings.Contains(r, "epair") {
		t.Errorf("flux par le lien :\n%s", r)
	}
	var out []string
	for _, l := range lines(r) {
		if strings.HasPrefix(l, "pass out") {
			out = append(out, l)
		}
	}
	d := mustPlan(t, dual(), both)
	var link []string
	for _, l := range lines(d.pfRules(&d.Mgmt)) {
		if strings.HasPrefix(l, "pass out on epair0a") {
			l = strings.NewReplacer("epair0a", "vtnet0", linkMgmt4.Addr().String(), "(vtnet0)", linkMgmt6.Addr().String(), "(vtnet0)").Replace(l)
			link = append(link, l)
		}
	}
	if !slices.Equal(out, link) {
		t.Errorf("sorties mono-interface différentes de celles du lien :\n%s\n--\n%s", strings.Join(out, "\n"), strings.Join(link, "\n"))
	}
}

// Les motifs sh du contrôle des baux et mgmtnet disent la même chose.
func TestLeasePatterns(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh absent")
	}
	var ips []string
	for _, a := range []string{"9.255.255.255", "10.0.0.1", "10.255.0.1", "11.0.0.1", "100.63.0.1", "100.64.0.1", "100.99.1.1",
		"100.127.255.254", "100.128.0.1", "172.15.0.1", "172.16.0.1", "172.31.9.9", "172.32.0.1", "192.167.1.1", "192.168.0.1", "192.169.0.1",
		"203.0.113.5", "1.10.0.1", "169.254.1.1", "192.0.0.2", "127.0.0.1"} {
		ips = append(ips, a)
	}
	script := "for a in " + strings.Join(ips, " ") + "; do case \"$a\" in " + strings.Join(mgmtPatterns(), "|") + ") echo true;; *) echo false;; esac; done"
	out, err := exec.Command(sh, "-c", script).Output()
	if err != nil {
		t.Fatal(err)
	}
	for i, got := range strings.Fields(string(out)) {
		if want := mgmtnet.Allowed(netip.MustParseAddr(ips[i])); got != fmt.Sprint(want) {
			t.Errorf("%s : motif %s, mgmtnet %v", ips[i], got, want)
		}
	}
}

func TestDhclientScript(t *testing.T) {
	notes := t.TempDir()
	run := func(script, reason, ip string) (string, error) {
		// Le script de la base est remplacé par l'affichage de ce qu'il recevrait.
		script = strings.Replace(script, ". /sbin/dhclient-script", `echo "suite ip=$new_ip_address gw=$new_routers dns=$new_domain_name_servers"`, 1)
		cmd := exec.Command("sh", "-c", strings.ReplaceAll(script, refusedDir, notes))
		cmd.Env = []string{"reason=" + reason, "new_ip_address=" + ip, "new_routers=10.0.0.1", "new_domain_name_servers=10.0.0.9"}
		b, err := cmd.Output()
		return strings.TrimSpace(string(b)), err
	}
	mgmt := &enclave{Name: "mgmt", GatewayPort: "vtnet1"}
	if out, err := run(dhclientScript(mgmt, "vtnet1"), "BOUND", "10.0.0.5"); err != nil || out != "suite ip=10.0.0.5 gw=10.0.0.1 dns=" {
		t.Errorf("bail admis : %q %v", out, err)
	}
	for _, ip := range []string{"203.0.113.5", "192.0.0.3", ""} {
		if out, err := run(dhclientScript(mgmt, "vtnet1"), "BOUND", ip); err == nil || strings.Contains(out, "suite") {
			t.Errorf("bail %q admis dans mgmt : %q", ip, out)
		}
		if b, _ := os.ReadFile(notes + "/refused.vtnet1"); ip != "" && refusedList(string(b)) != "bail "+ip {
			t.Errorf("bail %s : noté %q", ip, b)
		}
	}
	if out, err := run(dhclientScript(mgmt, "vtnet1"), "PREINIT", ""); err != nil || !strings.Contains(out, "suite") {
		t.Errorf("PREINIT : %q %v", out, err)
	}
	edge := &enclave{Name: "edge", Gateway4: "203.0.113.1", GatewayPort: "vtnet0"}
	if out, err := run(dhclientScript(edge, "vtnet0"), "BOUND", "203.0.113.5"); err != nil || out != "suite ip=203.0.113.5 gw= dns=" {
		t.Errorf("passerelle statique : %q %v", out, err)
	}
	if _, err := run(dhclientScript(edge, "vtnet0"), "RENEW", "192.0.0.1"); err == nil {
		t.Error("adresse du lien admise dans edge")
	}
}

// D'un bail, seule la route par défaut est gardée, avec le chemin de sa passerelle.
func TestDhclientRoutes(t *testing.T) {
	const gw = "gw=10.0.0.1 cl="
	notes := t.TempDir()
	for _, c := range []struct{ name, routes, want, refused string }{
		{"sans option 121", "", "gw=10.0.0.9 cl=", ""},
		{"route par défaut", "0 10 0 0 1", gw, ""},
		{"destination détournée", "0 10 0 0 1 32 80 67 169 12 10 0 0 66", gw, "80.67.169.12/32 par 10.0.0.66"},
		{"détournée d'abord", "32 80 67 169 12 10 0 0 66 0 10 0 0 1", gw, "80.67.169.12/32 par 10.0.0.66"},
		{"deux moitiés", "1 0 10 0 0 66 1 128 10 0 0 66", "gw= cl=", "0.0.0.0/1 par 10.0.0.66, 128.0.0.0/1 par 10.0.0.66"},
		{"préfixes courts", "8 9 10 0 0 66 12 172 16 10 0 0 66 24 192 168 7 10 0 0 66 0 10 0 0 1", gw,
			"9.0.0.0/8 par 10.0.0.66, 172.16.0.0/12 par 10.0.0.66, 192.168.7.0/24 par 10.0.0.66"},
		{"passerelle hors du préfixe", "32 10 0 0 1 0 0 0 0 0 10 0 0 1", "gw=10.0.0.1 cl=32 10 0 0 1 0 0 0 0 0 10 0 0 1", ""},
		{"passerelle, ordre inverse", "0 10 0 0 1 32 10 0 0 1 0 0 0 0", "gw=10.0.0.1 cl=32 10 0 0 1 0 0 0 0 0 10 0 0 1", ""},
		{"autre voisin direct", "32 10 0 0 7 0 0 0 0 0 10 0 0 1", gw, "10.0.0.7/32 par 0.0.0.0"},
		{"deux routes par défaut", "0 10 0 0 1 0 10 0 0 66", gw, "0.0.0.0/0 par 10.0.0.66"},
		{"par défaut sans passerelle", "0 0 0 0 0", "gw= cl=", "0.0.0.0/0 par 0.0.0.0"},
		{"tronquée", "0 10 0 0 1 32 80 67 169 12 10", gw, ""},
		{"très tronquée", "32 80 67 169 12", "gw= cl=", ""},
		{"longueur fausse", "33 1 2 3 4 5 6 7 8 9", "gw= cl=", ""},
	} {
		e := &enclave{Name: "edge", GatewayPort: "vtnet0"}
		script := strings.Replace(dhclientScript(e, "vtnet0"), ". /sbin/dhclient-script", `echo "gw=$new_routers cl=$new_classless_routes"`, 1)
		cmd := exec.Command("sh", "-c", strings.ReplaceAll(script, refusedDir, notes))
		cmd.Env = []string{"reason=BOUND", "new_ip_address=10.0.0.5", "new_routers=10.0.0.9", "new_classless_routes=" + c.routes}
		out, err := cmd.CombinedOutput()
		if got := strings.TrimSpace(string(out)); err != nil || got != c.want {
			t.Errorf("%s : %q %v, attendu %q", c.name, got, err, c.want)
		}
		var want []string
		for _, r := range strings.Split(c.refused, ", ") {
			if r != "" {
				want = append(want, "route "+r)
			}
		}
		b, err := os.ReadFile(notes + "/refused.vtnet0")
		if got := refusedList(string(b)); err != nil || got != strings.Join(want, ", ") {
			t.Errorf("%s : noté %q %v, attendu %q", c.name, got, err, want)
		}
	}
	conf := dhclientConf("vtnet0")
	for _, l := range []string{"\tignore interface-mtu;\n", "\tsend host-name \"\";\n"} {
		if !strings.Contains(conf, l) {
			t.Errorf("dhclient.conf sans %q", l)
		}
	}
}

// Une note vient de la jail : seules les lignes attendues passent, en nombre borné.
func TestRefusedNote(t *testing.T) {
	note := "route 80.67.169.12/32 par 10.0.0.66\nroute x\" level=info/32 par 1.2.3.4\nevent=faux\nbail 203.0.113.5\n"
	if got := refusedList(note); got != "route 80.67.169.12/32 par 10.0.0.66, bail 203.0.113.5" {
		t.Errorf("note : %q", got)
	}
	if got := refusedList(strings.Repeat("bail 203.0.113.5\n", 50)); strings.Count(got, "bail") != maxRefusedLines {
		t.Errorf("note non bornée : %q", got)
	}
}

func TestParseProbe(t *testing.T) {
	raw := `[{"name":"vtnet1","mac":"52:54:00:00:00:02","up":true,"addrs":["10.0.3.15/24","10.0.3.15/24","n'importe quoi"]},
		{"name":"epair0a","mac":"zz","up":true,"addrs":["192.0.0.2/29"]},{"name":"vtnet0","mac":"","up":true,"addrs":["1.2.3.4/8"]}]`
	got, _, err := parseProbe([]byte(raw), []string{"epair0a", "vtnet1"}, "epair0a")
	if err != nil {
		t.Fatal(err)
	}
	// L'interface qu'aucune attribution ne donne à cette Enclave est écartée.
	if len(got) != 2 || !got[0].EnclaveLink || got[0].MAC != "" || got[1].EnclaveLink || len(got[1].Addresses) != 1 {
		t.Errorf("relevé : %+v", got)
	}
	if _, _, err := parseProbe([]byte(raw), []string{"epair0a", "vtnet9"}, "epair0a"); err == nil {
		t.Error("interface absente acceptée")
	}
	for _, bad := range []string{"", "{}", strings.Repeat(" ", maxProbe+1)} {
		if _, _, err := parseProbe([]byte(bad), nil, ""); err == nil {
			t.Errorf("relevé invalide accepté (%d octets)", len(bad))
		}
	}
	many := `[{"name":"vtnet1","addrs":[`
	for i := range 200 {
		many += fmt.Sprintf(`"10.0.%d.1/24",`, i)
	}
	if got, _, err := parseProbe([]byte(strings.TrimSuffix(many, ",")+"]}]"), []string{"vtnet1"}, ""); err != nil || len(got[0].Addresses) != maxProbeAddresses {
		t.Errorf("adresses non bornées : %v", err)
	}
}
