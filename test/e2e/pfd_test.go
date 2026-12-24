// SPDX-License-Identifier: BSD-2-Clause

//go:build e2e && freebsd

// Test de bout en bout des règles automatiques (ADR-0034) : le générateur, le
// Manager, le vrai cloison-pfd et le vrai pf. En root, sur un FreeBSD de test
// (builder du banc, CI), jamais sur l'appliance :
//
//	E2E_HELPERS=/chemin/helpers (compilé) go test -tags e2e -count=1 -run TestPfd -v ./test/e2e
//
// Le module pf est chargé s'il ne l'est pas, sans activer le filtrage. Le test
// n'écrit que sous l'ancre cloison/enclaves/64999 et la vide à la fin.
//
// cloison-pfd ne sert que l'utilisateur de l'API : le test, en root, relance donc
// son propre binaire sous un compte sans privilège (TestPfdChild), qui joue l'API
// et obéit aux ordres reçus sur son entrée standard. Le parent contrôle pf entre
// deux ordres.
package e2e

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/audit"
	"github.com/Cloison-OS/cloisonos/internal/peerdns"
	"github.com/Cloison-OS/cloisonos/internal/pfd"
	"github.com/Cloison-OS/cloisonos/internal/tunnelapply"
	"github.com/Cloison-OS/cloisonos/internal/tunnelrules"
)

const (
	pfdUser = "nobody"
	pfdDir  = "/tmp/pfd-e2e"
	pu1     = "0b6f2c1e-4d3a-4f5b-9c2d-1e0f3a4b5c6d" // site, UDP, IPv4, pair nommé
	pu2     = "7a1d9e3f-2b4c-4d6e-8f0a-1b2c3d4e5f60" // nomade ANY, UDP
	pu3     = "c3e5a7b9-1d2f-4a6b-8c0d-2e4f6a8b0c1d" // nomade ANY, TCP, Port Forward 443
	pu4     = "f1e2d3c4-b5a6-4978-8a9b-0c1d2e3f4a5b" // site, TCP, IPv6, pair nommé
)

// Enclave et Perimeter de test : identifiants hors de toute plage réelle du banc.
var pfdEnclave = tunnelrules.Enclave{ID: 64999, UUID: "5d0c7a1e-9b2f-4c3d-8e4a-6f1b2c3d4e5f", Name: "e2e", DefaultPerimeter: 64998}

const (
	pfdTun   = "cloison/enclaves/64999/tunnels/"
	pfdProbe = "cloison/enclaves/64999/perimeters/64998/probes/"
)

func pfdTunnels() []tunnelrules.Tunnel {
	l4, l6 := netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("2001:db8::1")
	return []tunnelrules.Tunnel{
		{ID: 41, UUID: pu1, Name: "Paris ↔ Lyon", Role: tunnelrules.SiteToSite, Transport: tunnelrules.UDP, Local: l4,
			Remote: []string{"192.0.2.0/28", "pair.example.net"}},
		{ID: 42, UUID: pu2, Name: "nomades", Role: tunnelrules.Nomad, Transport: tunnelrules.UDP, Local: l4, Remote: []string{"*"}},
		{ID: 43, UUID: pu3, Name: "nomades-tcp", Role: tunnelrules.Nomad, Transport: tunnelrules.TCP, Local: l4,
			Remote: []string{"*"}, PortForward: 443},
		{ID: 44, UUID: pu4, Name: "Scaleway PAR", Role: tunnelrules.SiteToSite, Transport: tunnelrules.TCP, Local: l6,
			Remote: []string{"2001:db8:0:1::/64", "pair.example.net"}},
	}
}

// staticDNS : résolveur injecté, aucune requête réseau.
type staticDNS struct {
	mu     sync.Mutex
	v4, v6 string
}

func (d *staticDNS) Lookup(_ context.Context, name string, v6 bool) (peerdns.Answer, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if name != "pair.example.net" {
		return peerdns.Answer{}, peerdns.ErrNotFound
	}
	a := d.v4
	if v6 {
		a = d.v6
	}
	return peerdns.Answer{Addrs: []netip.Addr{netip.MustParseAddr(a)}, TTL: time.Minute}, nil
}

// TestPfdChild joue l'API sous un compte sans privilège ; il n'agit que lancé par
// TestPfd.
func TestPfdChild(t *testing.T) {
	sock := os.Getenv("E2E_PFD_CHILD_SOCK")
	if sock == "" {
		t.Skip("lancé par TestPfd seulement")
	}
	ctx := context.Background()
	now := time.Now()
	dns := &staticDNS{v4: "203.0.113.10", v6: "2001:db8:ffff::10"}
	client := &pfd.Client{Socket: sock, Timeout: 30 * time.Second}
	log := &audit.Memory{}
	m := &tunnelapply.Manager{Enclave: pfdEnclave, PF: client, DNS: dns, Audit: log, Now: func() time.Time { return now }}
	in := bufio.NewScanner(os.Stdin)
	for in.Scan() {
		var err error
		switch in.Text() {
		case "apply":
			err = m.Apply(ctx, pfdTunnels())
		case "apply-again":
			before := len(log.Snapshot())
			if err = m.Apply(ctx, pfdTunnels()); err == nil && len(log.Snapshot()) != before {
				err = errors.New("un Apply sans changement a touché à pf")
			}
		case "refresh":
			dns.mu.Lock()
			dns.v4, dns.v6 = "203.0.113.99", "2001:db8:ffff::20"
			dns.mu.Unlock()
			now = now.Add(time.Hour)
			m.Refresh(ctx)
		case "expire":
			m.ExpireOverload(ctx)
			for _, e := range log.Snapshot() {
				if strings.Contains(e, "expire_failed") {
					err = errors.New(e)
				}
			}
		case "bad":
			// L'API compromise : ce que le générateur n'écrit pas est refusé.
			var pe *pfd.Error
			for anchor, text := range map[string]string{
				pfdTun + "41":                   "pass in quick all\n",
				pfdTun + "42":                   "pass in quick inet proto esp from any to 198.51.100.1 keep state\n",
				pfdProbe + "41":                 "pass out quick all\n",
				"cloison/enclaves/64999":        "pass in quick inet proto icmp from any to 203.0.113.254 icmp-type echoreq keep state max-pkt-rate 100/1\n",
				"cloison/e2e/tunnel/" + pu1:     "pass in quick inet proto esp from any to 198.51.100.1 keep state (source-track rule, max-src-states 32) max-pkt-rate 1000/1\n",
				"cloison/enclaves/2/tunnels/01": "pass in quick inet proto icmp from any to 203.0.113.254 icmp-type echoreq keep state max-pkt-rate 100/1\n",
			} {
				if e := client.Load(ctx, anchor, text); !errors.As(e, &pe) || !pe.Refused {
					err = fmt.Errorf("%s : %q non refusé (%v)", anchor, text, e)
				}
			}
			if e := client.Flush(ctx, pfdTun+"*"); !errors.As(e, &pe) || !pe.Refused {
				err = fmt.Errorf("vidage par motif non refusé (%v)", e)
			}
		case "limit":
			err = client.LimitAnchors(ctx, 1024)
		case "remove":
			err = m.Apply(ctx, nil)
		default:
			err = errors.New("ordre inconnu")
		}
		if err != nil {
			fmt.Printf("ERR %v\n", err)
		} else {
			fmt.Println("OK")
		}
	}
}

func TestPfd(t *testing.T) {
	helpers := os.Getenv("E2E_HELPERS")
	if os.Geteuid() != 0 || helpers == "" {
		t.Skip("à lancer en root avec E2E_HELPERS")
	}
	pfctl := func(args ...string) string {
		out, _ := exec.Command("/sbin/pfctl", args...).Output()
		return string(out)
	}
	lines := func(s string) int { return strings.Count(s, "\n") }
	table := func(anchor, name string) string {
		return strings.Join(strings.Fields(pfctl("-a", anchor, "-t", name, "-T", "show")), " ")
	}
	limit := func() string {
		for _, l := range strings.Split(pfctl("-sm"), "\n") {
			if f := strings.Fields(l); len(f) == 4 && f[0] == "anchors" {
				return f[3]
			}
		}
		return ""
	}
	t1, t2, t3, t4 := pfdTun+"41", pfdTun+"42", pfdTun+"43", pfdTun+"44"
	anchors := []string{t1, t2, t3, t4}
	for _, id := range []string{"41", "42", "43", "44"} {
		anchors = append(anchors, pfdProbe+id)
	}

	run(t, "", "kldload", "-n", "pf")
	limit0 := limit()
	_ = os.RemoveAll(pfdDir)
	if err := os.Mkdir(pfdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(pfdDir, "pfd.sock")
	helper := exec.Command(filepath.Join(helpers, "cloison_pfd/cloison-pfd"), "-u", pfdUser, "-s", sock)
	helper.Stderr = os.Stderr
	if err := helper.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = helper.Process.Kill()
		_, _ = helper.Process.Wait()
		for _, a := range anchors {
			for _, w := range []string{"rules", "nat", "Tables"} {
				_ = exec.Command("/sbin/pfctl", "-q", "-a", a, "-F", w).Run()
			}
		}
		if limit0 != "" {
			c := exec.Command("/sbin/pfctl", "-m", "-O", "-f", "-")
			c.Stdin = strings.NewReader("set limit anchors " + limit0 + "\n")
			_ = c.Run()
		}
		_ = os.RemoveAll(pfdDir)
	})
	for i := 0; ; i++ {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		if i == 50 {
			t.Fatal("socket de cloison-pfd absent")
		}
		time.Sleep(100 * time.Millisecond)
	}

	// L'enfant : ce binaire de test, copié là où le compte sans privilège peut le lire.
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	bin, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	childBin := filepath.Join(pfdDir, "api.test")
	if err := os.WriteFile(childBin, bin, 0o755); err != nil {
		t.Fatal(err)
	}
	u, err := user.Lookup(pfdUser)
	if err != nil {
		t.Fatal(err)
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	child := exec.Command(childBin, "-test.run", "^TestPfdChild$")
	child.Dir = pfdDir
	child.Env = []string{"E2E_PFD_CHILD_SOCK=" + sock}
	child.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
	child.Stderr = os.Stderr
	orders, _ := child.StdinPipe()
	answers, _ := child.StdoutPipe()
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { orders.Close(); _ = child.Wait() })
	reader := bufio.NewReader(answers)
	order := func(o string) {
		t.Helper()
		if _, err := io.WriteString(orders, o+"\n"); err != nil {
			t.Fatalf("%s : %v", o, err)
		}
		line, err := reader.ReadString('\n')
		if err != nil || strings.TrimSpace(line) != "OK" {
			t.Fatalf("%s : %q %v", o, strings.TrimSpace(line), err)
		}
	}
	check := func(what, got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("%s : %q, attendu %q", what, got, want)
		}
	}
	count := func(what string, got, want int) {
		t.Helper()
		if got != want {
			t.Errorf("%s : %d, attendu %d", what, got, want)
		}
	}

	// Déclaration : quatre tunnels, huit ancres.
	order("apply")
	count("site UDP : règles", lines(pfctl("-a", t1, "-sr")), 6)
	check("site UDP : alias", table(t1, "tun_paris_lyon"), "192.0.2.0/28 203.0.113.10")
	count("nomade UDP : règles", lines(pfctl("-a", t2, "-sr")), 3)
	count("nomade TCP : règles", lines(pfctl("-a", t3, "-sr")), 2)
	count("nomade TCP : redirection", lines(pfctl("-a", t3, "-sn")), 1)
	check("nomade TCP : table overload", strings.TrimSpace(pfctl("-a", t3, "-sT")), "ovl_nomades_tcp")
	count("site TCP IPv6 : règles", lines(pfctl("-a", t4, "-sr")), 2)
	check("site TCP IPv6 : alias", table(t4, "tun_scaleway_par"), "2001:db8:0:1::/64 2001:db8:ffff::10")
	for _, id := range []string{"41", "42", "43", "44"} {
		count("sonde "+id, lines(pfctl("-a", pfdProbe+id, "-sr")), 1)
	}
	order("apply-again")

	// Durée de vie échue, adresses changées : alias remplacés, règles intactes.
	order("refresh")
	check("site UDP : alias mis à jour", table(t1, "tun_paris_lyon"), "192.0.2.0/28 203.0.113.99")
	check("site TCP IPv6 : alias mis à jour", table(t4, "tun_scaleway_par"), "2001:db8:0:1::/64 2001:db8:ffff::20")
	count("site UDP : règles après mise à jour", lines(pfctl("-a", t1, "-sr")), 6)
	order("apply-again")

	order("expire")
	order("bad")
	count("site UDP : règles après les refus", lines(pfctl("-a", t1, "-sr")), 6)
	count("nomade UDP : règles après les refus", lines(pfctl("-a", t2, "-sr")), 3)

	order("limit")
	check("limite des ancres", limit(), "1024")

	// Suppression : tout est vidé.
	order("remove")
	for _, a := range anchors {
		count("vidage de "+a, lines(pfctl("-a", a, "-sr"))+lines(pfctl("-a", a, "-sn"))+lines(pfctl("-a", a, "-sT")), 0)
	}
}
