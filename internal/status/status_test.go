// SPDX-License-Identifier: BSD-2-Clause

package status

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/enclavestate"
)

func TestParseOSRelease(t *testing.T) {
	m := ParseOSRelease(strings.NewReader("# commentaire\nNAME=\"CloisonOS\"\nVERSION_ID=0.1\nVARIANT='Flex'\nbad line\n"))
	if m["NAME"] != "CloisonOS" || m["VERSION_ID"] != "0.1" || m["VARIANT"] != "Flex" || len(m) != 3 {
		t.Fatalf("%v", m)
	}
}

func TestDNSQuery(t *testing.T) {
	q, err := dnsQuery(0xabcd, flagRD, "fdn.fr")
	if err != nil {
		t.Fatal(err)
	}
	want := "\xab\xcd\x01\x00\x00\x01\x00\x00\x00\x00\x00\x01\x03fdn\x02fr\x00\x00\x01\x00\x01" +
		"\x00\x00\x29\x04\xd0\x00\x00\x80\x00\x00\x00"
	if string(q) != want {
		t.Fatalf("%q", q)
	}
	for _, bad := range []string{"", "a..b", strings.Repeat("x", 64) + ".fr"} {
		if _, err := dnsQuery(1, flagRD, bad); err == nil {
			t.Errorf("%q accepté", bad)
		}
	}
}

func TestDNSVerdict(t *testing.T) {
	hdr := func(id, flags uint16) []byte {
		return []byte{byte(id >> 8), byte(id), byte(flags >> 8), byte(flags), 0, 1, 0, 0, 0, 0, 0, 0}
	}
	for name, c := range map[string]struct {
		resp []byte
		want string
	}{
		"authentifiée": {hdr(7, 0x81a0), "validated"},
		"non validée":  {hdr(7, 0x8180), "unvalidated"},
		"NXDOMAIN AD":  {hdr(7, 0x81a3), "validated"},
		"SERVFAIL":     {hdr(7, 0x8182), "failing"},
		"REFUSED":      {hdr(7, 0x8185), "failing"},
		"autre id":     {hdr(8, 0x81a0), ""},
		"pas réponse":  {hdr(7, 0x0100), ""},
		"trop court":   {[]byte{0, 7}, ""},
	} {
		if got := dnsVerdict(7, c.resp); got != c.want {
			t.Errorf("%s : %s au lieu de %s", name, got, c.want)
		}
	}
}

// bench : relevé réglable par le test, horloge comprise.
type bench struct {
	*Source
	now    time.Time
	dns    string
	sync   [2]bool // synced, known
	stop   bool    // démon de temps arrêté
	host   string
	probes int
	events []string
}

func newBench(t *testing.T) *bench {
	t.Helper()
	dir := t.TempDir()
	osr, mid := filepath.Join(dir, "os-release"), filepath.Join(dir, "machine-id")
	_ = os.WriteFile(osr, []byte("NAME=\"CloisonOS\"\nVERSION_ID=\"0.1\"\nVARIANT=\"Flex\"\nFREEBSD_VERSION=\"15.2-RELEASE\"\n"), 0o644)
	_ = os.WriteFile(mid, []byte("ceafdc21773f4ff0bc00639d93bbd9b1\n"), 0o644)
	b := &bench{now: time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC), dns: "validated", sync: [2]bool{true, true},
		host: "gw1.exemple.internal"}
	b.Source = &Source{OSRelease: osr, MachineIDFile: mid, VMUUID: "1b4e28ba-2fa1-41d2-883f-0016d3cca427",
		DNSServer: "127.0.0.1:53", DNSProbe: "fdn.fr",
		ProbeFunc: func(context.Context, string, string) DNSResult {
			b.probes++
			return DNSResult{State: b.dns, Probe: "fdn.fr"}
		},
		SyncFunc:   func() (bool, bool) { return b.sync[0], b.sync[1] },
		DaemonFunc: func(context.Context, string) bool { return b.stop },
		NowFunc:    func() time.Time { return b.now },
		HostFunc:   func() (string, error) { return b.host, nil },
		Changed:    func(from string, p Status) { b.events = append(b.events, from+">"+p.Status) },
	}
	return b
}

// after avance l'horloge, relève et rend « global dns ntp ».
func (b *bench) after(d time.Duration) string {
	b.now = b.now.Add(d)
	b.Refresh(context.Background())
	st := b.Get()
	return st.Status + " " + st.Components.DNS + " " + st.Components.NTP
}

func TestDetail(t *testing.T) {
	b := newBench(t)
	st := b.Get()
	if st.Product != "CloisonOS" || st.Flavor != "Flex" || st.Version != "0.1" || st.FreeBSD != "15.2-RELEASE" ||
		st.TimeSync != "synchronized" || st.DNS.State != "validated" || st.Status != Healthy || st.Name != "gw1" ||
		st.MachineID != "ceafdc21773f4ff0bc00639d93bbd9b1" || st.VMUUID == "" || !st.Time.Equal(b.now) {
		t.Fatalf("%+v", st)
	}
	// La flavor en vigueur (fichier de flavor) l'emporte sur l'affichage d'os-release.
	b.Flavor = "Locked"
	b.after(0)
	if st := b.Get(); st.Flavor != "Locked" || st.Product != "CloisonOS" {
		t.Fatalf("%+v", st)
	}
}

// Aucune requête ne déclenche de relevé : le dernier est rendu tel quel, seule
// l'heure avance.
func TestGetNeverProbes(t *testing.T) {
	b := newBench(t)
	b.Refresh(context.Background())
	b.dns = "failing"
	for range 1000 {
		b.now = b.now.Add(time.Second)
		if st := b.Get(); st.DNS.State != "validated" || !st.Time.Equal(b.now) {
			t.Fatalf("%+v", st)
		}
	}
	if b.probes != 1 {
		t.Fatalf("%d sondes pour 1000 lectures", b.probes)
	}
}

// État minimal : exactement trois champs, aucun identifiant.
func TestPublicFields(t *testing.T) {
	raw, _ := json.Marshal(newBench(t).Get().Public())
	if string(raw) != `{"status":"healthy","name":"gw1","components":{"dns":"healthy","ntp":"healthy"}}` {
		t.Fatalf("%s", raw)
	}
}

// Démarrage à froid : ni heure ni DNS validé, l'appliance reste degraded, puis healthy
// dès que tout répond.
func TestColdStart(t *testing.T) {
	b := newBench(t)
	b.dns, b.sync = "failing", [2]bool{false, true}
	for range 3 {
		if got := b.after(time.Hour); got != "degraded degraded degraded" {
			t.Fatal(got)
		}
	}
	// Les démons locaux démarrent après l'API : FaultDelay les couvre.
	b = newBench(t)
	b.dns, b.sync, b.stop = "unreachable", [2]bool{false, true}, true
	b.after(0)
	if got := b.after(FaultDelay - time.Second); got != "degraded degraded degraded" {
		t.Fatal(got)
	}
	b.dns, b.sync[0], b.stop = "validated", true, false
	if got := b.after(time.Second); got != "healthy healthy healthy" {
		t.Fatal(got)
	}
	if got := strings.Join(b.events, " "); got != ">degraded degraded>healthy" {
		t.Fatalf("événements : %s", got)
	}
}

// Panne extérieure : au pire degraded, si longtemps qu'elle dure. Défaut local :
// unhealthy au bout de FaultDelay, sans interruption.
func TestCriteria(t *testing.T) {
	synced, unsynced, unknown := [2]bool{true, true}, [2]bool{false, true}, [2]bool{false, false}
	const year = 365 * 24 * time.Hour
	for name, c := range map[string]struct {
		dns    string
		sync   [2]bool
		stop   bool
		recent string // tout de suite, puis juste avant FaultDelay
		after  string // à FaultDelay, puis un an plus tard
	}{
		"tout va bien":                   {"validated", synced, false, "healthy healthy healthy", "healthy healthy healthy"},
		"réponse non validée":            {"unvalidated", synced, false, "degraded degraded healthy", "degraded degraded healthy"},
		"SERVFAIL ou amont muet":         {"failing", synced, false, "degraded degraded healthy", "degraded degraded healthy"},
		"résolveur local muet":           {"unreachable", synced, false, "degraded degraded healthy", "unhealthy unhealthy healthy"},
		"horloge non synchronisée":       {"validated", unsynced, false, "degraded healthy degraded", "degraded healthy degraded"},
		"synchronisation inconnue":       {"validated", unknown, false, "degraded healthy degraded", "degraded healthy degraded"},
		"démon arrêté, noyau à l'heure":  {"validated", synced, true, "degraded healthy degraded", "unhealthy healthy unhealthy"},
		"démon arrêté, non synchronisée": {"validated", unsynced, true, "degraded healthy degraded", "unhealthy healthy unhealthy"},
		"tout l'amont coupé":             {"failing", unsynced, false, "degraded degraded degraded", "degraded degraded degraded"},
		"les deux démons arrêtés":        {"unreachable", unsynced, true, "degraded degraded degraded", "unhealthy unhealthy unhealthy"},
	} {
		b := newBench(t)
		b.after(0)
		b.dns, b.sync, b.stop = c.dns, c.sync, c.stop
		for _, s := range []struct {
			d    time.Duration
			want string
		}{{Period, c.recent}, {FaultDelay - time.Second, c.recent}, {time.Second, c.after}, {year, c.after}} {
			if got := b.after(s.d); got != s.want {
				t.Errorf("%s, +%v : %s, attendu %s", name, s.d, got, s.want)
			}
		}
		b.dns, b.sync, b.stop = "validated", synced, false
		if got := b.after(0); got != "healthy healthy healthy" {
			t.Errorf("%s, retour : %s", name, got)
		}
	}
}

// Le délai repart de zéro dès que le démon local répond, même mal.
func TestFaultDelayRestarts(t *testing.T) {
	b := newBench(t)
	for i, s := range []struct {
		dns  string
		d    time.Duration
		want string
	}{
		{"unreachable", 0, Degraded},
		{"unreachable", FaultDelay - time.Second, Degraded},
		{"failing", time.Second, Degraded},
		{"unreachable", time.Second, Degraded},
		{"unreachable", FaultDelay - time.Second, Degraded},
		{"unreachable", time.Second, Unhealthy},
		{"failing", time.Second, Degraded},
	} {
		b.dns = s.dns
		b.after(s.d)
		if got := b.Get().Components.DNS; got != s.want {
			t.Fatalf("étape %d : %s, attendu %s", i, got, s.want)
		}
	}
}

// resolver : résolveur local de test ; recursive et local : code des drapeaux rendus,
// zéro pour un silence. Compte les requêtes sans récursion.
func resolver(t *testing.T, recursive, local uint16) (addr string, locals *atomic.Int32) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	locals = &atomic.Int32{}
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			flags := recursive
			if binary.BigEndian.Uint16(buf[2:])&flagRD == 0 {
				locals.Add(1)
				if !strings.Contains(string(buf[:n]), "\x09localhost\x00") {
					t.Errorf("requête sans récursion sur un autre nom : %q", buf[:n])
				}
				flags = local
			}
			if flags != 0 {
				binary.BigEndian.PutUint16(buf[2:], flags)
				_, _ = pc.WriteTo(buf[:n], from)
			}
		}
	}()
	return pc.LocalAddr().String(), locals
}

// Le silence sur le nom sondé ne suffit pas : la requête locale tranche.
func TestProbeDNS(t *testing.T) {
	const silence = 0
	for name, c := range map[string]struct {
		recursive, local uint16
		want             string
		locals           int32
	}{
		"validée":                       {0x81a0, 0x8580, "validated", 0},
		"non validée":                   {0x8180, 0x8580, "unvalidated", 0},
		"SERVFAIL":                      {0x8182, 0x8580, "failing", 0},
		"amont mort, résolveur vivant":  {silence, 0x8580, "failing", 1},
		"requête locale refusée":        {silence, 0x8085, "failing", 1},
		"résolveur muet, socket ouvert": {silence, silence, "unreachable", 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			addr, locals := resolver(t, c.recursive, c.local)
			got := ProbeDNS(context.Background(), addr, "fdn.fr")
			if got.State != c.want || got.Probe != "fdn.fr" || locals.Load() != c.locals {
				t.Fatalf("%+v, %d requête(s) locale(s)", got, locals.Load())
			}
		})
	}
	t.Run("port fermé", func(t *testing.T) {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := pc.LocalAddr().String()
		_ = pc.Close()
		if got := ProbeDNS(context.Background(), addr, "fdn.fr"); got.State != "unreachable" {
			t.Fatalf("%+v", got)
		}
	})
}

// Démon de temps : seuls un socket absent ou une connexion refusée le disent arrêté.
func TestDaemonStopped(t *testing.T) {
	dir, err := os.MkdirTemp("", "ntp") // chemin court : sun_path est borné
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "observe")
	check := func(name string, want bool) {
		t.Helper()
		if got := daemonStopped(context.Background(), path); got != want {
			t.Errorf("%s : arrêté=%v", name, got)
		}
	}
	check("socket absent", true)
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	l.SetUnlinkOnClose(false)
	check("muet", false) // accepte la connexion (file d'attente), ne répond jamais
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("{}"))
			_ = c.Close()
		}
	}()
	check("répond", false)
	if os.Getuid() != 0 { // root passe outre les droits
		_ = os.Chmod(dir, 0)
		check("accès refusé", false)
		_ = os.Chmod(dir, 0o700)
	}
	_ = l.Close()
	check("socket resté, démon mort", true)
	path = ""
	check("non mesuré", false)
}

func TestShortName(t *testing.T) {
	for in, want := range map[string]string{"gw1": "gw1", "gw1.exemple.internal": "gw1", "GW-1.": "GW-1", "": "", ".x": "",
		"a_b": "", "-a": "", "a b": "", "é": "", strings.Repeat("a", 64): "", strings.Repeat("a", 63): strings.Repeat("a", 63)} {
		if got := ShortName(in); got != want {
			t.Errorf("%q : %q, attendu %q", in, got, want)
		}
	}
}

func TestIdentifiers(t *testing.T) {
	for in, want := range map[string]string{"": "", "1B4E28BA-2FA1-41D2-883F-0016D3CCA427 ": "1b4e28ba-2fa1-41d2-883f-0016d3cca427",
		"00000000-0000-0000-0000-000000000000": "", "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF": ""} {
		if got, err := ParseVMUUID(in); err != nil || got != want {
			t.Errorf("%q : %q %v", in, got, err)
		}
	}
	for _, bad := range []string{"x", "1b4e28ba2fa141d2883f0016d3cca427", "1b4e28ba-2fa1-41d2-883f-0016d3cca427;id"} {
		if got, err := ParseVMUUID(bad); err == nil || got != "" {
			t.Errorf("%q accepté", bad)
		}
	}
	f := filepath.Join(t.TempDir(), "machine-id")
	for content, want := range map[string]string{"ceafdc21773f4ff0bc00639d93bbd9b1": "ceafdc21773f4ff0bc00639d93bbd9b1",
		"uninitialized\n": "", "": "", strings.Repeat("a", 100): ""} {
		_ = os.WriteFile(f, []byte(content), 0o644)
		if got := readMachineID(f); got != want {
			t.Errorf("%q : %q", content, got)
		}
	}
	if readMachineID(f+"-absent") != "" {
		t.Error("fichier absent")
	}
}

// Composant enclaves : absent sans fichier d'état ; une Enclave en échec est un
// défaut du nœud ; un fichier invalide ou disparu, au pire degraded.
func TestEnclavesComponent(t *testing.T) {
	b := newBench(t)
	b.EnclavesFile = filepath.Join(t.TempDir(), "state.json")
	var causes []string
	b.Changed = func(_ string, st Status) { causes = append(causes, st.Components.Enclaves+"/"+st.EnclavesCause) }
	check := func(d time.Duration, global, enclaves string) {
		t.Helper()
		b.after(d)
		st := b.Get()
		if st.Status != global || st.Components.Enclaves != enclaves {
			t.Errorf("+%v : %s, enclaves %q ; attendu %s, %q", d, st.Status, st.Components.Enclaves, global, enclaves)
		}
	}
	now, before := strings.Repeat("a", 32), strings.Repeat("b", 32)
	b.BootID = now
	boot := ""
	write := func(edge, cause string) {
		t.Helper()
		if err := enclavestate.Write(b.EnclavesFile, &enclavestate.File{Version: enclavestate.Version, UpdatedAt: b.now, BootID: boot,
			Enclaves: []enclavestate.Enclave{{ID: 0, Name: "system", Status: "up"}, {ID: 1, Name: "mgmt", Status: "up"},
				{ID: 2, Name: "edge", Status: edge, Error: cause}}}); err != nil {
			t.Fatal(err)
		}
	}
	const year = 365 * 24 * time.Hour
	check(0, Healthy, "")
	raw, _ := json.Marshal(b.Get())
	if !strings.Contains(string(raw), `"components":{"dns":"healthy","ntp":"healthy"}`) {
		t.Errorf("image sans Enclaves : %s", raw)
	}
	check(year, Healthy, "")
	write("up", "")
	check(Period, Healthy, Healthy)
	write("failed", "interface introuvable")
	check(Period, Degraded, Degraded)
	check(FaultDelay-time.Second, Degraded, Degraded)
	check(time.Second, Unhealthy, Unhealthy)
	if raw, _ = json.Marshal(b.Get().Public()); string(raw) != `{"status":"unhealthy","name":"gw1","components":{"dns":"healthy","ntp":"healthy"}}` {
		t.Errorf("état minimal : %s", raw)
	}
	if raw, _ = json.Marshal(b.Get()); strings.Contains(string(raw), "failed: edge") {
		t.Errorf("cause rendue : %s", raw)
	}
	_ = os.WriteFile(b.EnclavesFile, []byte("{"), 0o600)
	check(Period, Degraded, Degraded)
	check(year, Degraded, Degraded)
	_ = os.Remove(b.EnclavesFile)
	check(year, Degraded, Degraded)
	write("up", "")
	check(Period, Healthy, Healthy)
	// Fichier d'un autre démarrage : degraded au pire, même s'il porte un échec ; puis
	// l'outil passe.
	boot = before
	write("failed", "interface introuvable")
	check(Period, Degraded, Degraded)
	check(year, Degraded, Degraded)
	boot = now
	write("up", "")
	check(Period, Healthy, Healthy)
	got := strings.Join(causes, " | ")
	for _, want := range []string{"degraded/failed: edge | unhealthy/failed: edge | degraded/état des Enclaves", "| degraded/missing | healthy/ | degraded/stale | healthy/"} {
		if !strings.Contains(got, want) {
			t.Errorf("audit sans %q : %s", want, got)
		}
	}
}
