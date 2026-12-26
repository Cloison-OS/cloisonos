// SPDX-License-Identifier: BSD-2-Clause

package status

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseOSRelease(t *testing.T) {
	m := ParseOSRelease(strings.NewReader("# commentaire\nNAME=\"CloisonOS\"\nVERSION_ID=0.1\nVARIANT='Flex'\nbad line\n"))
	if m["NAME"] != "CloisonOS" || m["VERSION_ID"] != "0.1" || m["VARIANT"] != "Flex" || len(m) != 3 {
		t.Fatalf("%v", m)
	}
}

func TestDNSQuery(t *testing.T) {
	q, err := dnsQuery(0xabcd, "fdn.fr")
	if err != nil {
		t.Fatal(err)
	}
	want := "\xab\xcd\x01\x00\x00\x01\x00\x00\x00\x00\x00\x01\x03fdn\x02fr\x00\x00\x01\x00\x01" +
		"\x00\x00\x29\x04\xd0\x00\x00\x80\x00\x00\x00"
	if string(q) != want {
		t.Fatalf("%q", q)
	}
	for _, bad := range []string{"", "a..b", strings.Repeat("x", 64) + ".fr"} {
		if _, err := dnsQuery(1, bad); err == nil {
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
		"autre id":     {hdr(8, 0x81a0), "unreachable"},
		"pas réponse":  {hdr(7, 0x0100), "unreachable"},
		"trop court":   {[]byte{0, 7}, "unreachable"},
	} {
		if got := dnsVerdict(7, c.resp); got != c.want {
			t.Errorf("%s : %s au lieu de %s", name, got, c.want)
		}
	}
}

func TestSourceCachesDNS(t *testing.T) {
	dir := t.TempDir()
	osr := filepath.Join(dir, "os-release")
	_ = os.WriteFile(osr, []byte("NAME=\"CloisonOS\"\nVERSION_ID=\"0.1\"\nVARIANT=\"Flex\"\nFREEBSD_VERSION=\"15.2-RELEASE\"\n"), 0o644)
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	calls := 0
	s := &Source{OSRelease: osr, DNSServer: "127.0.0.1:53", DNSProbe: "fdn.fr",
		ProbeFunc: func(context.Context, string, string) DNSResult {
			calls++
			return DNSResult{State: "validated", Probe: "fdn.fr"}
		},
		SyncFunc: func() (bool, bool) { return true, true },
		NowFunc:  func() time.Time { return now }}
	st := s.Get(context.Background())
	if st.Product != "CloisonOS" || st.Flavor != "Flex" || st.Version != "0.1" ||
		st.FreeBSD != "15.2-RELEASE" || st.TimeSync != "synchronized" || st.DNS.State != "validated" {
		t.Fatalf("%+v", st)
	}
	s.Get(context.Background())
	now = now.Add(time.Minute)
	s.Get(context.Background())
	if calls != 2 {
		t.Fatalf("sonde DNS appelée %d fois", calls)
	}
}

func TestSourceFlavorOverridesOSRelease(t *testing.T) {
	dir := t.TempDir()
	osr := filepath.Join(dir, "os-release")
	_ = os.WriteFile(osr, []byte("NAME=\"CloisonOS\"\nVARIANT=\"Flex\"\n"), 0o644)
	s := &Source{OSRelease: osr, Flavor: "Locked",
		ProbeFunc: func(context.Context, string, string) DNSResult { return DNSResult{} },
		SyncFunc:  func() (bool, bool) { return false, false }}
	// La flavor en vigueur (fichier de flavor) l'emporte sur l'affichage d'os-release.
	if st := s.Get(context.Background()); st.Flavor != "Locked" || st.Product != "CloisonOS" {
		t.Fatalf("%+v", st)
	}
}
