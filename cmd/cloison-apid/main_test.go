// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"bytes"
	"crypto/fips140"
	"crypto/x509"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Cloison-OS/cloisonos/internal/audit"
	"github.com/Cloison-OS/cloisonos/internal/flavor"
)

// La ligne « godebug fips140=on » de go.mod doit s'appliquer au binaire.
func TestFIPS140Enabled(t *testing.T) {
	if !fips140.Enabled() {
		t.Fatal("module FIPS 140-3 inactif : vérifier « godebug fips140=on » dans go.mod")
	}
}

func TestCertSource(t *testing.T) {
	dir := t.TempDir()
	aud := &audit.Memory{}
	if _, err := openSeal(filepath.Join(dir, "seal"), filepath.Join(dir, "kek"), flavor.Locked, aud); err == nil {
		t.Fatal("KEK locale acceptée en Locked")
	}
	if flavor.Compiled == flavor.Locked {
		t.Skip("binaire Locked : pas de facteur automatique dans ce lot")
	}
	open := func(hosts []string) (*certSource, bool) {
		t.Helper()
		s, err := openSeal(filepath.Join(dir, "seal"), filepath.Join(dir, "kek"), flavor.Flex, aud)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Close)
		cs, created, err := newCertSource(s, hosts, aud)
		if err != nil {
			t.Fatal(err)
		}
		return cs, created
	}
	cs, created := open([]string{"localhost", "127.0.0.1"})
	if !created {
		t.Fatal("PKI non créée")
	}
	c, _ := cs.getCertificate(nil)
	// Feuille, intermédiaire, racine : la CLI tire la racine de la chaîne.
	if len(c.Certificate) != 3 || !bytes.Equal(c.Certificate[2], cs.ca.Root().Raw) {
		t.Fatalf("chaîne de %d certificats, racine en dernier attendue", len(c.Certificate))
	}
	roots, inters := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(cs.ca.Root())
	inter, _ := x509.ParseCertificate(c.Certificate[1])
	inters.AddCert(inter)
	for _, n := range []string{"localhost", "127.0.0.1"} {
		if _, err := c.Leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inters, DNSName: n}); err != nil {
			t.Fatalf("%s : %v", n, err)
		}
	}
	ev := strings.Join(aud.Snapshot(), "\n")
	for _, w := range []string{"event=seal.initialized factor=local flavor=Flex", "event=pki.initialized", "ca=services profile=server"} {
		if !strings.Contains(ev, w) {
			t.Fatalf("audit sans %q :\n%s", w, ev)
		}
	}
	fp := cs.ca.RootFingerprint()

	// Redémarrage : même racine, même certificat (repris du cache scellé).
	cs2, created := open([]string{"127.0.0.1", "localhost"})
	c2, _ := cs2.getCertificate(nil)
	if created || cs2.ca.RootFingerprint() != fp || !bytes.Equal(c2.Certificate[0], c.Certificate[0]) {
		t.Fatal("redémarrage : autorité ou certificat changés")
	}
	// Autres noms : intermédiaire recertifié et certificat réémis.
	cs3, _ := open(nil)
	c3, _ := cs3.getCertificate(nil)
	if cs3.ca.RootFingerprint() != fp || bytes.Equal(c3.Certificate[0], c.Certificate[0]) ||
		strings.Join(c3.Leaf.DNSNames, ",") != DefaultAPIName {
		t.Fatalf("changement de noms : %v", c3.Leaf.DNSNames)
	}

	root := filepath.Join(dir, "pub", "root.crt")
	if err := writeRoot(root, cs.ca.RootPEM()); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(root); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("racine publique : %v", err)
	}
}

// Réglages de la route d'état : valeurs fermées, toute autre refuse le démarrage.
func TestParseStatusSettings(t *testing.T) {
	for _, c := range []struct {
		code, public string
		want         statusSettings
	}{
		{"503", "true", statusSettings{503, true}}, {"200", "true", statusSettings{200, true}},
		{"503", "false", statusSettings{503, false}}, {"200", "false", statusSettings{200, false}},
	} {
		if got, err := parseStatusSettings(c.code, c.public); err != nil || got != c.want {
			t.Errorf("%s, %s : %+v %v", c.code, c.public, got, err)
		}
	}
	for _, bad := range [][2]string{{"", "true"}, {"500", "true"}, {"0503", "true"}, {" 200", "true"},
		{"503", ""}, {"503", "YES"}, {"503", "True"}, {"503", "0"}} {
		if _, err := parseStatusSettings(bad[0], bad[1]); err == nil {
			t.Errorf("accepté : %q", bad)
		}
	}
}
