// SPDX-License-Identifier: BSD-2-Clause

package server

import (
	"bytes"
	"context"
	"crypto/elliptic"
	"crypto/x509"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/audit"
	"github.com/Cloison-OS/cloisonos/internal/flavor"
	"github.com/Cloison-OS/cloisonos/internal/pki"
	"github.com/Cloison-OS/cloisonos/internal/seal"
	"github.com/Cloison-OS/cloisonos/internal/secretd"
)

type vaultBench struct {
	data, key string
	aud       *audit.Memory
}

func (vb *vaultBench) dir(t *testing.T, p string) *os.Root {
	t.Helper()
	d, err := seal.OpenDir(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func (vb *vaultBench) open(t *testing.T, version string, hosts ...string) (*Store, error) {
	t.Helper()
	if flavor.Compiled == flavor.Locked {
		t.Skip("KEK locale refusée dans un binaire Locked")
	}
	f, err := seal.NewLocalFactor(vb.dir(t, vb.key), flavor.Flex)
	if err != nil {
		t.Fatal(err)
	}
	vb.aud = &audit.Memory{}
	v, err := Open(Config{Data: vb.dir(t, vb.data), Seal: vb.dir(t, filepath.Join(vb.data, "seal")),
		Factors: []seal.Factor{f}, OSVersion: version, Hosts: hosts, Audit: vb.aud})
	if err == nil {
		t.Cleanup(v.Close)
	}
	return v, err
}

func newVault(t *testing.T) *vaultBench {
	d := t.TempDir()
	return &vaultBench{data: filepath.Join(d, "data"), key: filepath.Join(d, "key")}
}

func (vb *vaultBench) has(s string) bool {
	return strings.Contains(strings.Join(vb.aud.Snapshot(), "\n"), s)
}

func TestVaultLifecycle(t *testing.T) {
	vb := newVault(t)
	hosts := []string{"flex0.example", "192.0.2.1", "192.0.2.0/24"}
	v, err := vb.open(t, "1.0", hosts...)
	if err != nil || !v.Created || !vb.has("event=seal.initialized") {
		t.Fatalf("création : %v", err)
	}
	fp := v.RootFingerprint()
	if got := strings.Join(v.Names(), " "); got != "192.0.2.1 flex0.example" {
		t.Fatalf("noms : %s", got)
	}
	// La demande porte un autre nom : il est ignoré.
	chain, err := v.APICert(csr(t, elliptic.P384()))
	if err != nil || len(chain) != 3 {
		t.Fatalf("émission : %v", err)
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil || strings.Join(leaf.DNSNames, " ") != "flex0.example" || leaf.IsCA || strings.Contains(leaf.Subject.String(), "mechant") {
		t.Fatalf("certificat : %v %v %v", leaf.DNSNames, leaf.Subject, err)
	}
	if d := leaf.NotAfter.Sub(leaf.NotBefore); d != pki.APIValidity {
		t.Fatalf("durée : %v", d)
	}
	if c := v.APIChain(); !bytes.Equal(c[0], chain[1]) || !bytes.Equal(c[1], chain[2]) {
		t.Fatal("chaîne publique différente de celle du certificat")
	}
	v.Close()

	// Même version : rien ne tourne, même racine, même intermédiaire.
	v, err = vb.open(t, "1.0", hosts...)
	if err != nil || v.Created || v.RootFingerprint() != fp || v.seal.Generation() != 1 || vb.has("seal.rotated") {
		t.Fatalf("redémarrage : %v", err)
	}
	if !bytes.Equal(v.APIChain()[0], chain[1]) {
		t.Fatal("intermédiaire changé sans raison")
	}
	v.Close()

	// Changement de version, deux fois : deux emplacements, racine stable.
	for i, ver := range []string{"1.1", "1.2"} {
		v, err = vb.open(t, ver, hosts...)
		if err != nil || v.RootFingerprint() != fp || v.seal.Generation() != uint64(i+2) || !vb.has("event=seal.rotated reason=os-version") {
			t.Fatalf("%s : %v, génération %d", ver, err, v.seal.Generation())
		}
		v.Close()
	}
	// Version inconnue : pas de rotation, et cela se voit.
	v, err = vb.open(t, "", hosts...)
	if err != nil || v.seal.Generation() != 3 || !vb.has("event=seal.rotation.skipped level=alert") {
		t.Fatalf("version inconnue : %v", err)
	}
	v.Close()
	if fi, err := os.Stat(filepath.Join(vb.data, RootFile)); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("racine publique : %v", err)
	}
}

// Une clé locale perdue ne fait jamais recréer l'autorité, que les clients épinglent.
func TestVaultLostKey(t *testing.T) {
	vb := newVault(t)
	v, err := vb.open(t, "1.0")
	if err != nil {
		t.Fatal(err)
	}
	v.Close()
	if err := os.Remove(filepath.Join(vb.key, seal.LocalKeyFile)); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(vb.data, "seal", "keystore.json"))
	if _, err := vb.open(t, "1.0"); err == nil || !strings.Contains(err.Error(), "scellé par local") {
		t.Fatalf("clé perdue : %v", err)
	}
	if _, err := os.Stat(filepath.Join(vb.key, seal.LocalKeyFile)); err == nil {
		t.Fatal("clé locale recréée")
	}
	if after, _ := os.ReadFile(filepath.Join(vb.data, "seal", "keystore.json")); !bytes.Equal(before, after) {
		t.Fatal("trousseau touché")
	}
}

// Rotation impossible (disque plein, clé devenue illisible en écriture) : le coffre
// s'ouvre quand même, l'échec est signalé, l'entretien suivant la reprend.
func TestVaultRotationResumes(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root écrit partout")
	}
	vb := newVault(t)
	v, err := vb.open(t, "1.0")
	if err != nil {
		t.Fatal(err)
	}
	v.Close()
	sealDir := filepath.Join(vb.data, "seal")
	_ = os.Chmod(sealDir, 0o500)
	t.Cleanup(func() { _ = os.Chmod(sealDir, 0o700) })
	v, err = vb.open(t, "2.0")
	if err != nil || !vb.has("event=seal.rotation.failed level=alert") || v.seal.Generation() != 1 {
		t.Fatalf("rotation empêchée : %v", err)
	}
	_ = os.Chmod(sealDir, 0o700)
	if err := v.Maintain(); err != nil || v.seal.Generation() != 2 || !vb.has("event=seal.rotated") {
		t.Fatalf("reprise : %v, génération %d", err, v.seal.Generation())
	}
}

// Rien en clair : aucune clé privée PKCS #8 ni SEC 1 dans les fichiers, et tout est
// privé, sauf la racine.
func TestVaultFiles(t *testing.T) {
	vb := newVault(t)
	v, err := vb.open(t, "1.0", "flex0.example")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.APICert(csr(t, elliptic.P384())); err != nil {
		t.Fatal(err)
	}
	_ = filepath.WalkDir(vb.data, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, _ := os.ReadFile(p)
		for _, bad := range []string{"PRIVATE KEY", "\x06\x05\x2b\x81\x04\x00\x22"} {
			if d.Name() != RootFile && bytes.Contains(b, []byte(bad)) {
				t.Errorf("%s : clé en clair", p)
			}
		}
		if fi, _ := d.Info(); d.Name() != RootFile && fi.Mode().Perm() != 0o600 {
			t.Errorf("%s en %o", p, fi.Mode().Perm())
		}
		return nil
	})
}

// Le coffre derrière son service, par le client, comme l'API l'emploie.
func TestVaultServed(t *testing.T) {
	vb := newVault(t)
	v, err := vb.open(t, "1.0", "flex0.example")
	if err != nil {
		t.Fatal(err)
	}
	b := serve(t, v, self, nil)
	cl := &secretd.Client{Socket: b.sock}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	certs, err := cl.APICert(ctx, csr(t, elliptic.P384()))
	if err != nil {
		t.Fatal(err)
	}
	chain, err := cl.APIChain(ctx)
	if err != nil || !chain[0].Equal(certs[1]) || !chain[1].Equal(certs[2]) {
		t.Fatalf("chaîne : %v", err)
	}
}
