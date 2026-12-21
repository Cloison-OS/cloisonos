// SPDX-License-Identifier: BSD-2-Clause

package tlscert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
)

func TestCreateThenLoad(t *testing.T) {
	dir := t.TempDir()
	cp, kp := filepath.Join(dir, "api.crt"), filepath.Join(dir, "api.key")
	c, fp, created, err := LoadOrCreate(cp, kp, []string{"flex0.example", "192.0.2.5", "2001:db8::5"})
	if err != nil || !created {
		t.Fatalf("création : %v", err)
	}
	if len(fp) != 95 {
		t.Fatalf("empreinte : %q", fp)
	}
	x, _ := x509.ParseCertificate(c.Certificate[0])
	pub, ok := x.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P384() || x.SignatureAlgorithm != x509.ECDSAWithSHA384 {
		t.Fatalf("algorithmes : %v %v", x.PublicKeyAlgorithm, x.SignatureAlgorithm)
	}
	if len(x.DNSNames) != 1 || len(x.IPAddresses) != 2 || x.IsCA {
		t.Fatalf("SAN : %v %v CA=%v", x.DNSNames, x.IPAddresses, x.IsCA)
	}
	if fi, _ := os.Stat(kp); fi.Mode().Perm() != 0o600 {
		t.Fatalf("clé en %o", fi.Mode().Perm())
	}
	_, fp2, created2, err := LoadOrCreate(cp, kp, nil)
	if err != nil || created2 || fp2 != fp {
		t.Fatalf("rechargement : %v %v", err, created2)
	}
}

func TestRejects(t *testing.T) {
	dir := t.TempDir()
	cp, kp := filepath.Join(dir, "api.crt"), filepath.Join(dir, "api.key")
	if _, _, _, err := LoadOrCreate(cp, kp, nil); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(kp, 0o640)
	if _, _, _, err := LoadOrCreate(cp, kp, nil); err == nil {
		t.Fatal("clé lisible par le groupe acceptée")
	}
	_ = os.Remove(kp)
	if _, _, _, err := LoadOrCreate(cp, kp, nil); err == nil {
		t.Fatal("certificat sans clé accepté")
	}
}
