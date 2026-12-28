// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/audit"
	"github.com/Cloison-OS/cloisonos/internal/pki"
	"github.com/Cloison-OS/cloisonos/internal/seal"
	"github.com/Cloison-OS/cloisonos/internal/secretd"
	"github.com/Cloison-OS/cloisonos/internal/secretd/server"
)

// daemon est un vrai service secretd, en processus, à facteur opérateur (admis dans
// les deux flavors), que l'essai arrête et relance.
type daemon struct {
	t    *testing.T
	dir  string
	sock string
	stop func()
}

func (d *daemon) start(hosts ...string) {
	d.t.Helper()
	open := func(p string) *os.Root {
		r, err := seal.OpenDir(p)
		if err != nil {
			d.t.Fatal(err)
		}
		return r
	}
	f, err := seal.NewOperatorFactor([]byte("banc"), seal.Argon2Params{Time: 2, Memory: 19 * 1024, Threads: 1})
	if err != nil {
		d.t.Fatal(err)
	}
	data, sealed := open(d.dir), open(filepath.Join(d.dir, "seal"))
	v, err := server.Open(server.Config{Data: data, Seal: sealed, Factors: []seal.Factor{f}, OSVersion: "1", Hosts: hosts, Audit: &audit.Memory{}})
	if err != nil {
		d.t.Fatal(err)
	}
	_ = os.Remove(d.sock)
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: d.sock, Net: "unix"})
	if err != nil {
		d.t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		_ = server.New(server.EnclaveSystem, server.APIPolicy(uint32(os.Getuid())), v, &audit.Memory{}).Serve(l)
		close(done)
	}()
	d.stop = func() {
		l.Close()
		<-done
		v.Close()
		data.Close()
		sealed.Close()
		d.stop = func() {}
	}
}

func count(aud *audit.Memory, event string) int {
	n := 0
	for _, l := range aud.Snapshot() {
		if l == "event="+event || strings.HasPrefix(l, "event="+event+" ") {
			n++
		}
	}
	return n
}

// Panne et reprise : attente du premier certificat, service maintenu sans
// cloison-secretd, renouvellement à chaud, changement de noms, racine stable.
func TestCertSource(t *testing.T) {
	ctx := context.Background()
	d := &daemon{t: t, dir: filepath.Join(t.TempDir(), "secretd"), sock: filepath.Join(t.TempDir(), "s")}
	aud := &audit.Memory{}
	rootPath := filepath.Join(t.TempDir(), "api", "root.crt")
	now := time.Now()
	cs := newCertSource(&secretd.Client{Socket: d.sock}, rootPath, aud)
	cs.now = func() time.Time { return now }

	// Démon absent : attente bornée par le contexte, une seule alerte.
	short, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
	defer cancel()
	if err := cs.wait(short); err == nil {
		t.Fatal("certificat obtenu sans cloison-secretd")
	}
	if _, err := cs.getCertificate(nil); err == nil {
		t.Fatal("poignée de main servie sans certificat")
	}
	if n := count(aud, "tls.certificate.unavailable"); n != 1 {
		t.Fatalf("%d alertes pour une panne", n)
	}

	d.start("localhost", "127.0.0.1", "192.0.2.0/24")
	defer func() { d.stop() }()
	if err := cs.wait(ctx); err != nil {
		t.Fatal(err)
	}
	c, err := cs.getCertificate(nil)
	if err != nil || len(c.Certificate) != 3 {
		t.Fatalf("chaîne : %v", err)
	}
	if n := count(aud, "tls.certificate.recovered"); n != 1 {
		t.Fatalf("%d reprises", n)
	}
	rootPEM, err := os.ReadFile(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(rootPath); fi.Mode().Perm() != 0o644 {
		t.Fatalf("racine en %o", fi.Mode().Perm())
	}
	if got := strings.Join(c.Leaf.DNSNames, ","); got != "localhost" || len(c.Leaf.IPAddresses) != 1 {
		t.Fatalf("noms : %s %v", got, c.Leaf.IPAddresses)
	}

	// Démon arrêté : le certificat sert, même quand la relecture horaire échoue.
	d.stop()
	now = now.Add(2 * chainPeriod)
	if cs.step(ctx) == nil {
		t.Fatal("panne non vue")
	}
	if c2, err := cs.getCertificate(nil); err != nil || c2 != c {
		t.Fatal("certificat perdu pendant la panne")
	}
	if n := count(aud, "tls.certificate.unavailable"); n != 2 {
		t.Fatalf("%d alertes", n)
	}
	now = now.Add(time.Minute)
	_ = cs.step(ctx)
	if n := count(aud, "tls.certificate.unavailable"); n != 2 {
		t.Fatalf("alerte répétée : %d", n)
	}
	now = now.Add(alertPeriod)
	_ = cs.step(ctx)
	if n := count(aud, "tls.certificate.unavailable"); n != 3 {
		t.Fatalf("panne durable non rappelée : %d", n)
	}

	// Relancé sous les mêmes noms : rien à réémettre.
	d.start("127.0.0.1", "localhost", "192.0.2.0/24")
	if err := cs.step(ctx); err != nil {
		t.Fatal(err)
	}
	if c2, _ := cs.getCertificate(nil); c2 != c {
		t.Fatal("certificat réémis sans raison")
	}
	// Dernier tiers de vie : nouveau certificat, nouvelle clé, même racine.
	now = c.Leaf.NotBefore.Add(c.Leaf.NotAfter.Sub(c.Leaf.NotBefore) * 3 / 4)
	if err := cs.step(ctx); err != nil {
		t.Fatal(err)
	}
	if c2, _ := cs.getCertificate(nil); c2 == c || c2.PrivateKey.(*ecdsa.PrivateKey).Equal(c.PrivateKey) {
		t.Fatal("certificat ou clé non renouvelés")
	}
	now = time.Now()

	// Autres noms : l'intermédiaire change, l'API l'apprend par la chaîne.
	d.stop()
	d.start("autre.example")
	now = now.Add(2 * chainPeriod)
	if err := cs.step(ctx); err != nil {
		t.Fatal(err)
	}
	c3, _ := cs.getCertificate(nil)
	if strings.Join(c3.Leaf.DNSNames, ",") != "autre.example" {
		t.Fatalf("noms : %v", c3.Leaf.DNSNames)
	}
	if c3.PrivateKey.(*ecdsa.PrivateKey).Equal(c.PrivateKey) {
		t.Fatal("clé réemployée")
	}
	if after, _ := os.ReadFile(rootPath); string(after) != string(rootPEM) || count(aud, "tls.root.changed") != 0 {
		t.Fatal("racine changée")
	}
}

type fakeIssuer struct {
	cert func(csr []byte) ([]*x509.Certificate, error)
}

func (f fakeIssuer) APIChain(context.Context) ([]*x509.Certificate, error) { return nil, os.ErrInvalid }
func (f fakeIssuer) APICert(_ context.Context, csr []byte) ([]*x509.Certificate, error) {
	return f.cert(csr)
}

// Une chaîne qui ne porte pas notre clé, ou ne mène pas à sa racine, n'est pas servie.
func TestCertSourceRefusesBadChain(t *testing.T) {
	d := &daemon{t: t, dir: filepath.Join(t.TempDir(), "secretd"), sock: filepath.Join(t.TempDir(), "s")}
	d.start("localhost")
	defer func() { d.stop() }()
	cl := &secretd.Client{Socket: d.sock}
	other, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	csr, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, other)
	for name, f := range map[string]func([]byte) ([]*x509.Certificate, error){
		"autre clé": func([]byte) ([]*x509.Certificate, error) { return cl.APICert(context.Background(), csr) },
		"racine absente": func(b []byte) ([]*x509.Certificate, error) {
			c, err := cl.APICert(context.Background(), b)
			if err != nil {
				return nil, err
			}
			return c[:2], nil
		},
		"autre racine": func(b []byte) ([]*x509.Certificate, error) {
			c, err := cl.APICert(context.Background(), b)
			if err != nil {
				return nil, err
			}
			return []*x509.Certificate{c[0], c[1], c[0]}, nil
		},
	} {
		p := filepath.Join(t.TempDir(), "root.crt")
		cs := newCertSource(fakeIssuer{f}, p, &audit.Memory{})
		if cs.step(context.Background()) == nil {
			t.Errorf("%s : chaîne acceptée", name)
		}
		if _, err := os.Stat(p); err == nil {
			t.Errorf("%s : racine écrite", name)
		}
	}
}

// Le but de cloisonos#9 : le binaire exposé au réseau n'embarque ni le cache scellé, ni
// l'autorité, ni la mémoire des clés.
func TestNoSecretCode(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", ".").Output()
	if err != nil {
		t.Skipf("go list indisponible : %v", err)
	}
	deps := strings.Fields(string(out))
	for _, bad := range []string{"internal/seal", "internal/pki", "internal/lockmem", "internal/secretd/server"} {
		for _, dep := range deps {
			if strings.HasSuffix(dep, "/cloisonos/"+bad) {
				t.Errorf("cloison-apid embarque %s", bad)
			}
		}
	}
	_ = pki.InternalDomain // lié ici par le seul essai
}
