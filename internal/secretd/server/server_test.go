// SPDX-License-Identifier: BSD-2-Clause

package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/audit"
	"github.com/Cloison-OS/cloisonos/internal/secretd"
)

type fakeVault struct {
	mu    sync.Mutex
	certs int
	err   error
	block chan struct{}
}

func (*fakeVault) APIChain() [][]byte { return [][]byte{[]byte("inter"), []byte("racine")} }
func (f *fakeVault) APICert([]byte) ([][]byte, error) {
	if f.block != nil {
		<-f.block
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.certs++
	return [][]byte{[]byte("feuille")}, f.err
}

type bench struct {
	sock string
	srv  *Server
	aud  *audit.Memory
}

// serve lance un service ; uid est celui que la politique admet.
func serve(t *testing.T, v Vault, uid uint32, tune func(*Server)) *bench {
	t.Helper()
	b := &bench{sock: filepath.Join(t.TempDir(), "s"), aud: &audit.Memory{}}
	b.srv = New(EnclaveSystem, APIPolicy(uid), v, b.aud)
	if tune != nil {
		tune(b.srv)
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: b.sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- b.srv.Serve(l) }()
	t.Cleanup(func() {
		l.Close()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return b
}

// raw envoie des octets, ferme l'écriture si close, et rend la réponse.
func (b *bench) raw(t *testing.T, in string, close bool) string {
	t.Helper()
	c, err := net.Dial("unix", b.sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	_, _ = c.Write([]byte(in))
	if close {
		_ = c.(*net.UnixConn).CloseWrite()
	}
	out, _ := io.ReadAll(c)
	return string(out)
}

func (b *bench) log() string { return strings.Join(b.aud.Snapshot(), "\n") }

var self = uint32(os.Getuid())

func csr(t *testing.T, curve elliptic.Curve) []byte {
	t.Helper()
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "mechant.example"}, DNSNames: []string{"mechant.example"}}, k)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

const (
	refusedDenied = secretd.Version + " REFUSED denied\n"
	chainReq      = secretd.Version + " API-CHAIN 0\n"
)

func TestPeerRefused(t *testing.T) {
	v := &fakeVault{}
	b := serve(t, v, self+1, nil)
	// Refusé sans rien lire : même sans requête, même sans fin d'écriture.
	for _, in := range []string{"", chainReq, "n'importe quoi"} {
		if got := b.raw(t, in, false); got != refusedDenied {
			t.Fatalf("%q : %q", in, got)
		}
	}
	if l := b.log(); strings.Count(l, "level=alert") != 3 || !strings.Contains(l, "event=secretd.refused level=alert reason=denied enclave=system uid=") {
		t.Fatalf("audit :\n%s", l)
	}
	// Identité illisible : refus.
	b = serve(t, v, self, func(s *Server) {
		s.peerOf = func(*net.UnixConn) (peer, error) { return peer{}, errors.New("x") }
	})
	if got := b.raw(t, chainReq, true); got != refusedDenied {
		t.Fatalf("%q", got)
	}
}

// Le noyau rend l'identité et le processus de l'appelant.
func TestPeerIdentity(t *testing.T) {
	b := serve(t, &fakeVault{}, self, nil)
	if got := b.raw(t, chainReq, true); !strings.Contains(got, " OK ") {
		t.Fatalf("%q", got)
	}
	if want := fmt.Sprintf("uid=%d pid=%d", self, os.Getpid()); !strings.Contains(b.log(), want) {
		t.Fatalf("%q absent de :\n%s", want, b.log())
	}
}

func TestPolicyDefaultDeny(t *testing.T) {
	p := APIPolicy(600)
	for _, s := range []Subject{{EnclaveSystem, 0}, {EnclaveSystem, 601}, {"mgmt", 600}, {"", 600}} {
		if p.Knows(s) || p.Allows(s, secretd.OpAPIChain) {
			t.Errorf("%+v admis", s)
		}
	}
	if !p.Allows(Subject{EnclaveSystem, 600}, secretd.OpAPICert) || p.Allows(Subject{EnclaveSystem, 600}, "KEK") {
		t.Error("politique de l'API")
	}
	// Un appelant connu n'a que ses opérations.
	v := &fakeVault{}
	b := serve(t, v, self, func(s *Server) { s.policy = Policy{{EnclaveSystem, self}: {secretd.OpAPIChain}} })
	if got := b.raw(t, secretd.Version+" API-CERT 1\nx", true); got != refusedDenied || v.certs != 0 {
		t.Fatalf("%q", got)
	}
	if !strings.Contains(b.log(), "op=API-CERT") {
		t.Fatalf("audit :\n%s", b.log())
	}
}

func TestHostileRequests(t *testing.T) {
	v := &fakeVault{}
	b := serve(t, v, self, func(s *Server) { s.timeout = 300 * time.Millisecond })
	refused := func(r string) string { return secretd.Version + " REFUSED " + r + "\n" }
	for in, want := range map[string]string{
		"":                                   refused("malformed"),
		"GET / HTTP/1.1\r\n\r\n":             refused("malformed"),
		"CLOISON-SECRETD/9 API-CHAIN 0\n":    refused("version"),
		secretd.Version + " KEK 0\n":         refused("operation"),
		secretd.Version + " API-CHAIN 1\nx":  refused("malformed"),
		secretd.Version + " API-CERT 3\nabc": refused("csr"),
		chainReq + chainReq:                  refused("malformed"),
		chainReq:                             string(secretd.EncodeOK([]byte("interracine"))),
	} {
		if got := b.raw(t, in, true); got != want {
			t.Errorf("%q : %q, attendu %q", in, got, want)
		}
	}
	// Trop long : lecture bornée, puis refus ; muet : coupé au délai.
	if got := b.raw(t, strings.Repeat("A", 1<<16), true); got != "" && got != refused("malformed") {
		t.Errorf("trop long : %q", got)
	}
	start := time.Now()
	_ = b.raw(t, secretd.Version+" API-CHAIN", false)
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("appelant muet gardé %v", d)
	}
	if v.certs != 0 {
		t.Fatal("émission sur requête hostile")
	}
	if strings.Contains(b.log(), "KEK") {
		t.Fatal("texte de l'appelant recopié au journal")
	}
}

func TestCSRRefused(t *testing.T) {
	v := &fakeVault{}
	b := serve(t, v, self, nil)
	cl := &secretd.Client{Socket: b.sock}
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	weak, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, rk)
	forged := csr(t, elliptic.P384())
	forged[len(forged)-1] ^= 1
	for name, c := range map[string][]byte{"P-256": csr(t, elliptic.P256()), "RSA": weak, "signature": forged} {
		if _, err := cl.APICert(context.Background(), c); err == nil || secretd.ReasonOf(err) != secretd.ReasonCSR {
			t.Errorf("%s : %v", name, err)
		}
	}
	if v.certs != 0 {
		t.Fatal("émission sur demande refusée")
	}
}

// L'échec interne n'est dit qu'au journal du démon.
func TestInternalError(t *testing.T) {
	b := serve(t, &fakeVault{err: errors.New("détail")}, self, nil)
	body := csr(t, elliptic.P384())
	req, _ := secretd.EncodeRequest(secretd.Request{Op: secretd.OpAPICert, Body: body})
	if got := b.raw(t, string(req), true); got != secretd.Version+" ERROR internal\n" {
		t.Fatalf("%q", got)
	}
	if !strings.Contains(b.log(), "result=error") {
		t.Fatal(b.log())
	}
}

func TestConnectionsBounded(t *testing.T) {
	b := serve(t, &fakeVault{}, self, func(s *Server) { s.timeout = 2 * time.Second })
	var idle []net.Conn
	for range MaxConns {
		c, err := net.Dial("unix", b.sock)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		idle = append(idle, c)
	}
	for i := 0; len(b.srv.slots) < MaxConns; i++ {
		if i > 100 {
			t.Fatal("connexions non prises")
		}
		time.Sleep(10 * time.Millisecond)
	}
	for range 5 {
		if got := b.raw(t, chainReq, true); got != secretd.Version+" ERROR busy\n" {
			t.Fatalf("%q", got)
		}
	}
	if n := strings.Count(b.log(), "reason=busy"); n != 1 {
		t.Fatalf("%d lignes busy", n)
	}
	for _, c := range idle {
		c.Close()
	}
	for i := 0; ; i++ {
		if got := b.raw(t, chainReq, true); strings.Contains(got, " OK ") {
			break
		}
		if i > 100 {
			t.Fatal("places non rendues")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestRateLimits(t *testing.T) {
	v := &fakeVault{}
	b := serve(t, v, self, nil)
	cl := &secretd.Client{Socket: b.sock}
	c := csr(t, elliptic.P384())
	var refused int
	for range MaxCerts + 3 {
		if _, err := cl.APICert(context.Background(), c); secretd.ReasonOf(err) == secretd.ReasonRate {
			refused++
		}
	}
	if v.certs != MaxCerts || refused != 3 {
		t.Fatalf("%d émissions, %d refus", v.certs, refused)
	}
	if n := strings.Count(b.log(), "reason=rate"); n != 1 {
		t.Fatalf("%d lignes rate", n)
	}
	for range MaxRequests {
		_ = b.raw(t, chainReq, true)
	}
	if got := b.raw(t, chainReq, true); got != secretd.Version+" REFUSED rate\n" {
		t.Fatalf("%q", got)
	}
}

func TestConcurrent(t *testing.T) {
	v := &fakeVault{}
	b := serve(t, v, self, nil)
	c := csr(t, elliptic.P384())
	var wg sync.WaitGroup
	for i := range MaxConns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cl := &secretd.Client{Socket: b.sock}
			if i%2 == 0 {
				req, _ := secretd.EncodeRequest(secretd.Request{Op: secretd.OpAPICert, Body: c})
				if got := b.raw(t, string(req), true); got != string(secretd.EncodeOK([]byte("feuille"))) {
					t.Errorf("%q", got)
				}
			} else if _, err := cl.APIChain(context.Background()); err == nil {
				t.Error("chaîne factice prise pour des certificats")
			}
		}()
	}
	wg.Wait()
}
