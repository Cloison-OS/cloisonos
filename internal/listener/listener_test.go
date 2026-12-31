// SPDX-License-Identifier: BSD-2-Clause

package listener

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/proxyproto"
)

func TestProxyRequired(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "api.sock")
	l, err := Listen(sock, 0o660, -1, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	rejected := make(chan error, 4)
	l.Rejected = func(e error) { rejected <- e }
	accepted := make(chan net.Conn, 1)
	go func() {
		if c, err := l.Accept(); err == nil {
			accepted <- c
		}
	}()
	if fi, _ := os.Stat(sock); fi.Mode().Perm() != 0o660 {
		t.Fatalf("mode %o", fi.Mode().Perm())
	}

	// Sans en-tête : refusée, jamais livrée.
	bad, _ := net.Dial("unix", sock)
	_, _ = bad.Write([]byte("\x16\x03\x01 bonjour en clair"))
	select {
	case <-rejected:
	case <-time.After(3 * time.Second):
		t.Fatal("connexion sans en-tête non refusée")
	}
	bad.Close()

	// Avec en-tête : livrée avec l'adresse du client.
	good, _ := net.Dial("unix", sock)
	defer good.Close()
	src := netip.MustParseAddrPort("10.9.8.7:40000")
	_, _ = good.Write(append(proxyproto.Encode(src, netip.MustParseAddrPort("198.51.100.1:443")), "suite"...))
	var c net.Conn
	select {
	case c = <-accepted:
	case <-time.After(3 * time.Second):
		t.Fatal("connexion avec en-tête non livrée")
	}
	defer c.Close()
	if c.RemoteAddr().String() != "10.9.8.7:40000" || c.LocalAddr().String() != "198.51.100.1:443" {
		t.Fatalf("adresse : %v", c.RemoteAddr())
	}
	buf := make([]byte, 5)
	if _, err := c.Read(buf); err != nil || string(buf) != "suite" {
		t.Fatalf("données : %q %v", buf, err)
	}
}

func TestRejectsPublicOrigin(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "api.sock")
	l, err := Listen(sock, 0o660, -1, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	rejected := make(chan error, 1)
	l.Rejected = func(e error) { rejected <- e }
	go func() {
		if c, err := l.Accept(); err == nil {
			c.Close()
		}
	}()
	c, _ := net.Dial("unix", sock)
	defer c.Close()
	_, _ = c.Write(proxyproto.Encode(netip.MustParseAddrPort("203.0.113.9:40000"), netip.MustParseAddrPort("10.0.0.1:443")))
	select {
	case e := <-rejected:
		if !strings.Contains(e.Error(), "hors des plages") {
			t.Fatalf("motif : %v", e)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("origine publique non refusée")
	}
}

func TestRefusesNonSocket(t *testing.T) {
	p := filepath.Join(t.TempDir(), "fichier")
	_ = os.WriteFile(p, nil, 0o600)
	if _, err := Listen(p, 0o660, -1, nil); err == nil {
		t.Fatal("fichier ordinaire écrasé")
	}
}

// selfSigned : certificat de test, en mémoire.
func selfSigned(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "cloisonos"},
		DNSNames: []string{"cloisonos"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

func tlsListener(t *testing.T) (*Listener, string, *x509.CertPool, chan error) {
	t.Helper()
	cert, pool := selfSigned(t)
	sock := filepath.Join(t.TempDir(), "api.sock")
	failed := make(chan error, 8)
	l, err := Listen(sock, 0o660, -1, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	l.HandshakeFailed = func(_ net.Addr, err error) { failed <- err }
	l.Rejected = func(err error) { failed <- err }
	t.Cleanup(func() { l.Close() })
	return l, sock, pool, failed
}

var header = proxyproto.Encode(netip.MustParseAddrPort("10.9.8.7:40000"), netip.MustParseAddrPort("198.51.100.1:443"))

// Poignée de main TLS menée ici : Accept livre une connexion TLS établie, avec
// l'adresse du client.
func TestTLSHandshake(t *testing.T) {
	l, sock, pool, _ := tlsListener(t)
	raw, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_, _ = raw.Write(header)
	client := tls.Client(raw, &tls.Config{RootCAs: pool, ServerName: "cloisonos", MinVersion: tls.VersionTLS13})
	go func() {
		if client.Handshake() == nil {
			_, _ = client.Write([]byte("suite"))
		}
	}()
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	tc, ok := c.(*tls.Conn)
	if !ok || !tc.ConnectionState().HandshakeComplete {
		t.Fatalf("connexion livrée sans TLS établi : %T", c)
	}
	if c.RemoteAddr().String() != "10.9.8.7:40000" {
		t.Fatalf("adresse : %v", c.RemoteAddr())
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "suite" {
		t.Fatalf("données : %q %v", buf, err)
	}
}

// Une connexion qui n'entame pas, ou ne termine pas, sa poignée de main est
// fermée à l'échéance comptée depuis l'acceptation : le temps passé à envoyer
// l'en-tête PROXY est décompté, rien ne renouvelle le délai.
func TestHandshakeDeadline(t *testing.T) {
	if HandshakeTimeout != 5*time.Second {
		t.Fatalf("HandshakeTimeout %v, 5 s décidées", HandshakeTimeout)
	}
	handshakeTimeout = 600 * time.Millisecond
	t.Cleanup(func() { handshakeTimeout = HandshakeTimeout })
	for name, send := range map[string]func(c net.Conn){
		"muette":          func(c net.Conn) {},
		"en-tête partiel": func(c net.Conn) { _, _ = c.Write(header[:8]) },
		"sans poignée":    func(c net.Conn) { _, _ = c.Write(header) },
		"poignée entamée": func(c net.Conn) { _, _ = c.Write(header); _, _ = c.Write([]byte{0x16, 0x03, 0x01, 0x01, 0x00, 0x01}) },
		"en-tête tardif":  func(c net.Conn) { time.Sleep(400 * time.Millisecond); _, _ = c.Write(header) },
		"octet par octet": func(c net.Conn) {
			_, _ = c.Write(header)
			_, _ = c.Write([]byte{0x16, 0x03, 0x01, 0x01, 0x00})
			for i := 0; i < 20; i++ {
				time.Sleep(50 * time.Millisecond)
				if _, err := c.Write([]byte{0x01}); err != nil {
					return
				}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			l, sock, _, failed := tlsListener(t)
			go func() {
				if c, err := l.Accept(); err == nil {
					c.Close()
					t.Error("connexion livrée")
				}
			}()
			c, err := net.Dial("unix", sock)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			start := time.Now()
			send(c)
			_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
			_, err = io.Copy(io.Discard, c)
			elapsed := time.Since(start)
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				t.Fatal("connexion toujours ouverte")
			}
			if elapsed < 500*time.Millisecond || elapsed > 1500*time.Millisecond {
				t.Fatalf("fermée après %v (échéance 600 ms)", elapsed)
			}
			select {
			case <-failed:
			case <-time.After(time.Second):
				t.Fatal("échec non signalé")
			}
		})
	}
}
