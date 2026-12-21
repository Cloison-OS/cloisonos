// SPDX-License-Identifier: BSD-2-Clause

package listener

import (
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
	l, err := Listen(sock, 0o660, -1)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	rejected := make(chan error, 4)
	l.Rejected = func(e error) { rejected <- e }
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
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if c.RemoteAddr().String() != "10.9.8.7:40000" {
		t.Fatalf("adresse : %v", c.RemoteAddr())
	}
	buf := make([]byte, 5)
	if _, err := c.Read(buf); err != nil || string(buf) != "suite" {
		t.Fatalf("données : %q %v", buf, err)
	}
}

func TestRejectsPublicOrigin(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "api.sock")
	l, err := Listen(sock, 0o660, -1)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	rejected := make(chan error, 1)
	l.Rejected = func(e error) { rejected <- e }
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
	if _, err := Listen(p, 0o660, -1); err == nil {
		t.Fatal("fichier ordinaire écrasé")
	}
}
