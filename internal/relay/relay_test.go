// SPDX-License-Identifier: BSD-2-Clause

package relay

import (
	"bufio"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/proxyproto"
)

func ipnet(s string) net.Addr {
	ip, n, _ := net.ParseCIDR(s)
	n.IP = ip
	return n
}

func TestListenAddrs(t *testing.T) {
	got := ListenAddrs([]net.Addr{
		ipnet("10.0.3.15/24"), ipnet("45.13.156.9/29"), ipnet("127.0.0.1/8"),
		ipnet("fd00:3::15/64"), ipnet("fe80::1/64"), ipnet("2001:db8::1/64"), ipnet("0.0.0.0/0"),
	}, "vtnet1")
	want := []string{"10.0.3.15", "fd00:3::15", "fe80::1%vtnet1"}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Fatalf("%d : %v au lieu de %s", i, got[i], want[i])
		}
	}
}

func TestValidate(t *testing.T) {
	ok := Server{Upstream: "/x", MaxConns: 10, MaxPerOrigin: 5, Idle: time.Minute, Lifetime: time.Minute}
	if ok.Validate() != nil {
		t.Fatal("réglages valides refusés")
	}
	for name, s := range map[string]*Server{
		"sans socket":            &Server{MaxConns: 10, MaxPerOrigin: 5, Idle: time.Minute, Lifetime: time.Minute},
		"plafond trop haut":      &Server{Upstream: "/x", MaxConns: 5000, MaxPerOrigin: 5, Idle: time.Minute, Lifetime: time.Minute},
		"par origine > global":   &Server{Upstream: "/x", MaxConns: 4, MaxPerOrigin: 5, Idle: time.Minute, Lifetime: time.Minute},
		"inactivité trop longue": &Server{Upstream: "/x", MaxConns: 10, MaxPerOrigin: 5, Idle: time.Hour, Lifetime: time.Minute},
		"premier octet > inactivité": &Server{Upstream: "/x", MaxConns: 10, MaxPerOrigin: 5, Idle: time.Minute,
			Start: 2 * time.Minute, Lifetime: time.Minute},
		"premier octet négatif": &Server{Upstream: "/x", MaxConns: 10, MaxPerOrigin: 5, Idle: time.Minute,
			Start: -time.Second, Lifetime: time.Minute},
	} {
		if s.Validate() == nil {
			t.Errorf("%s : accepté", name)
		}
	}
}

// Connexion dont l'origine est réécrite (simule un client des plages d'administration).
type fakeConn struct {
	net.Conn
	remote net.Addr
}

func (c *fakeConn) RemoteAddr() net.Addr { return c.remote }
func (c *fakeConn) CloseWrite() error    { return c.Conn.(*net.TCPConn).CloseWrite() }

type fakeListener struct {
	net.Listener
	remote net.Addr
}

func (l *fakeListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &fakeConn{Conn: c, remote: l.remote}, nil
}

// API factice : lit l'en-tête PROXY, le renvoie sur headers, puis répond en écho.
func fakeAPI(t *testing.T) (string, chan proxyproto.Header) {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "api.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	headers := make(chan proxyproto.Header, 16)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				h, err := proxyproto.Read(c)
				if err != nil {
					return
				}
				headers <- h
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	return sock, headers
}

func start(t *testing.T, s *Server, origin string) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go s.Serve(&fakeListener{Listener: l, remote: net.TCPAddrFromAddrPort(netip.MustParseAddrPort(origin))})
	return l.Addr().String()
}

func newServer(sock string) *Server {
	return &Server{Upstream: sock, MaxConns: 8, MaxPerOrigin: 2, Idle: time.Second,
		Lifetime: time.Minute, DialTimeout: time.Second}
}

func TestRelaysWithProxyHeader(t *testing.T) {
	sock, headers := fakeAPI(t)
	s := newServer(sock)
	addr := start(t, s, "10.0.3.2:51000")
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write([]byte("bonjour\n"))
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil || line != "bonjour\n" {
		t.Fatalf("écho : %q %v", line, err)
	}
	h := <-headers
	if h.Source != netip.MustParseAddrPort("10.0.3.2:51000") {
		t.Fatalf("source PROXY : %v", h.Source)
	}
	if s.Served() != 1 {
		t.Fatalf("servies : %d", s.Served())
	}
}

func TestHalfClose(t *testing.T) {
	sock, _ := fakeAPI(t)
	addr := start(t, newServer(sock), "192.168.1.9:40000")
	c, _ := net.Dial("tcp", addr)
	defer c.Close()
	_, _ = c.Write([]byte("fin"))
	_ = c.(*net.TCPConn).CloseWrite()
	b, err := io.ReadAll(c)
	if err != nil || string(b) != "fin" {
		t.Fatalf("après demi-fermeture : %q %v", b, err)
	}
}

func TestRejectsPublicOrigin(t *testing.T) {
	sock, headers := fakeAPI(t)
	s := newServer(sock)
	addr := start(t, s, "203.0.113.5:40000")
	c, _ := net.Dial("tcp", addr)
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil || strings.Contains(err.Error(), "timeout") {
		t.Fatalf("connexion publique non coupée : %v", err)
	}
	select {
	case <-headers:
		t.Fatal("API contactée pour une origine publique")
	case <-time.After(200 * time.Millisecond):
	}
	if r := s.Rejections(); r[RejectOrigin] != 1 {
		t.Fatalf("refus : %v", r)
	}
	if r := s.Rejections(); len(r) != 0 {
		t.Fatalf("compteurs non remis à zéro : %v", r)
	}
}

func TestPerOriginLimit(t *testing.T) {
	sock, headers := fakeAPI(t)
	s := newServer(sock)
	addr := start(t, s, "10.1.1.1:40000")
	var open []net.Conn
	for i := 0; i < 2; i++ {
		c, _ := net.Dial("tcp", addr)
		open = append(open, c)
		<-headers
	}
	c, _ := net.Dial("tcp", addr)
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil || strings.Contains(err.Error(), "timeout") {
		t.Fatalf("3e connexion de la même origine non coupée : %v", err)
	}
	if r := s.Rejections(); r[RejectPerOrig] != 1 {
		t.Fatalf("refus : %v", r)
	}
	for _, o := range open {
		o.Close()
	}
}

func TestIdleTimeout(t *testing.T) {
	sock, headers := fakeAPI(t)
	addr := start(t, newServer(sock), "172.16.0.9:40000")
	c, _ := net.Dial("tcp", addr)
	defer c.Close()
	<-headers
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	start := time.Now()
	_, err := c.Read(make([]byte, 1))
	if err == nil || time.Since(start) > 4*time.Second {
		t.Fatalf("connexion inactive non fermée : %v après %v", err, time.Since(start))
	}
}

func TestUpstreamDown(t *testing.T) {
	s := newServer(filepath.Join(t.TempDir(), "absent.sock"))
	addr := start(t, s, "10.0.0.1:40000")
	c, _ := net.Dial("tcp", addr)
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, _ = c.Read(make([]byte, 1))
	if r := s.Rejections(); r[RejectUpstream] != 1 {
		t.Fatalf("refus : %v", r)
	}
}

// Connexion muette : fermée au délai du premier octet (Start), bien avant
// l'inactivité ; une fois entamée, seule l'inactivité compte.
func TestStartTimeout(t *testing.T) {
	if StartTimeout != 5*time.Second {
		t.Fatalf("StartTimeout %v, 5 s décidées", StartTimeout)
	}
	sock, headers := fakeAPI(t)
	s := newServer(sock)
	s.Idle, s.Start = 3*time.Second, 300*time.Millisecond
	addr := start(t, s, "10.0.3.2:51000")
	c, _ := net.Dial("tcp", addr)
	defer c.Close()
	<-headers
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	t0 := time.Now()
	_, err := c.Read(make([]byte, 1))
	if err == nil || time.Since(t0) > 2*time.Second {
		t.Fatalf("connexion muette non fermée au premier octet : %v après %v", err, time.Since(t0))
	}
	// Entamée : un silence plus long que Start ne coupe rien.
	c2, _ := net.Dial("tcp", addr)
	defer c2.Close()
	<-headers
	_, _ = c2.Write([]byte("a"))
	time.Sleep(time.Second)
	_, _ = c2.Write([]byte("b\n"))
	_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	if line, err := bufio.NewReader(c2).ReadString('\n'); err != nil || line != "ab\n" {
		t.Fatalf("connexion entamée coupée : %q %v", line, err)
	}
	// Défaut : StartTimeout, borné par Idle.
	if d := (&Server{Idle: time.Second}).startTimeout(); d != time.Second {
		t.Fatalf("défaut borné : %v", d)
	}
	if d := (&Server{Idle: time.Minute}).startTimeout(); d != StartTimeout {
		t.Fatalf("défaut : %v", d)
	}
}
