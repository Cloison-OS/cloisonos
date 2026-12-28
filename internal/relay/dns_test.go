// SPDX-License-Identifier: BSD-2-Clause

package relay

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"path/filepath"
	"testing"
	"time"
)

// fakeResolver répond à chaque requête par f (nil : silence).
func fakeResolver(t *testing.T, f func(q []byte) [][]byte) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			for _, r := range f(bytes.Clone(buf[:n])) {
				_, _ = pc.WriteTo(r, from)
			}
		}
	}()
	return pc.LocalAddr().String()
}

func startDNS(t *testing.T, addr string, n int, timeout time.Duration) (*DNS, string) {
	t.Helper()
	d := &DNS{Timeout: timeout}
	for range n {
		c, err := net.Dial("udp", addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		d.Upstreams = append(d.Upstreams, c)
	}
	p := filepath.Join(t.TempDir(), "d")
	l, err := net.Listen("unix", p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go d.Serve(l)
	return d, p
}

func dnsMsg(id uint16, answer bool, tail string) []byte {
	b := binary.BigEndian.AppendUint16(nil, id)
	flags := uint16(0x0100)
	if answer {
		flags |= 0x8000
	}
	b = binary.BigEndian.AppendUint16(b, flags)
	return append(append(b, make([]byte, 8)...), tail...)
}

func roundTrip(t *testing.T, path string, raw []byte) []byte {
	t.Helper()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = c.Write(raw)
	b, _ := io.ReadAll(c)
	return b
}

func framed(q []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)
}

func TestDNSRelay(t *testing.T) {
	addr := fakeResolver(t, func(q []byte) [][]byte {
		id := binary.BigEndian.Uint16(q)
		// Une réponse d'un autre identifiant et une requête renvoyée sont écartées.
		return [][]byte{dnsMsg(id+1, true, "autre"), dnsMsg(id, false, "echo"), dnsMsg(id, true, "bonne")}
	})
	_, p := startDNS(t, addr, 1, time.Second)
	for id := range uint16(5) { // réponses tardives de l'échange précédent comprises
		if got, want := roundTrip(t, p, framed(dnsMsg(id*7, false, "q"))), framed(dnsMsg(id*7, true, "bonne")); !bytes.Equal(got, want) {
			t.Fatalf("réponse %q, attendu %q", got, want)
		}
	}
}

func TestDNSRelayRefuses(t *testing.T) {
	asked := make(chan struct{}, 10)
	addr := fakeResolver(t, func(q []byte) [][]byte { asked <- struct{}{}; return nil })
	d, p := startDNS(t, addr, 1, 100*time.Millisecond)
	for name, raw := range map[string][]byte{
		"vide":             {0, 0},
		"trop courte":      framed(make([]byte, dnsHeader-1)),
		"trop grosse":      framed(make([]byte, DNSMaxQuery+1)),
		"déjà une réponse": framed(dnsMsg(1, true, "")),
	} {
		if got := roundTrip(t, p, raw); len(got) != 0 {
			t.Errorf("%s : réponse %q", name, got)
		}
	}
	if len(asked) != 0 {
		t.Error("requête refusée transmise au résolveur")
	}
	if n := d.Rejections()[RejectQuery]; n != 4 {
		t.Errorf("%d refus comptés", n)
	}
	// Résolveur muet : la connexion se ferme sans réponse, à l'échéance.
	if got := roundTrip(t, p, framed(dnsMsg(1, false, "q"))); len(got) != 0 {
		t.Errorf("résolveur muet : réponse %q", got)
	}
	if d.Rejections()[RejectTimeout] != 1 {
		t.Error("délai non compté")
	}
}

// Un résolveur arrêté puis relancé sur le même port sert de nouveau, sans rouvrir de socket.
func TestDNSRelayResolverRestart(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	_, p := startDNS(t, addr, 1, 200*time.Millisecond)
	pc.Close()
	for range 3 {
		if got := roundTrip(t, p, framed(dnsMsg(3, false, "q"))); len(got) != 0 {
			t.Fatalf("réponse sans résolveur : %q", got)
		}
	}
	if pc, err = net.ListenPacket("udp", addr); err != nil {
		t.Skip("port repris :", err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 512)
		n, from, err := pc.ReadFrom(buf)
		if err == nil && n > 0 {
			_, _ = pc.WriteTo(dnsMsg(9, true, "ok"), from)
		}
	}()
	if got := roundTrip(t, p, framed(dnsMsg(9, false, "q"))); !bytes.Equal(got, framed(dnsMsg(9, true, "ok"))) {
		t.Fatalf("après relance : %q", got)
	}
}
