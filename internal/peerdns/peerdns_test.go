// SPDX-License-Identifier: BSD-2-Clause

package peerdns

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/relay"
)

type rr struct {
	rtype uint16
	ttl   uint32
	data  []byte
}

// reply construit la réponse à q : même question, enregistrements dont le nom est
// un renvoi de compression vers la question.
func reply(q []byte, flags uint16, rrs ...rr) []byte {
	b := append([]byte(nil), q[:len(q)-11]...)
	binary.BigEndian.PutUint16(b[2:], 0x8180|flags)
	binary.BigEndian.PutUint16(b[6:], uint16(len(rrs)))
	binary.BigEndian.PutUint16(b[10:], 0)
	for _, r := range rrs {
		b = append(b, 0xc0, 12, byte(r.rtype>>8), byte(r.rtype), 0, classIN)
		b = binary.BigEndian.AppendUint32(b, r.ttl)
		b = binary.BigEndian.AppendUint16(b, uint16(len(r.data)))
		b = append(b, r.data...)
	}
	return b
}

func a4(s string) []byte  { a := netip.MustParseAddr(s).As4(); return a[:] }
func a16(s string) []byte { a := netip.MustParseAddr(s).As16(); return a[:] }

func TestValidName(t *testing.T) {
	for _, s := range []string{"pair.example.net", "pair.example.net.", "a-b.c1.fr", "xn--bcher-kva.example"} {
		if !ValidName(s) {
			t.Errorf("%q refusé", s)
		}
	}
	for _, s := range []string{"", ".", "localhost", "192.0.2.1", "1.2.3.4.5", "pair..net", "-a.net", "a-.net",
		"a_b.net", "a b.net", "pair.example.net\npass", "*", "*.example.net", "é.net",
		strings.Repeat("a", 64) + ".net", strings.Repeat("abcdefgh.", 32) + "net"} {
		if ValidName(s) {
			t.Errorf("%q accepté", s)
		}
	}
}

func TestParse(t *testing.T) {
	q, err := query(0x1234, "pair.example.net", typeA)
	if err != nil {
		t.Fatal(err)
	}
	ans, tc, err := parse(q, reply(q, 0,
		rr{typeCNAME, 300, []byte{3, 'f', 'o', 'o', 0xc0, 12}},
		rr{typeA, 120, a4("203.0.113.20")},
		rr{typeA, 60, a4("203.0.113.10")},
		rr{typeA, 600, a4("203.0.113.10")},
		rr{46, 5, []byte{1, 2, 3}}, // autre type : ignoré, durée de vie comprise
	), typeA)
	if err != nil || tc {
		t.Fatal(err, tc)
	}
	if len(ans.Addrs) != 2 || ans.Addrs[0].String() != "203.0.113.10" || ans.Addrs[1].String() != "203.0.113.20" || ans.TTL != time.Minute {
		t.Errorf("réponse : %+v", ans)
	}
	// La casse du nom peut différer dans la question rendue.
	up := reply(q, 0, rr{typeA, 30, a4("203.0.113.10")})
	up[13] = 'P'
	if _, _, err := parse(q, up, typeA); err != nil {
		t.Errorf("casse : %v", err)
	}

	q6, _ := query(7, "pair.example.net", typeAAAA)
	ans, _, err = parse(q6, reply(q6, 0, rr{typeAAAA, 1 << 31, a16("2001:db8::10")}), typeAAAA)
	if err != nil || len(ans.Addrs) != 1 || ans.Addrs[0].String() != "2001:db8::10" || ans.TTL != 0 {
		t.Errorf("AAAA : %+v %v", ans, err)
	}

	if _, _, err := parse(q, reply(q, 3), typeA); !errors.Is(err, ErrNotFound) {
		t.Errorf("NXDOMAIN : %v", err)
	}
	if _, _, err := parse(q, reply(q, 0), typeA); !errors.Is(err, ErrNotFound) {
		t.Errorf("sans donnée : %v", err)
	}
	if _, _, err := parse(q, reply(q, 0, rr{typeCNAME, 300, []byte{0}}), typeA); !errors.Is(err, ErrNotFound) {
		t.Errorf("CNAME seul : %v", err)
	}
	if _, _, err := parse(q, reply(q, 2), typeA); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("SERVFAIL : %v", err)
	}
	if _, tc, err := parse(q, reply(q, 0x0200), typeA); !tc || err != nil {
		t.Errorf("troncature : %v %v", tc, err)
	}

	good := reply(q, 0, rr{typeA, 60, a4("203.0.113.10")})
	bad := map[string][]byte{
		"vide":                   nil,
		"autre identifiant":      append([]byte{0x12, 0x35}, good[2:]...),
		"pas une réponse":        func() []byte { b := append([]byte(nil), good...); b[2] &^= 0x80; return b }(),
		"autre question":         func() []byte { b := append([]byte(nil), good...); b[13] = 'q'; return b }(),
		"autre type":             func() []byte { b := append([]byte(nil), good...); b[len(q)-11-3] = typeAAAA; return b }(),
		"adresse de 3 octets":    reply(q, 0, rr{typeA, 60, []byte{1, 2, 3}}),
		"enregistrement tronqué": good[:len(good)-2],
		"compte excessif":        func() []byte { b := append([]byte(nil), good...); b[7] = 9; return b }(),
		"AAAA à une requête A":   reply(q, 0, rr{typeA, 60, a16("2001:db8::10")}),
	}
	for name, b := range bad {
		if _, _, err := parse(q, b, typeA); err == nil || errors.Is(err, ErrNotFound) {
			t.Errorf("%s : %v", name, err)
		}
	}
}

func FuzzParse(f *testing.F) {
	q, _ := query(0x1234, "pair.example.net", typeA)
	f.Add(reply(q, 0, rr{typeA, 60, a4("203.0.113.10")}))
	f.Add(reply(q, 0, rr{typeCNAME, 300, []byte{3, 'f', 'o', 'o', 0xc0, 12}}))
	f.Add([]byte{0x12, 0x34, 0x81, 0x80})
	f.Fuzz(func(t *testing.T, resp []byte) {
		ans, _, err := parse(q, resp, typeA)
		if err == nil {
			for _, a := range ans.Addrs {
				if !a.Is4() {
					t.Fatalf("adresse d'une autre famille : %v", a)
				}
			}
		}
	})
}

// Résolveur factice sur la boucle locale : première réponse UDP tronquée, puis
// réponse complète en TCP.
func TestStub(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip("pas de boucle locale :", err)
	}
	defer pc.Close()
	ln, err := net.Listen("tcp", pc.LocalAddr().String())
	if err != nil {
		t.Skip("port TCP indisponible :", err)
	}
	defer ln.Close()
	answer := func(q []byte, udp bool) []byte {
		q = append(q[:len(q):len(q)], make([]byte, 0)...)
		name := string(q[12:])
		switch {
		case strings.HasPrefix(name, "\x05grand"):
			if udp {
				return reply(q, 0x0200)
			}
			return reply(q, 0, rr{typeA, 90, a4("203.0.113.77")})
		case strings.HasPrefix(name, "\x06absent"):
			return reply(q, 3)
		case q[len(q)-11-3] == typeAAAA:
			return reply(q, 0, rr{typeAAAA, 45, a16("2001:db8::10")})
		}
		return reply(q, 0, rr{typeA, 30, a4("203.0.113.10")})
	}
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(answer(append([]byte(nil), buf[:n]...), true), from)
		}
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			var lb [2]byte
			if _, err := io.ReadFull(c, lb[:]); err == nil {
				q := make([]byte, binary.BigEndian.Uint16(lb[:]))
				if _, err := io.ReadFull(c, q); err == nil {
					r := answer(q, false)
					_, _ = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(r))), r...))
				}
			}
			c.Close()
		}
	}()

	s := &Stub{Server: pc.LocalAddr().String(), Timeout: 2 * time.Second}
	ctx := context.Background()
	ans, err := s.Lookup(ctx, "pair.example.net", false)
	if err != nil || len(ans.Addrs) != 1 || ans.Addrs[0].String() != "203.0.113.10" || ans.TTL != 30*time.Second {
		t.Errorf("A : %+v %v", ans, err)
	}
	ans, err = s.Lookup(ctx, "pair.example.net", true)
	if err != nil || len(ans.Addrs) != 1 || ans.Addrs[0].String() != "2001:db8::10" || ans.TTL != 45*time.Second {
		t.Errorf("AAAA : %+v %v", ans, err)
	}
	ans, err = s.Lookup(ctx, "grand.example.net", false)
	if err != nil || len(ans.Addrs) != 1 || ans.Addrs[0].String() != "203.0.113.77" {
		t.Errorf("repli TCP : %+v %v", ans, err)
	}
	if _, err := s.Lookup(ctx, "absent.example.net", false); !errors.Is(err, ErrNotFound) {
		t.Errorf("nom absent : %v", err)
	}
	if _, err := s.Lookup(ctx, "pas un nom", false); err == nil {
		t.Error("nom invalide accepté")
	}
	// Par le relais DNS de mgmt : mêmes réponses, sans repli TCP.
	sock := filepath.Join(t.TempDir(), "d")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	up, err := net.Dial("udp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	go (&relay.DNS{Upstreams: []net.Conn{up}}).Serve(l)
	u := &Stub{Server: UnixPrefix + sock, Timeout: 2 * time.Second}
	if ans, err := u.Lookup(ctx, "pair.example.net", true); err != nil || len(ans.Addrs) != 1 || ans.Addrs[0].String() != "2001:db8::10" {
		t.Errorf("relais : %+v %v", ans, err)
	}
	if _, err := u.Lookup(ctx, "absent.example.net", false); !errors.Is(err, ErrNotFound) {
		t.Errorf("relais, nom absent : %v", err)
	}
	if _, err := u.Lookup(ctx, "grand.example.net", false); err == nil {
		t.Error("relais : réponse tronquée acceptée")
	}
	if _, err := (&Stub{Server: UnixPrefix + sock + "x"}).Lookup(ctx, "pair.example.net", false); err == nil {
		t.Error("relais absent : réponse inattendue")
	}
	pc.Close()
	if _, err := (&Stub{Server: pc.LocalAddr().String(), Timeout: 200 * time.Millisecond}).Lookup(ctx, "pair.example.net", false); err == nil {
		t.Error("résolveur arrêté : réponse inattendue")
	}
}
