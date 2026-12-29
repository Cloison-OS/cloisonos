// SPDX-License-Identifier: BSD-2-Clause

package pfd

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const anchor = "cloison/enclaves/2/tunnels/41"

func TestEncode(t *testing.T) {
	b, err := Encode("pass in\n", "LOAD", anchor)
	if err != nil || string(b) != "LOAD "+anchor+"\npass in\n" {
		t.Errorf("%q %v", b, err)
	}
	b, err = Encode("", "EXPIRE", anchor, "ovl_a", "3600")
	if err != nil || string(b) != "EXPIRE "+anchor+" ovl_a 3600\n" {
		t.Errorf("%q %v", b, err)
	}
	for name, f := range map[string]func() ([]byte, error){
		"espace dans l'ancre":     func() ([]byte, error) { return Encode("", "FLUSH", anchor+" x") },
		"fin de ligne injectée":   func() ([]byte, error) { return Encode("", "FLUSH", anchor+"\nLOAD") },
		"ancre vide":              func() ([]byte, error) { return Encode("", "FLUSH", "") },
		"ancre trop longue":       func() ([]byte, error) { return Encode("", "FLUSH", strings.Repeat("a", AnchorMax+1)) },
		"corps sans fin de ligne": func() ([]byte, error) { return Encode("pass in", "LOAD", anchor) },
		"corps trop long":         func() ([]byte, error) { return Encode(strings.Repeat("#\n", BodyMax), "LOAD", anchor) },
	} {
		if _, err := f(); err == nil {
			t.Errorf("%s : accepté", name)
		}
	}
}

func TestParse(t *testing.T) {
	if err := Parse("OK\n"); err != nil {
		t.Error(err)
	}
	var e *Error
	if err := Parse("REFUSE rule-not-generated\n"); !errors.As(err, &e) || !e.Refused || e.Reason != "rule-not-generated" {
		t.Errorf("refus : %v", err)
	}
	if err := Parse("ERROR pfctl 1 stdin:3: syntax error\n"); !errors.As(err, &e) || e.Refused || !strings.Contains(e.Reason, "syntax error") {
		t.Errorf("erreur : %v", err)
	}
	for _, s := range []string{"", "OK ", "ok\n", "REFUSE", "bruit\n"} {
		if err := Parse(s); err == nil {
			t.Errorf("%q : accepté", s)
		}
	}
}

func TestPrefixes(t *testing.T) {
	got := Prefixes([]netip.Prefix{netip.MustParsePrefix("192.0.2.9/24"), netip.MustParsePrefix("2001:db8::1/128")})
	if got != "192.0.2.0/24\n2001:db8::1/128\n" {
		t.Errorf("%q", got)
	}
}

func entry(s string) ClassEntry {
	p, not := strings.CutPrefix(s, "!")
	return ClassEntry{Prefix: netip.MustParsePrefix(p), Not: not}
}

func TestClassText(t *testing.T) {
	for _, c := range []struct {
		class   Class
		entries []string
		want    string // "refus" : refusé
	}{
		{Private, nil, ""},
		{Private, []string{"10.0.0.0/8", "fc00::/7"}, "10.0.0.0/8\nfc00::/7\n"},
		{Private, []string{"10.1.2.3/8"}, "10.0.0.0/8\n"},
		{Public, []string{"0.0.0.0/0", "::/0", "!10.0.0.0/8"}, "0.0.0.0/0\n::/0\n!10.0.0.0/8\n"},
		// Forme attendue par le helper pour les adresses IPv4 logées dans IPv6.
		{Bogon, []string{"::ffff:0:0/96", "::/128", "::102:304/128"}, "::ffff:0.0.0.0/96\n::/128\n::102:304/128\n"},
		{Private, []string{"!10.0.0.0/8"}, "refus"},
		{PublicExtended, []string{"0.0.0.0/0"}, "refus"},
		{Public, []string{"!::/0"}, "refus"},
		{Public, []string{"10.0.0.0/8", "!10.0.0.0/8"}, "refus"},
		{Private, []string{"10.0.0.0/8", "10.9.0.0/8"}, "refus"},
		{"AUTRE", nil, "refus"},
	} {
		var es []ClassEntry
		for _, s := range c.entries {
			es = append(es, entry(s))
		}
		got, err := ClassText(c.class, es)
		if (err != nil) != (c.want == "refus") || (err == nil && got != c.want) {
			t.Errorf("%s %v : %q %v", c.class, c.entries, got, err)
		}
	}
	if _, err := ClassText(Private, []ClassEntry{{}}); err == nil {
		t.Error("préfixe nul accepté")
	}
}

// fake joue cloison-pfd : il lit la requête jusqu'à la demi-fermeture, la rend à
// l'essai et répond.
func fake(t *testing.T, answer string) (string, <-chan string) {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "pfd.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	got := make(chan string, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			b, _ := io.ReadAll(c)
			got <- string(b)
			_, _ = io.WriteString(c, answer)
			c.Close()
		}
	}()
	return sock, got
}

func TestClient(t *testing.T) {
	sock, got := fake(t, "OK\n")
	c := &Client{Socket: sock, Timeout: 2 * time.Second}
	ctx := context.Background()
	steps := []struct {
		call func() error
		want string
	}{
		{func() error { return c.Check(ctx, anchor, "pass in\n") }, "CHECK " + anchor + "\npass in\n"},
		{func() error { return c.Load(ctx, anchor, "pass in\n") }, "LOAD " + anchor + "\npass in\n"},
		{func() error { return c.Flush(ctx, anchor) }, "FLUSH " + anchor + "\n"},
		{func() error { return c.Replace(ctx, anchor, "tun_a", "192.0.2.0/24\n") }, "REPLACE " + anchor + " tun_a\n192.0.2.0/24\n"},
		{func() error { return c.Expire(ctx, anchor, "ovl_a", 3600) }, "EXPIRE " + anchor + " ovl_a 3600\n"},
		{func() error { return c.LimitAnchors(ctx, 1024) }, "LIMIT anchors 1024\n"},
		{func() error { return c.SetClass(ctx, 2, "vtnet0", Private, []ClassEntry{entry("10.0.0.0/8")}) }, "CLASS 2 vtnet0 PRIVATE\n10.0.0.0/8\n"},
		{func() error { return c.SetClass(ctx, 2, "vtnet0", Bogon, nil) }, "CLASS 2 vtnet0 BOGON\n"},
	}
	for _, s := range steps {
		if err := s.call(); err != nil {
			t.Fatalf("%q : %v", s.want, err)
		}
		if g := <-got; g != s.want {
			t.Errorf("requête %q, attendu %q", g, s.want)
		}
	}
	// Champ invalide : refusé sans interroger le helper.
	var e *Error
	if err := c.Flush(ctx, anchor+"\nx"); !errors.As(err, &e) || !e.Refused {
		t.Errorf("champ invalide : %v", err)
	}
	for name, err := range map[string]error{
		"interface trop longue":      c.SetClass(ctx, 2, "abcdefghijklmn99", Private, nil),
		"interface vide":             c.SetClass(ctx, 2, "", Private, nil),
		"interface avec une espace":  c.SetClass(ctx, 2, "vt net0", Private, nil),
		"route par défaut en privé":  c.SetClass(ctx, 2, "vtnet0", Private, []ClassEntry{entry("::/0")}),
		"classe d'un autre alphabet": c.SetClass(ctx, 2, "vtnet0", "private", nil),
	} {
		if !errors.As(err, &e) || !e.Refused {
			t.Errorf("%s : %v", name, err)
		}
	}
	select {
	case g := <-got:
		t.Errorf("requête envoyée malgré le champ invalide : %q", g)
	default:
	}
}

func TestClientEchecs(t *testing.T) {
	ctx := context.Background()
	var e *Error
	sock, _ := fake(t, "REFUSE bad-anchor\n")
	if err := (&Client{Socket: sock}).Flush(ctx, anchor); !errors.As(err, &e) || !e.Refused {
		t.Errorf("refus : %v", err)
	}
	sock, _ = fake(t, "") // appelant refusé : fermeture sans réponse
	if err := (&Client{Socket: sock}).Flush(ctx, anchor); !errors.As(err, &e) || e.Refused {
		t.Errorf("sans réponse : %v", err)
	}
	if err := (&Client{Socket: filepath.Join(t.TempDir(), "absent")}).Flush(ctx, anchor); !errors.As(err, &e) || e.Refused {
		t.Errorf("helper absent : %v", err)
	}
}
