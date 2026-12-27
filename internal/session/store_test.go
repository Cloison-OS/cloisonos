// SPDX-License-Identifier: BSD-2-Clause

package session

import (
	"testing"
	"time"
)

func TestTTLBounds(t *testing.T) {
	for _, d := range []time.Duration{0, -time.Minute, 61 * time.Minute} {
		if _, err := New(d); err == nil {
			t.Errorf("%v accepté", d)
		}
	}
	for _, d := range []time.Duration{time.Minute, DefaultTTL, MaxTTL} {
		if _, err := New(d); err != nil {
			t.Errorf("%v refusé", d)
		}
	}
}

func TestLifecycle(t *testing.T) {
	s, _ := New(DefaultTTL)
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	tok, sess := s.Create(Session{User: "alice"})
	if len(tok) != 43 || sess.Expires != now.Add(15*time.Minute) {
		t.Fatalf("jeton %d car., expire %v", len(tok), sess.Expires)
	}
	if tok2, _ := s.Create(Session{User: "alice"}); tok2 == tok {
		t.Fatal("deux jetons identiques")
	}
	if got, ok := s.Get(tok); !ok || got.User != "alice" {
		t.Fatal("session introuvable")
	}
	// Altération toujours effective : le dernier caractère est remplacé par un autre.
	last := byte('A')
	if tok[42] == last {
		last = 'B'
	}
	if _, ok := s.Get(tok[:42] + string(last)); ok {
		t.Fatal("jeton altéré accepté")
	}
	now = now.Add(15 * time.Minute)
	if _, ok := s.Get(tok); ok {
		t.Fatal("session expirée acceptée")
	}
	if s.Len() != 1 {
		t.Fatalf("expirée non retirée à la lecture : %d", s.Len())
	}
	if n := s.Purge(); n != 1 || s.Len() != 0 {
		t.Fatalf("purge : %d, reste %d", n, s.Len())
	}
}

func TestDelete(t *testing.T) {
	s, _ := New(DefaultTTL)
	tok, _ := s.Create(Session{User: "bob"})
	if !s.Delete(tok) || s.Delete(tok) {
		t.Fatal("déconnexion")
	}
	if _, ok := s.Get(tok); ok {
		t.Fatal("jeton accepté après déconnexion")
	}
}

func TestStoresOnlyHash(t *testing.T) {
	s, _ := New(DefaultTTL)
	tok, _ := s.Create(Session{User: "carol"})
	for k := range s.m {
		if string(k[:]) == tok {
			t.Fatal("jeton conservé en clair")
		}
	}
}

func TestCSRFToken(t *testing.T) {
	s, _ := New(DefaultTTL)
	a, _ := s.Create(Session{User: "alice"})
	b, _ := s.Create(Session{User: "alice"})
	ca, cb := CSRFToken(a), CSRFToken(b)
	if len(ca) != 43 || ca == a || ca == cb || ca != CSRFToken(a) {
		t.Fatalf("jeton anti-CSRF : %d caractères, stable=%v, distinct=%v", len(ca), ca == CSRFToken(a), ca != cb)
	}
	// Le jeton anti-CSRF n'ouvre pas de session.
	if _, ok := s.Get(ca); ok {
		t.Fatal("jeton anti-CSRF accepté comme jeton de session")
	}
}
