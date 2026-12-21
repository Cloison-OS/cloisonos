// SPDX-License-Identifier: BSD-2-Clause

package ratelimit

import (
	"testing"
	"time"
)

func TestLimiter(t *testing.T) {
	l := New(3, 5*time.Minute)
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	l.now = func() time.Time { return now }
	for i := 0; i < 3; i++ {
		if b, _ := l.Blocked("o:192.0.2.1"); b {
			t.Fatalf("bloqué après %d échecs", i)
		}
		l.Fail("o:192.0.2.1")
	}
	b, until := l.Blocked("o:192.0.2.1")
	if !b || !until.Equal(now.Add(5*time.Minute)) {
		t.Fatalf("non bloqué après 3 échecs (%v)", until)
	}
	if b, _ := l.Blocked("o:192.0.2.2"); b {
		t.Fatal("autre clé bloquée")
	}
	now = now.Add(5 * time.Minute)
	if b, _ := l.Blocked("o:192.0.2.1"); b {
		t.Fatal("toujours bloqué après la fenêtre")
	}
	l.Fail("u:alice")
	l.Reset("u:alice")
	l.Fail("u:alice")
	l.Fail("u:alice")
	if b, _ := l.Blocked("u:alice"); b {
		t.Fatal("remise à zéro sans effet")
	}
	now = now.Add(time.Hour)
	l.Purge()
	if len(l.m) != 0 {
		t.Fatalf("purge : %d entrées", len(l.m))
	}
}
