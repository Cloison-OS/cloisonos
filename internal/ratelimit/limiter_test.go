// SPDX-License-Identifier: BSD-2-Clause

package ratelimit

import (
	"sync"
	"sync/atomic"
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

// Réservation atomique (cloisonos#70) : à 9 échecs sur 10, une rafale simultanée
// n'obtient qu'une place ; les autres sont refusées jusqu'à la fin de la fenêtre.
func TestReserveConcurrent(t *testing.T) {
	l := New(10, 5*time.Minute)
	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	l.now = func() time.Time { return now }
	for i := 0; i < 9; i++ {
		l.Fail("o:192.0.2.1")
	}
	const n = 64
	var (
		wg      sync.WaitGroup
		granted atomic.Int32
		refused atomic.Int32
		res     = make(chan Reservation, n)
	)
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			r, ok, until := l.Reserve("o:192.0.2.1")
			if ok {
				granted.Add(1)
				res <- r
				return
			}
			if !until.Equal(now.Add(5 * time.Minute)) {
				t.Errorf("fin de fenêtre %v", until)
			}
			refused.Add(1)
		}()
	}
	close(start)
	wg.Wait()
	if granted.Load() != 1 || refused.Load() != n-1 {
		t.Fatalf("%d réservations accordées, %d refusées", granted.Load(), refused.Load())
	}
	if b, _ := l.Blocked("o:192.0.2.1"); !b {
		t.Fatal("réservation non comptée comme échec")
	}
	// Rendue (succès) : la place se libère.
	(<-res).Release()
	if b, _ := l.Blocked("o:192.0.2.1"); b {
		t.Fatal("réservation rendue toujours comptée")
	}
	if _, ok, _ := l.Reserve("o:192.0.2.1"); !ok {
		t.Fatal("place libérée non accordée")
	}
	if _, ok, _ := l.Reserve("o:192.0.2.1"); ok {
		t.Fatal("onzième essai accordé")
	}
	// Autre clé indépendante ; levée à la fin de la fenêtre.
	if _, ok, _ := l.Reserve("u:alice"); !ok {
		t.Fatal("autre clé refusée")
	}
	now = now.Add(5 * time.Minute)
	if _, ok, _ := l.Reserve("o:192.0.2.1"); !ok {
		t.Fatal("toujours refusé après la fenêtre")
	}
}

// Release ne rend rien d'une autre fenêtre, ni d'une clé effacée, ni deux fois de
// trop : une réservation vide est sans effet.
func TestReleaseBounds(t *testing.T) {
	l := New(2, time.Minute)
	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	l.now = func() time.Time { return now }
	old, _, _ := l.Reserve("k")
	now = now.Add(time.Minute)
	l.Fail("k")
	l.Fail("k")
	old.Release() // fenêtre close : l'échec de la nouvelle fenêtre reste compté
	if b, _ := l.Blocked("k"); !b {
		t.Fatal("réservation d'une fenêtre close rendue sur la suivante")
	}
	r, ok, _ := l.Reserve("j")
	if !ok {
		t.Fatal("réservation refusée")
	}
	l.Reset("j")
	r.Release()
	if _, found := l.m["j"]; found {
		t.Fatal("clé effacée recréée")
	}
	Reservation{}.Release()
	r, _, _ = l.Reserve("i")
	r.Release()
	if _, found := l.m["i"]; found {
		t.Fatal("entrée vide gardée après la dernière réservation rendue")
	}
}
