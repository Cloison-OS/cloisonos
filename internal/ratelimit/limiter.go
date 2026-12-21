// SPDX-License-Identifier: BSD-2-Clause

// Package ratelimit limite les essais de connexion par clé (compte, origine) :
// au plus Max échecs dans la fenêtre Window, puis blocage jusqu'à la fin de
// celle-ci. Le compteur vaut pour toute chaîne, compte existant ou non : il ne
// révèle donc pas quels comptes existent.
package ratelimit

import (
	"sync"
	"time"
)

type entry struct {
	fails int
	start time.Time
}

// Limiter est sûr pour un usage concurrent.
type Limiter struct {
	Max    int
	Window time.Duration
	now    func() time.Time
	mu     sync.Mutex
	m      map[string]entry
}

// New crée un limiteur de max échecs par fenêtre.
func New(max int, window time.Duration) *Limiter {
	return &Limiter{Max: max, Window: window, now: time.Now, m: make(map[string]entry)}
}

// Blocked indique si la clé est bloquée, et jusqu'à quand.
func (l *Limiter) Blocked(k string) (bool, time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.m[k]
	if !ok {
		return false, time.Time{}
	}
	end := e.start.Add(l.Window)
	if !l.now().Before(end) {
		delete(l.m, k)
		return false, time.Time{}
	}
	return e.fails >= l.Max, end
}

// Fail compte un échec pour la clé.
func (l *Limiter) Fail(k string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	e, ok := l.m[k]
	if !ok || !now.Before(e.start.Add(l.Window)) {
		e = entry{start: now}
	}
	e.fails++
	l.m[k] = e
}

// Reset efface la clé (après un succès).
func (l *Limiter) Reset(k string) {
	l.mu.Lock()
	delete(l.m, k)
	l.mu.Unlock()
}

// Purge retire les entrées dont la fenêtre est close.
func (l *Limiter) Purge() {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	for k, e := range l.m {
		if !now.Before(e.start.Add(l.Window)) {
			delete(l.m, k)
		}
	}
}
