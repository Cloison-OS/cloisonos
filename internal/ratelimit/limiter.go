// SPDX-License-Identifier: BSD-2-Clause

// Package ratelimit limite les essais de connexion par clé (compte, origine) :
// au plus Max échecs dans la fenêtre Window, puis blocage jusqu'à la fin de
// celle-ci. Le compteur vaut pour toute chaîne, compte existant ou non : il ne
// révèle donc pas quels comptes existent.
//
// Sous la concurrence, un essai se réserve avant d'être vérifié (Reserve :
// compter, puis vérifier, cloisonos#70) : la réservation compte d'avance comme
// un échec, sous le même verrou que le contrôle de la limite. Au plus Max essais
// par fenêtre atteignent donc la vérification, même en rafale simultanée ; un
// essai qui ne s'avère pas un échec rend ensuite sa réservation (Release).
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

// Reservation est un essai réservé par Reserve, compté d'avance comme un échec.
type Reservation struct {
	l     *Limiter
	k     string
	start time.Time // fenêtre de la réservation
}

// Reserve réserve un essai pour la clé : refus (ok faux, et fin de la fenêtre)
// si Max échecs ou réservations y sont déjà comptés, sinon un échec compté
// d'avance. Le contrôle et le compte se font sous le même verrou : deux appels
// simultanés ne peuvent pas prendre la même place.
func (l *Limiter) Reserve(k string) (r Reservation, ok bool, until time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	e, found := l.m[k]
	if !found || !now.Before(e.start.Add(l.Window)) {
		e = entry{start: now}
	}
	if e.fails >= l.Max {
		return Reservation{}, false, e.start.Add(l.Window)
	}
	e.fails++
	l.m[k] = e
	return Reservation{l: l, k: k, start: e.start}, true, time.Time{}
}

// Release rend la réservation : l'essai n'est pas un échec (succès, ou
// vérification impossible). Sans effet si la fenêtre de la réservation est close
// ou si la clé a été effacée depuis (Reset, Purge), et sur une réservation vide.
func (r Reservation) Release() {
	if r.l == nil {
		return
	}
	r.l.mu.Lock()
	defer r.l.mu.Unlock()
	e, ok := r.l.m[r.k]
	if !ok || !e.start.Equal(r.start) || e.fails <= 0 {
		return
	}
	if e.fails--; e.fails == 0 {
		delete(r.l.m, r.k)
		return
	}
	r.l.m[r.k] = e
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
