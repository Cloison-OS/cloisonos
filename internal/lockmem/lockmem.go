// SPDX-License-Identifier: BSD-2-Clause

// Package lockmem garde les clés de l'appliance (KEK, DEK, clé locale) hors du tas
// de Go, dans des pages verrouillées en mémoire physique (ADR-0015, A4.6).
//
// Le ramasse-miettes de Go ne connaît pas ces pages : il ne les copie, ne les
// déplace ni ne les laisse derrière lui. mlock(2) les tient hors de la swap,
// MADV_NOCORE (FreeBSD) hors d'un vidage mémoire, minherit(2) hors d'un processus
// fils.
//
// Limite : la bibliothèque standard dérive ses clés (HKDF) et étend celles d'AES
// dans le tas ; ces copies de travail échappent au verrouillage. Elles sont
// effacées quand c'est possible, et la swap de l'appliance est chiffrée par une clé
// éphémère.
package lockmem

import (
	"errors"
	"fmt"
	"os"
	"sync"
)

// SlotSize est la taille d'un emplacement ; aucune clé n'est plus longue.
const SlotSize = 32

// arenaPages : pages réservées d'un coup. Un démon tient une clé à demeure et trois
// ou quatre de passage : une page suffit, deux laissent de la marge.
const arenaPages = 2

type arena struct {
	mem  []byte
	used []bool
}

var (
	mu     sync.Mutex
	arenas []*arena
	strict bool
)

// ErrExhausted : plus d'emplacement dans la mémoire réservée par Reserve.
var ErrExhausted = errors.New("lockmem : mémoire verrouillée épuisée")

// Reserve réserve et verrouille la mémoire des clés, et n'en admet plus d'autre
// ensuite : un verrouillage impossible est une erreur, jamais un repli. À appeler au
// démarrage, avant l'abandon des privilèges (l'appliance réserve mlock(2) à root,
// security.bsd.unprivileged_mlock=0) ; le verrouillage survit à setuid(2).
func Reserve() error {
	mu.Lock()
	defer mu.Unlock()
	a, err := newArena(true)
	if err != nil {
		return err
	}
	arenas = append([]*arena{a}, arenas...)
	strict = true
	return nil
}

func newArena(must bool) (*arena, error) {
	mem, err := mapLocked(arenaPages*os.Getpagesize(), must)
	if err != nil {
		return nil, fmt.Errorf("lockmem : %w", err)
	}
	return &arena{mem: mem, used: make([]bool, len(mem)/SlotSize)}, nil
}

// Key est une clé de SlotSize octets hors du tas.
type Key struct {
	a *arena
	i int
}

// New rend une clé nulle. Sans Reserve (essais, outils), la mémoire est verrouillée
// au mieux ; après Reserve, elle l'est toujours, ou New échoue.
func New() (*Key, error) {
	mu.Lock()
	defer mu.Unlock()
	for _, a := range arenas {
		for i, u := range a.used {
			if !u {
				a.used[i] = true
				return &Key{a: a, i: i}, nil
			}
		}
		if strict {
			return nil, ErrExhausted
		}
	}
	a, err := newArena(false)
	if err != nil {
		return nil, err
	}
	arenas = append(arenas, a)
	a.used[0] = true
	return &Key{a: a}, nil
}

// Bytes rend les octets de la clé, valables jusqu'à Destroy. Ne jamais les convertir
// en chaîne ni les ajouter à une tranche du tas.
func (k *Key) Bytes() []byte {
	if k == nil || k.a == nil {
		return nil
	}
	o := k.i * SlotSize
	return k.a.mem[o : o+SlotSize : o+SlotSize]
}

// Destroy efface la clé et rend son emplacement. Sans effet la seconde fois.
func (k *Key) Destroy() {
	if k == nil || k.a == nil {
		return
	}
	clear(k.Bytes())
	mu.Lock()
	k.a.used[k.i] = false
	k.a = nil
	mu.Unlock()
}
