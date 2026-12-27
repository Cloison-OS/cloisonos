// SPDX-License-Identifier: BSD-2-Clause

// Package session tient les sessions de l'API en mémoire (A15, ADR-0018) :
// jeton aléatoire de 256 bits, durée fixe (15 min par défaut, 60 au plus),
// non renouvelable, détruit à la déconnexion. Seule l'empreinte SHA-256 du jeton
// est conservée : un vidage mémoire ne livre pas de jeton utilisable.
package session

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"sync"
	"time"
)

const (
	DefaultTTL = 15 * time.Minute
	MaxTTL     = 60 * time.Minute
)

// Session décrit une session ouverte.
type Session struct {
	User         string
	Recovery     bool // second facteur : code de secours
	RecoveryLeft int
	Origin       string
	Created      time.Time
	Expires      time.Time
}

type key [sha256.Size]byte

// Store est sûr pour un usage concurrent.
type Store struct {
	ttl time.Duration
	now func() time.Time
	mu  sync.Mutex
	m   map[key]Session
}

var ErrTTL = errors.New("session : durée hors de ]0, 60 min]")

// New crée un magasin ; ttl doit être dans ]0, MaxTTL].
func New(ttl time.Duration) (*Store, error) {
	if ttl <= 0 || ttl > MaxTTL {
		return nil, ErrTTL
	}
	return &Store{ttl: ttl, now: time.Now, m: make(map[key]Session)}, nil
}

func hash(token string) key { return sha256.Sum256([]byte(token)) }

// Create ouvre une session et renvoie le jeton, à transmettre une seule fois.
func (s *Store) Create(sess Session) (string, Session) {
	var raw [32]byte
	_, _ = rand.Read(raw[:]) // ne renvoie jamais d'erreur (crypto/rand, Go ≥ 1.24)
	token := base64.RawURLEncoding.EncodeToString(raw[:])
	clear(raw[:])
	sess.Created = s.now()
	sess.Expires = sess.Created.Add(s.ttl)
	s.mu.Lock()
	s.m[hash(token)] = sess
	s.mu.Unlock()
	return token, sess
}

// Get renvoie la session d'un jeton valide et non expiré.
func (s *Store) Get(token string) (Session, bool) {
	if len(token) != 43 { // 32 octets en base64url sans bourrage
		return Session{}, false
	}
	k := hash(token)
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.m[k]
	if !ok {
		return Session{}, false
	}
	if !s.now().Before(sess.Expires) {
		delete(s.m, k)
		return Session{}, false
	}
	return sess, true
}

// Delete ferme la session d'un jeton ; vrai si elle existait.
func (s *Store) Delete(token string) bool {
	k := hash(token)
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.m[k]
	delete(s.m, k)
	return ok
}

// Purge retire les sessions expirées ; renvoie le nombre retiré.
func (s *Store) Purge() int {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for k, v := range s.m {
		if !now.Before(v.Expires) {
			delete(s.m, k)
			n++
		}
	}
	return n
}

// Len renvoie le nombre de sessions tenues.
func (s *Store) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.m)
}

// Equal compare deux jetons en temps constant (utile aux appelants).
func Equal(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

// CSRFToken dérive du jeton de session le jeton anti-CSRF de l'interface web
// (cloisonos#22) : HMAC-SHA-256 à sens unique, rien à conserver côté serveur. Le
// connaître ne donne ni le jeton de session ni son empreinte.
func CSRFToken(token string) string {
	m := hmac.New(sha256.New, []byte(token))
	m.Write([]byte("cloison-csrf-v0"))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}
