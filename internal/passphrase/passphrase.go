// SPDX-License-Identifier: BSD-2-Clause

// Package passphrase génère les phrases de passe des comptes locaux de
// l'appliance (B29, ADR-0018) : 6 groupes de 5 lettres tirées de l'alphabet des
// codes de secours, bcdefghjknprstuvx, dont les 17 lettres occupent la même
// touche en AZERTY, QWERTY et QWERTZ (ADR-0029 § 4). 30 lettres, environ
// 122 bits. Même format à chaque rotation.
//
// La phrase est rendue en []byte, jamais en string, pour pouvoir l'effacer
// (Wipe) dès qu'elle ne sert plus. Les groupes ne servent qu'à l'affichage :
// la phrase de passe du compte est la suite des 30 lettres, sans espace.
package passphrase

import (
	"crypto/subtle"
	"errors"
	"io"
)

const (
	// Alphabet : mêmes touches en AZERTY, QWERTY et QWERTZ, sans i, l, o.
	Alphabet = "bcdefghjknprstuvx"
	// Groups et GroupLen : 6 groupes de 5 lettres.
	Groups   = 6
	GroupLen = 5
	// Len : longueur de la phrase de passe, sans espace.
	Len = Groups * GroupLen
)

// limit écarte le biais du modulo : 255 = 15 × 17, seul l'octet 255 est rejeté.
const limit = 256 - 256%len(Alphabet)

// Generate tire une phrase de passe dans r (crypto/rand.Reader), sans biais :
// un octet n'est retenu que s'il est inférieur au plus grand multiple de 17.
func Generate(r io.Reader) ([]byte, error) {
	out := make([]byte, 0, Len)
	var buf [64]byte
	defer clear(buf[:])
	for len(out) < Len {
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			Wipe(out)
			return nil, err
		}
		for _, b := range buf {
			if int(b) >= limit {
				continue
			}
			out = append(out, Alphabet[int(b)%len(Alphabet)])
			if len(out) == Len {
				break
			}
		}
	}
	return out, nil
}

// Grouped rend la forme affichée : « xxxxx xxxxx xxxxx xxxxx xxxxx xxxxx ».
func Grouped(p []byte) []byte {
	out := make([]byte, 0, len(p)+len(p)/GroupLen)
	for i, c := range p {
		if i > 0 && i%GroupLen == 0 {
			out = append(out, ' ')
		}
		out = append(out, c)
	}
	return out
}

// ErrMismatch : la saisie ne correspond pas.
var ErrMismatch = errors.New("la saisie ne correspond pas")

// ErrSpaces : la saisie correspond, mais avec des espaces, que la connexion
// refuse (la phrase de passe du compte n'en a pas).
var ErrSpaces = errors.New("saisie correcte, mais avec des espaces")

// Check compare une saisie (fin de ligne retirée par l'appelant) à la phrase de
// passe, en temps constant sur la partie comparée. Une saisie qui ne diffère que
// par des espaces rend ErrSpaces.
func Check(p, typed []byte) error {
	if len(typed) == len(p) && subtle.ConstantTimeCompare(p, typed) == 1 {
		return nil
	}
	stripped := make([]byte, 0, len(typed))
	defer func() { Wipe(stripped) }()
	for _, c := range typed {
		if c != ' ' && c != '\t' {
			stripped = append(stripped, c)
		}
	}
	if len(stripped) == len(p) && subtle.ConstantTimeCompare(p, stripped) == 1 {
		return ErrSpaces
	}
	return ErrMismatch
}

// Valid dit si p a le format d'une phrase de passe : 30 lettres de l'alphabet.
func Valid(p []byte) bool {
	if len(p) != Len {
		return false
	}
	for _, c := range p {
		ok := false
		for i := 0; i < len(Alphabet); i++ {
			ok = ok || c == Alphabet[i]
		}
		if !ok {
			return false
		}
	}
	return true
}

// Wipe efface b.
func Wipe(b []byte) { clear(b) }
