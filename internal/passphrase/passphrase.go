// SPDX-License-Identifier: BSD-2-Clause

// Package passphrase génère les phrases de passe des comptes locaux de
// l'appliance (B29, ADR-0018) : 6 groupes de 5 lettres tirées de l'alphabet des
// codes de secours, bcdefghjknprstuvx, dont les 17 lettres occupent la même
// touche en AZERTY, QWERTY et QWERTZ (ADR-0029 § 4). 30 lettres, environ
// 122 bits. Même format à chaque rotation.
//
// La phrase est rendue en []byte, jamais en string, pour pouvoir l'effacer
// (Wipe) dès qu'elle ne sert plus. La phrase de passe du compte est la suite
// des 30 lettres, sans espace ; la saisie est acceptée avec ou sans les espaces
// de la forme affichée (Ungroup, helpers#16).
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

// ErrSpaces : les lettres correspondent, mais les espaces ne sont pas ceux de
// la forme groupée (un espace simple entre les groupes de 5 lettres) : refusée,
// comme à la connexion (pam_cloison_passphrase, helpers#16).
var ErrSpaces = errors.New("lettres correctes, mais espaces mal placés")

// Ungroup rend les 30 lettres si typed a exactement la forme groupée d'une
// phrase de passe (6 groupes de 5 lettres de l'alphabet, un espace simple entre
// les groupes), et typed inchangé sinon. Même règle que le module PAM
// pam_cloison_passphrase (helpers#16) : saisie acceptée avec ou sans les espaces
// d'origine, toute autre forme passe telle quelle. Le résultat est une copie à
// effacer par l'appelant quand la forme est groupée.
func Ungroup(typed []byte) []byte {
	if len(typed) != Len+Groups-1 {
		return typed
	}
	out := make([]byte, 0, Len)
	for i, c := range typed {
		if (i+1)%(GroupLen+1) == 0 {
			if c != ' ' {
				Wipe(out)
				return typed
			}
			continue
		}
		out = append(out, c)
	}
	if !Valid(out) {
		Wipe(out)
		return typed
	}
	return out
}

// Check compare une saisie (fin de ligne retirée par l'appelant) à la phrase de
// passe, en temps constant sur la partie comparée. La saisie est acceptée sans
// espaces ou avec les espaces d'origine (Ungroup) ; une saisie dont seules les
// espaces diffèrent rend ErrSpaces.
func Check(p, typed []byte) error {
	u := Ungroup(typed)
	ok := len(u) == len(p) && subtle.ConstantTimeCompare(p, u) == 1
	if len(u) != len(typed) {
		Wipe(u) // copie rendue par Ungroup
	}
	if ok {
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
