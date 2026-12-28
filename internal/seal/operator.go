// SPDX-License-Identifier: BSD-2-Clause

package seal

import (
	"crypto/rand"
	"encoding/binary"
	"errors"

	"golang.org/x/crypto/argon2"
)

// Argon2Params règle Argon2id.
type Argon2Params struct {
	Time    uint32 // passes
	Memory  uint32 // KiB
	Threads uint8
}

// DefaultArgon2 : deuxième jeu recommandé par la RFC 9106 (§ 4) : 3 passes,
// 64 MiB, 4 voies.
var DefaultArgon2 = Argon2Params{Time: 3, Memory: 64 * 1024, Threads: 4}

// Bornes admises : le minimum suit OWASP (19 MiB, 2 passes) ; le maximum évite
// qu'un trousseau altéré fasse réserver une mémoire démesurée.
const (
	minMemory = 19 * 1024
	maxMemory = 1 << 20 // 1 GiB
	minTime   = 2
	maxTime   = 16
)

func (p Argon2Params) valid() bool {
	return p.Time >= minTime && p.Time <= maxTime && p.Memory >= minMemory &&
		p.Memory <= maxMemory && p.Threads >= 1
}

// OperatorFactor scelle la KEK par une phrase de passe de l'opérateur
// (ADR-0015, A4.4). La phrase est étirée par Argon2id, puis la clé obtenue passe
// par HKDF-SHA-384 avec le libellé du facteur.
//
// Argon2id n'est pas un algorithme approuvé FIPS 140-3 (il vient de
// golang.org/x/crypto, hors du module FIPS de Go). Il ne sert qu'à dériver la clé
// de déverrouillage depuis la phrase de passe, pour ralentir une recherche
// exhaustive ; tout le chiffrement reste en AES-256-GCM et HKDF-SHA-384 du module.
type OperatorFactor struct {
	pass   []byte
	params Argon2Params
}

// NewOperatorFactor renvoie le facteur pour pass, copiée (Wipe l'efface).
// params sert au scellement ; au descellement, les paramètres du trousseau
// s'appliquent.
func NewOperatorFactor(pass []byte, params Argon2Params) (*OperatorFactor, error) {
	if len(pass) == 0 {
		return nil, errors.New("seal : phrase de passe vide")
	}
	if !params.valid() {
		return nil, errors.New("seal : paramètres Argon2id hors bornes")
	}
	return &OperatorFactor{pass: append([]byte(nil), pass...), params: params}, nil
}

func (*OperatorFactor) Kind() string { return KindOperator }

// Wipe efface la copie de la phrase de passe.
func (o *OperatorFactor) Wipe() { clear(o.pass) }

// En-tête : version (1), sel (16), passes (4), mémoire (4), voies (1).
const operatorHeader = 1 + 16 + 4 + 4 + 1

func (o *OperatorFactor) key(hdr []byte) ([]byte, error) {
	p := Argon2Params{
		Time:    binary.BigEndian.Uint32(hdr[17:21]),
		Memory:  binary.BigEndian.Uint32(hdr[21:25]),
		Threads: hdr[25],
	}
	if !p.valid() {
		return nil, errors.New("seal : paramètres Argon2id du trousseau hors bornes")
	}
	k := argon2.IDKey(o.pass, hdr[1:17], p.Time, p.Memory, p.Threads, KeySize)
	return k, nil
}

// Seal scelle kek ; l'en-tête (sel, paramètres) est authentifié avec le chiffré.
func (o *OperatorFactor) Seal(kek []byte) ([]byte, error) {
	hdr := make([]byte, operatorHeader)
	hdr[0] = 1
	_, _ = rand.Read(hdr[1:17])
	binary.BigEndian.PutUint32(hdr[17:21], o.params.Time)
	binary.BigEndian.PutUint32(hdr[21:25], o.params.Memory)
	hdr[25] = o.params.Threads
	k, err := o.key(hdr)
	if err != nil {
		return nil, err
	}
	defer clear(k)
	out, err := encrypt(k, labelOperator, kek, hdr)
	if err != nil {
		return nil, err
	}
	return append(hdr, out...), nil
}

// Unseal écrit la KEK dans kek, ou renvoie une erreur si la phrase est fausse.
func (o *OperatorFactor) Unseal(sealed, kek []byte) error {
	if len(sealed) < operatorHeader || sealed[0] != 1 {
		return errors.New("seal : forme scellée opérateur inconnue")
	}
	hdr := sealed[:operatorHeader]
	k, err := o.key(hdr)
	if err != nil {
		return err
	}
	defer clear(k)
	return decryptKey(kek, k, labelOperator, sealed[operatorHeader:], hdr)
}
