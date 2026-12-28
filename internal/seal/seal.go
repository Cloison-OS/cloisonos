// SPDX-License-Identifier: BSD-2-Clause

// Package seal tient le cache scellé de l'appliance (ADR-0015, révision du
// 2026-12-26, A3) : hiérarchie DEK → KEK → facteur de scellement.
//
//   - La DEK (32 octets) chiffre les objets du cache.
//   - La KEK (32 octets, tirée au hasard, propre à l'appliance) chiffre la DEK.
//   - Chaque facteur de scellement (KEK locale, opérateur, plus tard TPM, pair du
//     cluster, Transit) protège la KEK. Un seul facteur suffit à ouvrir le cache.
//
// Chiffrement : AES-256-GCM à nonce aléatoire de 96 bits (bibliothèque standard,
// module FIPS 140-3). Chaque clé de chiffrement est dérivée par HKDF-SHA-384, avec
// le pepper compilé en sel et un libellé d'usage distinct : une même clé ne sert
// jamais à deux usages. Le pepper ne fait que séparer les usages ; il est public
// (il est dans ce dépôt) et n'est jamais une clé à lui seul.
//
// Rotation de la KEK : deux emplacements numérotés, le courant et le précédent.
// Une rotation tire une nouvelle KEK, rechiffre la seule DEK et la range dans
// l'autre emplacement ; les objets ne sont pas rechiffrés.
//
// Rien n'est écrit en clair : le trousseau (DEK chiffrée, KEK scellées) et les
// objets sont chiffrés, en 0600 dans un répertoire 0700, par écriture atomique.
// La DEK, la KEK et la clé locale sont en mémoire verrouillée hors du tas
// (internal/lockmem), effacées dès qu'elles ne servent plus. Les clés dérivées et
// l'état d'AES, propres à la bibliothèque standard, passent par le tas le temps
// d'une opération.
//
// Tous les accès aux fichiers sont relatifs à un répertoire ouvert d'avance
// (os.Root) : le paquet fonctionne en mode capacité (Capsicum). Seul
// cloison-secretd l'embarque (cloisonos#9).
package seal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha512"
	"errors"

	"github.com/Cloison-OS/cloisonos/internal/lockmem"
)

// KeySize est la taille de la KEK, de la DEK et des clés dérivées (AES-256).
const KeySize = lockmem.SlotSize

// pepper est l'entrée fixe de HKDF (sel) : séparation des usages seulement.
// Il est public et ne change pas d'une version à l'autre (ADR-0015, A3.5).
var pepper = []byte{
	0x6e, 0x59, 0x67, 0x33, 0x29, 0x2b, 0x70, 0x09, 0xa3, 0xed, 0x53, 0x02, 0x16, 0x42, 0x83, 0x46,
	0x1f, 0xcb, 0xb9, 0x10, 0x37, 0x47, 0x73, 0x67, 0x90, 0x6f, 0xa4, 0xca, 0x5f, 0x6e, 0xd5, 0x25,
	0x37, 0x5d, 0x97, 0x2a, 0xa3, 0x78, 0x5e, 0x90, 0x3d, 0x1b, 0xbb, 0x19, 0x65, 0x1a, 0xaf, 0x3f,
}

// Libellés d'usage HKDF : un par clé dérivée.
const (
	labelDEKWrap     = "cloison/seal/v1/kek/dek-wrap"
	labelData        = "cloison/seal/v1/dek/objects"
	labelLocalFactor = "cloison/seal/v1/factor/local"
	labelOperator    = "cloison/seal/v1/factor/operator"
)

var errDecrypt = errors.New("seal : déchiffrement impossible (clé ou données altérées)")

// derive dérive la clé de l'usage label à partir de secret.
func derive(secret []byte, label string) ([]byte, error) {
	return hkdf.Key(sha512.New384, secret, pepper, label, KeySize)
}

// aead renvoie AES-256-GCM à nonce aléatoire pour la clé dérivée de secret.
func aead(secret []byte, label string) (cipher.AEAD, error) {
	k, err := derive(secret, label)
	if err != nil {
		return nil, err
	}
	defer clear(k)
	b, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(b)
}

// encrypt chiffre plain sous la clé dérivée de secret pour label, lié à ad.
// Sortie : nonce (12 octets) || chiffré || étiquette (16 octets).
func encrypt(secret []byte, label string, plain, ad []byte) ([]byte, error) {
	a, err := aead(secret, label)
	if err != nil {
		return nil, err
	}
	return a.Seal(nil, nil, plain, ad), nil
}

// decrypt inverse encrypt.
func decrypt(secret []byte, label string, sealed, ad []byte) ([]byte, error) {
	a, err := aead(secret, label)
	if err != nil {
		return nil, err
	}
	p, err := a.Open(nil, nil, sealed, ad)
	if err != nil {
		return nil, errDecrypt
	}
	return p, nil
}

// decryptKey déchiffre une clé de KeySize octets directement dans dst, sans copie
// intermédiaire dans le tas.
func decryptKey(dst, secret []byte, label string, sealed, ad []byte) error {
	a, err := aead(secret, label)
	if err != nil {
		return err
	}
	if len(dst) != KeySize || len(sealed) != KeySize+a.Overhead() {
		return errDecrypt
	}
	if _, err := a.Open(dst[:0:KeySize], nil, sealed, ad); err != nil {
		clear(dst)
		return errDecrypt
	}
	return nil
}

// newKey tire une clé de KeySize octets, en mémoire verrouillée.
func newKey() (*lockmem.Key, error) {
	k, err := lockmem.New()
	if err != nil {
		return nil, err
	}
	_, _ = rand.Read(k.Bytes()) // crypto/rand.Read ne renvoie jamais d'erreur
	return k, nil
}
