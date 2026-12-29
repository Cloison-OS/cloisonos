// SPDX-License-Identifier: BSD-2-Clause

// Package naming porte la désignation des objets (révision A32 de l'API, § 1 du
// référentiel des routes) : un objet se désigne dans son parent par son nom, par
// son UUID (forme longue ou courte) ou par son identifiant numérique, au choix,
// dans l'API comme dans la CLI et l'interface web.
//
// Les trois formes ne se recouvrent jamais : un nom commence par une lettre et
// compte 31 caractères au plus, il ne peut donc ressembler ni à un identifiant
// numérique ni à un UUID court (32 caractères hexadécimaux).
//
// Le paquet ne fait que lire et valider ; il ne dépend de rien d'autre que de la
// bibliothèque standard, pour servir aussi aux clients (CLI).
package naming

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// MaxNameLen : longueur maximale d'un nom (A32.3), qui tient dans un nom de table
// pf (PF_TABLE_NAME_SIZE moins le NUL final).
const MaxNameLen = 31

// MaxAnchorID : identifiant numérique maximal d'un objet qui porte une ancre pf
// (Enclaves, tunnels, Perimeters), sur 16 bits (A32.4). Les autres objets (clients
// nomades, comptes de service) ont un identifiant sur 32 bits.
const (
	MaxAnchorID uint32 = 1<<16 - 1
	MaxID       uint32 = 1<<32 - 1
)

// reserved : mots refusés comme noms (A32.3) : les vues et appels globaux
// (automatic, status), et les noms des collections et sous-collections du
// référentiel des routes (§ 8). À compléter avec toute collection nouvelle.
var reserved = map[string]bool{
	"automatic": true, "status": true,
	"enclaves": true, "interfaces": true, "aliases": true, "tunnels": true, "clients": true,
	"perimeters": true, "bindings": true, "service-accounts": true, "certificates": true,
}

// Reserved renvoie la liste triée des mots réservés.
func Reserved() []string {
	out := make([]string, 0, len(reserved))
	for k := range reserved {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// IsReserved dit si s est un mot réservé.
func IsReserved(s string) bool { return reserved[s] }

// Erreurs de désignation et de nom, à rendre au client (code stable de l'API
// entre parenthèses) : désignation illisible (invalid_reference), nom qui ne suit
// pas les règles (invalid_name), mot réservé (reserved_name).
var (
	ErrInvalid     = errors.New("désignation invalide")
	ErrInvalidName = errors.New("nom invalide")
	ErrReserved    = errors.New("nom réservé")
)

// CheckName valide un nom (A32.3) : 1 à 31 caractères, minuscules, chiffres, « - »
// et « _ » (non réservés de la RFC 3986), commençant par une lettre ; jamais un mot
// réservé. L'erreur enveloppe ErrInvalidName ou ErrReserved.
func CheckName(s string) error {
	switch {
	case s == "":
		return fmt.Errorf("%w : nom vide", ErrInvalidName)
	case len(s) > MaxNameLen:
		return fmt.Errorf("%w : %d caractères au plus", ErrInvalidName, MaxNameLen)
	case s[0] < 'a' || s[0] > 'z':
		return fmt.Errorf("%w : un nom commence par une lettre minuscule", ErrInvalidName)
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return fmt.Errorf("%w : minuscules, chiffres, « - » et « _ » seulement", ErrInvalidName)
		}
	}
	if reserved[s] {
		return fmt.Errorf("%w : « %s » ne peut pas servir de nom", ErrReserved, s)
	}
	return nil
}

// Kind est la forme d'une désignation.
type Kind int

const (
	None   Kind = iota // aucune désignation : tous les objets
	ByID               // identifiant numérique
	ByUUID             // UUID, rendu en forme longue minuscule
	ByName             // nom
)

// Ref est une désignation lue et validée.
type Ref struct {
	Kind Kind
	ID   uint32
	UUID string // forme longue, minuscules (ByUUID)
	Name string // ByName
}

// IsZero dit si la désignation est vide (aucun objet désigné).
func (r Ref) IsZero() bool { return r.Kind == None }

// Matches dit si l'objet (identifiant, UUID canonique, nom) est celui désigné.
// Une désignation vide désigne tout objet.
func (r Ref) Matches(id uint32, uuid, name string) bool {
	switch r.Kind {
	case ByID:
		return r.ID == id
	case ByUUID:
		return r.UUID == uuid
	case ByName:
		return r.Name == name
	}
	return true
}

// String rend la désignation sous sa forme canonique.
func (r Ref) String() string {
	switch r.Kind {
	case ByID:
		return strconv.FormatUint(uint64(r.ID), 10)
	case ByUUID:
		return r.UUID
	case ByName:
		return r.Name
	}
	return ""
}

// CanonicalUUID lit un UUID (RFC 9562) en forme longue (36 caractères, avec
// tirets) ou courte (32 caractères hexadécimaux), majuscules admises en entrée
// (RFC 9562 § 4), et le rend en forme longue, en minuscules.
func CanonicalUUID(s string) (string, bool) {
	var hex string
	switch len(s) {
	case 36:
		if s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
			return "", false
		}
		hex = s[:8] + s[9:13] + s[14:18] + s[19:23] + s[24:]
	case 32:
		hex = s
	default:
		return "", false
	}
	for i := 0; i < len(hex); i++ {
		c := hex[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return "", false
		}
	}
	h := strings.ToLower(hex)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:], true
}

// ParseRef lit la désignation d'un objet : UUID (forme longue ou courte),
// identifiant numérique (décimal, sans zéro de tête, maxID au plus), ou nom
// (CheckName). L'erreur enveloppe ErrInvalid (et ErrInvalidName si la chaîne ne
// peut être qu'un nom mal formé) ou ErrReserved.
func ParseRef(s string, maxID uint32) (Ref, error) {
	if u, ok := CanonicalUUID(s); ok {
		return Ref{Kind: ByUUID, UUID: u}, nil
	}
	if s != "" && s[0] >= '0' && s[0] <= '9' {
		n, err := strconv.ParseUint(s, 10, 32)
		if err != nil || (len(s) > 1 && s[0] == '0') {
			return Ref{}, fmt.Errorf("%w : identifiant numérique attendu (décimal, sans zéro de tête)", ErrInvalid)
		}
		if uint32(n) > maxID {
			return Ref{}, fmt.Errorf("%w : identifiant numérique hors bornes (0 à %d)", ErrInvalid, maxID)
		}
		return Ref{Kind: ByID, ID: uint32(n)}, nil
	}
	if err := CheckName(s); err != nil {
		if errors.Is(err, ErrReserved) {
			return Ref{}, err
		}
		return Ref{}, fmt.Errorf("%w : nom, UUID ou identifiant numérique attendu (%w)", ErrInvalid, err)
	}
	return Ref{Kind: ByName, Name: s}, nil
}
