// SPDX-License-Identifier: BSD-2-Clause

package naming

import (
	"strconv"
	"strings"
)

// Motifs des trois formes d'une désignation, pour les schémas de la spécification
// OpenAPI (cloisonos#45) et le validateur strict (cloisonos#66). Ils décrivent ce
// que ParseRef accepte, et rien de plus (test : TestPatternsMatchParseRef) ; les
// mots réservés, que NamePattern admet, sont exclus à part (Reserved).
const (
	// NamePattern : nom (A32.3), 1 à MaxNameLen caractères.
	NamePattern = `^[a-z][a-z0-9_-]{0,30}$`
	// UUIDLongPattern : UUID en forme longue, majuscules admises en entrée.
	UUIDLongPattern = `^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$`
	// UUIDShortPattern : UUID en forme courte (32 caractères hexadécimaux).
	UUIDShortPattern = `^[0-9A-Fa-f]{32}$`
)

// IDPattern rend le motif d'un identifiant numérique de 0 à max : décimal, sans
// zéro de tête, borne comprise dans le motif lui-même (une chaîne de chemin n'a
// pas de bornes numériques en JSON Schema).
func IDPattern(max uint32) string {
	n := strconv.FormatUint(uint64(max), 10)
	alts := []string{"0"}
	// Toutes les longueurs plus courtes que celle de max, sans zéro de tête.
	for l := 1; l < len(n); l++ {
		alts = append(alts, "[1-9]"+free(l-1))
	}
	// Même longueur que max : préfixe commun, chiffre inférieur, puis libre.
	if len(n) > 1 || n != "0" {
		for i := range len(n) {
			lo := byte('0')
			if i == 0 {
				lo = '1'
			}
			if n[i] > lo {
				alts = append(alts, n[:i]+class(lo, n[i]-1)+free(len(n)-i-1))
			}
		}
		alts = append(alts, n)
	}
	return "^(" + strings.Join(dedupe(alts), "|") + ")$"
}

func class(lo, hi byte) string {
	if lo == hi {
		return string(lo)
	}
	return "[" + string(lo) + "-" + string(hi) + "]"
}

func free(l int) string {
	switch l {
	case 0:
		return ""
	case 1:
		return "[0-9]"
	}
	return "[0-9]{" + strconv.Itoa(l) + "}"
}

func dedupe(s []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, v := range s {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}
