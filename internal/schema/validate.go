// SPDX-License-Identifier: BSD-2-Clause

package schema

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Cloison-OS/cloisonos/internal/ijson"
)

// MaxViolations : nombre de champs fautifs rendus (borne de errors[], RFC 9457).
const MaxViolations = 64

// dateTimeRe : date RFC 3339 en UTC, à la nanoseconde au plus. Le paquet time admet
// des écarts (heure à un chiffre) : le motif d'abord, le calendrier ensuite.
var dateTimeRe = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$`)

// Violation est un écart d'un corps à son schéma, sans jamais la valeur reçue.
type Violation struct {
	Pointer string // champ fautif, pointeur JSON en fragment d'URI
	Detail  string
	// Unknown : champ que le schéma ne prévoit pas ; refus de structure, rendu seul.
	Unknown bool
}

// Validator contrôle un corps reçu contre le schéma du type qui le portera : le
// schéma que publie la spécification, sans aucune recopie. Il s'emploie de façon
// concurrente.
type Validator struct {
	set   *Set
	root  *Schema
	res   map[*Schema]*regexp.Regexp
	enums map[*Schema]string // valeurs admises, pour l'explication
}

// NewValidator prépare le validateur du type de v, en sens Request. Un mot-clé ou
// un format qu'il ne saurait pas contrôler est une erreur : rien de ce que publie
// la spécification n'est ignoré en silence.
func NewValidator(v any) (*Validator, error) {
	val := &Validator{set: NewSet(), res: map[*Schema]*regexp.Regexp{}, enums: map[*Schema]string{}}
	root, err := val.set.Of(v, Request)
	if err != nil {
		return nil, err
	}
	val.root = root
	for name, sc := range val.set.defs {
		if err := val.prepare(sc); err != nil {
			return nil, fmt.Errorf("schéma %s : %w", name, err)
		}
	}
	return val, nil
}

func (v *Validator) prepare(sc *Schema) error {
	if sc.Const != nil || sc.AllOf != nil || sc.AnyOf != nil || sc.OneOf != nil || sc.Not != nil || sc.Open {
		return errors.New("mot-clé non pris en charge dans un corps reçu")
	}
	if sc.Format != "" && (sc.Format != "date-time" || sc.Type != "string") {
		return fmt.Errorf("format %q non pris en charge dans un corps reçu", sc.Format)
	}
	if sc.Pattern != "" {
		re, err := regexp.Compile(sc.Pattern)
		if err != nil {
			return err
		}
		v.res[sc] = re
	}
	if sc.Enum != nil {
		v.enums[sc] = "valeurs admises : " + strings.Join(sc.Enum, ", ")
	}
	if sc.Items != nil {
		if err := v.prepare(sc.Items); err != nil {
			return err
		}
	}
	for name, p := range sc.Properties {
		if err := v.prepare(p); err != nil {
			return fmt.Errorf("%s : %w", name, err)
		}
	}
	return nil
}

// Validate contrôle body, qui est toujours une sortie d'ijson.Canonical : JSON bien
// formé, sans espace, clés uniques. Il rend nil si body est conforme ; un seul écart,
// Unknown, s'il porte un champ inconnu ; sinon les valeurs refusées, MaxViolations
// au plus. L'ordre des écarts est celui des clés triées.
func (v *Validator) Validate(body []byte) []Violation {
	w := &walker{v: v, b: body}
	w.value(v.root)
	if w.unknown != nil {
		return []Violation{*w.unknown}
	}
	return w.bad
}

type walker struct {
	v       *Validator
	b       []byte
	pos     int
	path    []step // du corps à la valeur en cours
	bad     []Violation
	unknown *Violation
}

// step est une étape du chemin : clé, ou rang si key est vide.
type step struct {
	key   string
	index int
}

// pointer rend le chemin en cours. Il n'est construit que pour un écart : un corps
// de plusieurs centaines de milliers d'éléments n'en coûte aucun.
func (w *walker) pointer() string {
	var b strings.Builder
	b.WriteByte('#')
	for _, s := range w.path {
		b.WriteByte('/')
		if s.key != "" {
			b.WriteString(s.key)
		} else {
			b.WriteString(strconv.Itoa(s.index))
		}
	}
	return b.String()
}

func (w *walker) refuse(detail string) {
	if len(w.bad) < MaxViolations {
		w.bad = append(w.bad, Violation{Pointer: w.pointer(), Detail: detail})
	}
}

// Noms des types, pour l'explication.
var typeNames = map[string]string{"object": "objet attendu", "array": "tableau attendu", "string": "chaîne attendue",
	"integer": "entier attendu", "boolean": "booléen attendu"}

// value contrôle la valeur à la position courante et avance après elle. La
// récursion est bornée par la profondeur du corps (ijson.MaxDepth).
func (w *walker) value(sc *Schema) {
	if sc.Ref != "" {
		sc = w.v.set.Lookup(sc.Ref)
	}
	got := ""
	switch w.b[w.pos] {
	case '{':
		got = "object"
	case '[':
		got = "array"
	case '"':
		got = "string"
	case 't', 'f':
		got = "boolean"
	case 'n':
		got = "null" // aucun champ ne le permet (Field n'a pas de forme pour le dire)
	default:
		got = "integer"
	}
	if got != sc.Type {
		w.refuse(typeNames[sc.Type])
		w.skip()
		return
	}
	switch got {
	case "object":
		w.object(sc)
	case "array":
		w.array(sc)
	case "string":
		w.string(sc)
	case "integer":
		start := w.pos
		w.skip()
		n, err := strconv.ParseInt(string(w.b[start:w.pos]), 10, 64)
		if err != nil || n < *sc.Minimum || n > *sc.Maximum {
			w.refuse(fmt.Sprintf("entier de %d à %d attendu", *sc.Minimum, *sc.Maximum))
		}
	default:
		w.skip()
	}
}

func (w *walker) object(sc *Schema) {
	seen := map[string]bool{}
	w.pos++
	for w.b[w.pos] != '}' {
		if w.b[w.pos] == ',' {
			w.pos++
		}
		start := w.pos + 1
		w.skip()
		key := string(w.b[start : w.pos-1])
		w.pos++ // « : »
		p := sc.Properties[key]
		if p == nil {
			w.unknown = &Violation{Pointer: ijson.KeyPointer(w.pointer(), []byte(key)), Detail: "champ inconnu", Unknown: true}
			return
		}
		seen[key] = true
		w.path = append(w.path, step{key: key})
		if w.value(p); w.unknown != nil {
			return
		}
		w.path = w.path[:len(w.path)-1]
	}
	w.pos++
	for _, name := range sc.Required {
		if !seen[name] {
			w.path = append(w.path, step{key: name})
			w.refuse("champ obligatoire absent")
			w.path = w.path[:len(w.path)-1]
		}
	}
}

func (w *walker) array(sc *Schema) {
	w.pos++
	n := 0
	for ; w.b[w.pos] != ']'; n++ {
		if w.b[w.pos] == ',' {
			w.pos++
		}
		w.path = append(w.path, step{index: n})
		if w.value(sc.Items); w.unknown != nil {
			return
		}
		w.path = w.path[:len(w.path)-1]
	}
	w.pos++
	if sc.MaxItems > 0 && n > sc.MaxItems {
		w.refuse(strconv.Itoa(sc.MaxItems) + " éléments au plus")
	}
}

func (w *walker) string(sc *Schema) {
	start := w.pos
	w.skip()
	s := w.b[start+1 : w.pos-1]
	if bytes.IndexByte(s, '\\') >= 0 {
		// Copie décodée, effacée ensuite : la chaîne peut être un secret.
		s = unescape(s)
		defer clear(s)
	}
	switch {
	case sc.Enum != nil:
		for _, e := range sc.Enum {
			if string(s) == e {
				return
			}
		}
		w.refuse(w.v.enums[sc])
	case sc.Format == "date-time":
		if !dateTimeRe.Match(s) || new(time.Time).UnmarshalText(s) != nil {
			w.refuse("date RFC 3339 en UTC attendue (2006-01-02T15:04:05Z)")
		}
	case len(s) > sc.MaxBytes:
		// Octets, jamais moins que le nombre de caractères : maxLength est tenu aussi.
		w.refuse(strconv.Itoa(sc.MaxBytes) + " octets au plus")
	case utf8.RuneCount(s) < sc.MinLength:
		if sc.MinLength == 1 {
			w.refuse("valeur vide")
		} else {
			w.refuse(strconv.Itoa(sc.MinLength) + " caractères au moins")
		}
	case sc.Pattern != "" && !w.v.res[sc].Match(s):
		w.refuse("motif attendu : " + sc.Pattern)
	}
}

// skip avance après la valeur courante, sans la contrôler.
func (w *walker) skip() {
	depth := 0
	for {
		switch w.b[w.pos] {
		case '"':
			for w.pos++; w.b[w.pos] != '"'; w.pos++ {
				if w.b[w.pos] == '\\' {
					w.pos++
				}
			}
			w.pos++
		case '{', '[':
			depth++
			w.pos++
		case '}', ']':
			depth--
			w.pos++
		case ',', ':':
			w.pos++
		default: // nombre ou littéral
			for w.pos < len(w.b) && bytes.IndexByte([]byte(`,:]}`), w.b[w.pos]) < 0 {
				w.pos++
			}
		}
		if depth == 0 {
			return
		}
	}
}

// unescape décode le contenu d'une chaîne canonique (RFC 8785) : \" \\ \b \f \n \r \t
// et \u00xx seulement.
func unescape(s []byte) []byte {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			out = append(out, s[i])
			continue
		}
		i++
		switch s[i] {
		case 'b':
			out = append(out, '\b')
		case 'f':
			out = append(out, '\f')
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case 'u':
			n, _ := strconv.ParseUint(string(s[i+3:i+5]), 16, 8)
			out = append(out, byte(n))
			i += 4
		default:
			out = append(out, s[i])
		}
	}
	return out
}
