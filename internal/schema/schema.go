// SPDX-License-Identifier: BSD-2-Clause

// Package schema porte les schémas des corps JSON de l'API, déclarés en Go à côté
// des types qu'ils décrivent (ADR-0041, mise en œuvre point 5) : la structure vient
// du type lui-même (champs, étiquettes json, types Go), les contraintes de chaque
// champ (motif, bornes, énumération, format, description) d'une déclaration écrite
// à côté du type, par sa méthode Schema.
//
// Une seule source pour deux usages :
//   - la spécification OpenAPI 3.1 (cloisonos#45, paquet openapi), qui reprend ces
//     schémas sans les recopier ;
//   - le validateur strict des corps reçus (Validator, validate.go), qui parcourt
//     le même arbre Schema avant tout gestionnaire (cloisonos#66).
//
// Le paquet refuse ce que l'API ne doit jamais rendre ni recevoir : nombres
// flottants, entiers au-delà des entiers sûrs (RFC 7493 § 2.2 : en chaîne),
// time.Duration (durée ISO 8601 en chaîne, ADR-0041), []byte (binaire en
// base64url, champ chaîne marqué Binary), tables, interfaces, champ sans
// déclaration, déclaration sans champ. Bibliothèque standard seulement.
package schema

import (
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Schema est un schéma JSON Schema 2020-12 (le dialecte d'OpenAPI 3.1), réduit
// aux mots-clés employés par l'API. Les champs sont rendus dans cet ordre ; les
// tables (Properties) en ordre de clés, ce qui rend la sortie stable.
type Schema struct {
	Ref                  string             `json:"$ref,omitempty"`
	Type                 string             `json:"type,omitempty"`
	Title                string             `json:"title,omitempty"`
	Description          string             `json:"description,omitempty"`
	Format               string             `json:"format,omitempty"`
	ContentEncoding      string             `json:"contentEncoding,omitempty"`
	Const                any                `json:"const,omitempty"`
	Enum                 []string           `json:"enum,omitempty"`
	Default              any                `json:"default,omitempty"`
	Pattern              string             `json:"pattern,omitempty"`
	MinLength            int                `json:"minLength,omitempty"`
	MaxLength            int                `json:"maxLength,omitempty"`
	Minimum              *int64             `json:"minimum,omitempty"`
	Maximum              *int64             `json:"maximum,omitempty"`
	Items                *Schema            `json:"items,omitempty"`
	MaxItems             int                `json:"maxItems,omitempty"`
	Properties           map[string]*Schema `json:"properties,omitempty"`
	Required             []string           `json:"required,omitempty"`
	AdditionalProperties *bool              `json:"additionalProperties,omitempty"`
	AllOf                []*Schema          `json:"allOf,omitempty"`
	AnyOf                []*Schema          `json:"anyOf,omitempty"`
	OneOf                []*Schema          `json:"oneOf,omitempty"`
	Not                  *Schema            `json:"not,omitempty"`
	// Open : objet libre, admis seulement pour le document OpenAPI rendu par l'API
	// (extension propre, que le contrôle structurel reconnaît).
	Open bool `json:"x-cloison-open,omitempty"`
	// MaxBytes : longueur maximale en octets UTF-8 d'une chaîne reçue, celle
	// qu'applique le validateur (extension propre ; maxLength compte en caractères).
	MaxBytes int `json:"x-cloison-max-bytes,omitempty"`
}

// Int rend un pointeur sur n, pour Field.Min et Field.Max.
func Int(n int64) *int64 { return &n }

// False : valeur de AdditionalProperties des objets stricts.
func False() *bool { f := false; return &f }

// Bornes des entiers sûrs (RFC 7493 § 2.2, ADR-0041) : au-delà, un nombre circule
// en chaîne décimale.
const (
	MaxSafeInt int64 = 1<<53 - 1
	MinSafeInt int64 = -MaxSafeInt
)

// DefaultMaxLength : longueur maximale par défaut d'une chaîne reçue (ADR-0041,
// mise en œuvre point 1 : 4 Kio), quand le champ n'en déclare pas de plus basse.
const DefaultMaxLength = 4096

// DefaultMaxItems : nombre maximal d'éléments d'un tableau reçu (même point), quand
// le champ n'en déclare pas d'autre. Seul le tableau d'une opération groupée peut
// en déclarer davantage.
const DefaultMaxItems = 1000

// Motifs partagés.
const (
	// UUIDPattern : UUID en forme longue, minuscules, tel que l'API le rend.
	UUIDPattern = `^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`
	// Base64URLPattern : binaire en base64url sans remplissage (RFC 4648 § 5).
	Base64URLPattern = `^[A-Za-z0-9_-]*$`
	// KeyPattern : forme de toute clé d'un objet JSON de l'API (ADR-0041, point 1).
	KeyPattern = `^[a-z][a-z0-9_]{0,62}$`
)

// Field porte les contraintes d'un champ, au-delà de ce que dit son type Go. Une
// valeur nulle ne contraint rien de plus.
type Field struct {
	Description string
	Format      string   // date-time est implicite pour time.Time ; uuid, uri, duration…
	Pattern     string   // expression rationnelle, sous-ensemble commun à RE2 et ECMA-262
	Enum        []string // liste fermée, chaînes seulement
	MinLength   int
	// MaxLength : longueur maximale. Chaîne reçue : DefaultMaxLength si 0, et comptée
	// en octets UTF-8, comme le font les helpers (cloison-authd) : une chaîne admise
	// tient toujours aussi dans maxLength, que JSON Schema compte en caractères.
	MaxLength int
	Min, Max  *int64 // entier : resserre les bornes du type Go
	MaxItems  int    // tableau
	Items     *Field // contraintes des éléments d'un tableau
	// Optional : champ facultatif bien que sans omitempty (requête : absent, il
	// prend Default).
	Optional bool
	Default  any
	// Binary : chaîne portant du binaire en base64url (RFC 7493 § 4.4, ADR-0041).
	Binary bool
}

// Object déclare le schéma d'un type struct : nom du composant, description et
// contraintes de chaque champ, par nom JSON. Tout champ JSON du type doit y
// figurer, et rien d'autre.
type Object struct {
	Name        string // nom du composant (#/components/schemas/<Name>)
	Description string
	Fields      map[string]Field
	// Open : objet libre (champs non énumérés admis). Réservé au document OpenAPI
	// rendu par l'API elle-même ; jamais pour un corps reçu.
	Open bool
}

// Declarer est implémenté par tout type struct qui circule dans un corps JSON de
// l'API. La méthode se déclare sur la valeur, à côté du type.
type Declarer interface {
	Schema() Object
}

// Direction : sens de circulation d'un type, qui règle les défauts.
type Direction int

const (
	Response Direction = iota // rendu par l'API
	Request                   // reçu par l'API : longueur maximale par défaut, jamais Open
)

// RefPrefix : préfixe des références de composants, celui d'OpenAPI.
const RefPrefix = "#/components/schemas/"

// Set rassemble les composants nommés produits à partir des types Go.
type Set struct {
	defs  map[string]*Schema
	names map[reflect.Type]string
	dirs  map[string]Direction
}

// NewSet rend un ensemble vide.
func NewSet() *Set {
	return &Set{defs: map[string]*Schema{}, names: map[reflect.Type]string{}, dirs: map[string]Direction{}}
}

// Components rend les composants, par nom.
func (s *Set) Components() map[string]*Schema { return s.defs }

// Lookup rend le composant d'une référence (#/components/schemas/<nom>), ou nil.
// Le validateur s'en sert pour suivre les $ref.
func (s *Set) Lookup(ref string) *Schema {
	name, ok := strings.CutPrefix(ref, RefPrefix)
	if !ok {
		return nil
	}
	return s.defs[name]
}

// Add enregistre un composant écrit à la main (variantes d'un type, par exemple).
func (s *Set) Add(name string, sc *Schema) error {
	if _, dup := s.defs[name]; dup {
		return fmt.Errorf("schéma %s : nom déjà pris", name)
	}
	s.defs[name] = sc
	return nil
}

// Of rend la référence du composant de v (valeur ou pointeur d'un type struct
// qui implémente Declarer), en l'enregistrant avec les types qu'il contient.
func (s *Set) Of(v any, d Direction) (*Schema, error) {
	t := reflect.TypeOf(v)
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t == nil || t.Kind() != reflect.Struct {
		return nil, errors.New("schéma : la racine d'un corps est toujours un objet (RFC 7493 § 4.1)")
	}
	return s.typ(t, d, Field{})
}

var (
	timeType     = reflect.TypeFor[time.Time]()
	durationType = reflect.TypeFor[time.Duration]()
)

// typ rend le schéma d'un type Go, contraint par f.
func (s *Set) typ(t reflect.Type, d Direction, f Field) (*Schema, error) {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch {
	case t == timeType:
		return scalar(t, &Schema{Type: "string", Format: "date-time"}, d, f)
	case t == durationType:
		return nil, errors.New("time.Duration : une durée circule en chaîne ISO 8601 (ADR-0041)")
	}
	switch t.Kind() {
	case reflect.Struct:
		if f.Pattern != "" || f.Enum != nil || f.Min != nil || f.Max != nil || f.MaxItems != 0 || f.Items != nil || f.Binary {
			return nil, fmt.Errorf("%s : contrainte de valeur sur un objet", t)
		}
		ref, err := s.object(t, d)
		if err != nil {
			return nil, err
		}
		if f.Description != "" {
			// En 3.1, $ref admet des mots-clés voisins : la description du champ
			// s'ajoute à celle du composant.
			ref.Description = f.Description
		}
		return ref, nil
	case reflect.Slice, reflect.Array:
		if t.Elem().Kind() == reflect.Uint8 {
			return nil, fmt.Errorf("%s : binaire en chaîne base64url (Field.Binary), jamais []byte", t)
		}
		if f.Pattern != "" || f.Enum != nil || f.Min != nil || f.Max != nil || f.MaxLength != 0 || f.Binary {
			return nil, fmt.Errorf("%s : contrainte d'élément hors de Field.Items", t)
		}
		var item Field
		if f.Items != nil {
			item = *f.Items
		}
		it, err := s.typ(t.Elem(), d, item)
		if err != nil {
			return nil, err
		}
		if d == Request && f.MaxItems == 0 {
			f.MaxItems = DefaultMaxItems
		}
		return &Schema{Type: "array", Description: f.Description, Items: it, MaxItems: f.MaxItems}, nil
	case reflect.String:
		return scalar(t, &Schema{Type: "string"}, d, f)
	case reflect.Bool:
		return scalar(t, &Schema{Type: "boolean"}, d, f)
	case reflect.Int8, reflect.Int16, reflect.Int32:
		lo, hi := int64(-1)<<(t.Bits()-1), int64(1)<<(t.Bits()-1)-1
		return scalar(t, &Schema{Type: "integer", Minimum: Int(lo), Maximum: Int(hi)}, d, f)
	case reflect.Int, reflect.Int64:
		return scalar(t, &Schema{Type: "integer", Minimum: Int(MinSafeInt), Maximum: Int(MaxSafeInt)}, d, f)
	case reflect.Uint8, reflect.Uint16, reflect.Uint32:
		return scalar(t, &Schema{Type: "integer", Minimum: Int(0), Maximum: Int(int64(1)<<t.Bits() - 1)}, d, f)
	}
	return nil, fmt.Errorf("%s : type non admis dans un corps JSON (flottant, entier de 64 bits non signé, table, interface…)", t)
}

// scalar applique f à un schéma de chaîne, de booléen ou d'entier.
func scalar(t reflect.Type, sc *Schema, d Direction, f Field) (*Schema, error) {
	if f.MaxItems != 0 || f.Items != nil {
		return nil, fmt.Errorf("%s : contrainte de tableau sur un scalaire", t)
	}
	sc.Description = f.Description
	sc.Default = f.Default
	if f.Format != "" {
		sc.Format = f.Format
	}
	switch sc.Type {
	case "string":
		if f.Min != nil || f.Max != nil {
			return nil, fmt.Errorf("%s : bornes numériques sur une chaîne", t)
		}
		if f.Pattern != "" {
			if _, err := regexp.Compile(f.Pattern); err != nil {
				return nil, fmt.Errorf("%s : motif %q : %v", t, f.Pattern, err)
			}
			if !strings.HasPrefix(f.Pattern, "^") || !strings.HasSuffix(f.Pattern, "$") {
				return nil, fmt.Errorf("%s : motif %q non ancré (^…$)", t, f.Pattern)
			}
		}
		sc.Pattern, sc.MinLength, sc.MaxLength = f.Pattern, f.MinLength, f.MaxLength
		if f.Binary {
			if f.Pattern != "" {
				return nil, fmt.Errorf("%s : Binary porte son propre motif", t)
			}
			sc.ContentEncoding, sc.Pattern = "base64url", Base64URLPattern
		}
		if f.Enum != nil {
			sc.Enum = slices.Clone(f.Enum)
		}
		if d == Request && sc.MaxLength == 0 && sc.Enum == nil && sc.Format != "date-time" {
			sc.MaxLength = DefaultMaxLength
		}
		if sc.MaxLength > DefaultMaxLength && !f.Binary {
			return nil, fmt.Errorf("%s : chaîne de plus de %d octets", t, DefaultMaxLength)
		}
		if d == Request {
			sc.MaxBytes = sc.MaxLength
		}
	case "integer":
		if f.Pattern != "" || f.Enum != nil || f.MinLength != 0 || f.MaxLength != 0 || f.Binary {
			return nil, fmt.Errorf("%s : contrainte de chaîne sur un entier", t)
		}
		if f.Min != nil {
			if *f.Min < *sc.Minimum {
				return nil, fmt.Errorf("%s : minimum %d hors du type", t, *f.Min)
			}
			sc.Minimum = Int(*f.Min)
		}
		if f.Max != nil {
			if *f.Max > *sc.Maximum {
				return nil, fmt.Errorf("%s : maximum %d hors du type", t, *f.Max)
			}
			sc.Maximum = Int(*f.Max)
		}
		if *sc.Minimum > *sc.Maximum {
			return nil, fmt.Errorf("%s : bornes inversées", t)
		}
	default:
		if f.Pattern != "" || f.Enum != nil || f.MinLength != 0 || f.MaxLength != 0 || f.Min != nil || f.Max != nil || f.Binary {
			return nil, fmt.Errorf("%s : contrainte de valeur sur un booléen", t)
		}
	}
	return sc, nil
}

// object enregistre le composant d'un type struct et rend sa référence.
func (s *Set) object(t reflect.Type, d Direction) (*Schema, error) {
	if name, ok := s.names[t]; ok {
		if s.dirs[name] != d {
			// Les défauts diffèrent selon le sens : un même type ne sert pas aux deux.
			return nil, fmt.Errorf("%s : employé dans une requête et dans une réponse", t)
		}
		return &Schema{Ref: RefPrefix + name}, nil
	}
	dec, ok := reflect.Zero(t).Interface().(Declarer)
	if !ok {
		return nil, fmt.Errorf("%s : aucune déclaration de schéma (méthode Schema)", t)
	}
	o := dec.Schema()
	if o.Name == "" || !regexp.MustCompile(`^[A-Za-z][A-Za-z0-9.]*$`).MatchString(o.Name) {
		return nil, fmt.Errorf("%s : nom de composant %q invalide", t, o.Name)
	}
	if _, dup := s.defs[o.Name]; dup {
		return nil, fmt.Errorf("%s : nom de composant %s déjà pris", t, o.Name)
	}
	if o.Open && d == Request {
		return nil, fmt.Errorf("%s : objet libre dans une requête", t)
	}
	sc := &Schema{Type: "object", Description: o.Description, Properties: map[string]*Schema{}}
	if o.Open {
		sc.Open = true
	} else {
		sc.AdditionalProperties = False()
	}
	// Réservé avant de descendre : un type récursif se référence lui-même.
	s.names[t], s.dirs[o.Name], s.defs[o.Name] = o.Name, d, sc
	seen := map[string]bool{}
	for i := range t.NumField() {
		sf := t.Field(i)
		tag := sf.Tag.Get("json")
		if tag == "-" || (!sf.IsExported() && tag == "") {
			continue
		}
		if sf.Anonymous {
			return nil, fmt.Errorf("%s.%s : champ incorporé non admis", t, sf.Name)
		}
		name, opts, _ := strings.Cut(tag, ",")
		if name == "" {
			return nil, fmt.Errorf("%s.%s : nom JSON explicite exigé", t, sf.Name)
		}
		if !regexp.MustCompile(KeyPattern).MatchString(name) {
			return nil, fmt.Errorf("%s.%s : clé %q hors du motif %s", t, sf.Name, name, KeyPattern)
		}
		f, ok := o.Fields[name]
		if !ok {
			return nil, fmt.Errorf("%s.%s : champ %q sans déclaration", t, sf.Name, name)
		}
		seen[name] = true
		ps, err := s.typ(sf.Type, d, f)
		if err != nil {
			return nil, fmt.Errorf("%s.%s : %w", t, sf.Name, err)
		}
		sc.Properties[name] = ps
		omit := slices.Contains(strings.Split(opts, ","), "omitempty") || slices.Contains(strings.Split(opts, ","), "omitzero")
		if !omit && !f.Optional && sf.Type.Kind() != reflect.Pointer {
			sc.Required = append(sc.Required, name)
		}
	}
	for name := range o.Fields {
		if !seen[name] {
			return nil, fmt.Errorf("%s : déclaration du champ %q, absent du type", t, name)
		}
	}
	slices.Sort(sc.Required)
	return &Schema{Ref: RefPrefix + o.Name}, nil
}
