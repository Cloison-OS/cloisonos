// SPDX-License-Identifier: BSD-2-Clause

// Package ijson analyse les corps JSON reçus par l'API selon les règles
// d'ADR-0041 : I-JSON (RFC 7493), sans aucune tolérance, et rend leur forme
// canonique (RFC 8785, JCS), seule transmise au reste de l'API (cloisonos#66).
//
// Canonical lit le corps en une passe : chaque octet est contrôlé, et la forme
// canonique est écrite au fur et à mesure (clés triées, échappements normalisés,
// aucun espace). Ce que l'appelant valide ensuite contre le schéma de la route,
// puis décode, est cette sortie et rien d'autre : le corps d'origine n'est jamais
// relu, ce qui ferme le différentiel de parseur.
//
// Le paquet encoding/json ne convient pas : il garde la dernière de deux clés en
// double, remplace l'UTF-8 invalide, compare les clés sans la casse.
// encoding/json/v2 est actif d'office en Go 1.27 (appliance), mais exige une option
// expérimentale en Go 1.26 (CI et go.mod) : ADR-0041 l'écarte dans ce cas.
//
// Règles (ADR-0041, points 2 et 3, mise en œuvre points 1 et 2) :
//   - UTF-8 valide seulement : ni BOM, ni substitut isolé, ni non-caractère
//     (RFC 7493 § 2.1), brut ou échappé ;
//   - octet nul refusé, brut ou échappé ;
//   - entiers décimaux seulement, sans -0, dans les entiers sûrs. Aucun décimal :
//     aucun champ ne peut en déclarer (paquet schema) ;
//   - racine objet, rien après elle, aucune extension de syntaxe ;
//   - clés au motif des champs de l'API, jamais en double (comparées une fois
//     décodées), jamais __proto__, constructor ni prototype ;
//   - profondeur, clés par objet et éléments par tableau bornés.
//
// Coût : linéaire en la taille du corps, au facteur MaxDepth près pour le tri des
// clés ; récursion bornée par MaxDepth ; la sortie n'est jamais plus longue que le
// corps. Une erreur ne reprend jamais une valeur reçue.
package ijson

import (
	"bytes"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Bornes d'ADR-0041 (mise en œuvre, point 1).
const (
	MaxDepth  = 16   // conteneurs imbriqués, racine comprise
	MaxKeys   = 64   // clés par objet
	MaxItems  = 1000 // éléments par tableau, sauf Options.Bulk
	MaxKeyLen = 63   // caractères d'une clé, motif ^[a-z][a-z0-9_]{0,62}$
)

// MaxSafeInt : plus grand entier sûr (RFC 7493 § 2.2) ; le plus petit est son opposé.
const MaxSafeInt = 1<<53 - 1

// Cause est la raison stable d'un refus : elle va à l'audit et aux tests, jamais
// une valeur reçue.
type Cause string

const (
	Syntax        Cause = "syntax"          // JSON mal formé, tronqué, extension non standard
	Encoding      Cause = "encoding"        // UTF-8 invalide, BOM, substitut isolé, non-caractère
	NulByte       Cause = "nul_byte"        // octet nul, brut ou échappé
	Number        Cause = "number"          // nombre hors du motif ou des entiers sûrs
	RootNotObject Cause = "root_not_object" // racine qui n'est pas un objet
	TrailingData  Cause = "trailing_data"   // données après la racine
	DuplicateKey  Cause = "duplicate_key"   // clé en double
	InvalidKey    Cause = "invalid_key"     // clé hors du motif
	PrototypeKey  Cause = "prototype_key"   // __proto__, constructor, prototype
	TooDeep       Cause = "too_deep"        // plus de MaxDepth conteneurs imbriqués
	TooManyKeys   Cause = "too_many_keys"   // plus de MaxKeys clés
	TooManyItems  Cause = "too_many_items"  // plus de MaxItems éléments
)

// Error est un refus. Pointer désigne le champ fautif (Pointer) ou, à défaut, le
// conteneur en cours de lecture ; vide pour la racine.
type Error struct {
	Cause   Cause
	Pointer string
	Detail  string
}

func (e *Error) Error() string { return string(e.Cause) + " : " + e.Detail }

// Options règle l'analyse.
type Options struct {
	// Bulk : opération groupée. Un tableau placé directement dans la racine n'est
	// alors borné que par la taille du corps ; tout autre tableau garde MaxItems.
	Bulk bool
}

// Canonical analyse data et rend sa forme canonique (RFC 8785), dans une zone
// neuve que l'appelant efface s'il y a lieu. En cas de refus, ce qui avait été
// écrit est effacé avant le retour.
func Canonical(data []byte, opt Options) ([]byte, *Error) {
	// La sortie ne dépasse jamais l'entrée : une seule allocation, donc une seule
	// copie des secrets.
	p := &parser{in: data, out: make([]byte, 0, len(data)), opt: opt}
	if err := p.root(); err != nil {
		clear(p.out[:cap(p.out)])
		clear(p.tmp[:cap(p.tmp)])
		return nil, err
	}
	clear(p.tmp[:cap(p.tmp)])
	return p.out, nil
}

// segment est une étape du chemin en cours : clé (dans out) ou rang.
type segment struct {
	from, to int // clé : out[from:to]
	index    int // tableau : rang ; -1 : clé
}

type parser struct {
	in    []byte
	pos   int
	out   []byte
	tmp   []byte // tri des clés
	opt   Options
	path  [MaxDepth]segment
	depth int // conteneurs ouverts
	segs  int // étapes valides de path
}

func (p *parser) fail(c Cause, detail string) *Error {
	return &Error{Cause: c, Pointer: p.pointer(), Detail: detail}
}

// pointer rend le chemin en cours, en fragment d'URI (RFC 6901 § 6) ; toutes ses
// clés ont déjà passé le motif, rien n'est à échapper.
func (p *parser) pointer() string {
	if p.segs == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteByte('#')
	for _, s := range p.path[:p.segs] {
		b.WriteByte('/')
		if s.index >= 0 {
			b.WriteString(strconv.Itoa(s.index))
		} else {
			b.Write(p.out[s.from:s.to])
		}
	}
	return b.String()
}

// unexpected juge l'octet courant, inattendu : octet nul et UTF-8 invalide ont
// leur propre cause, partout dans le corps.
func (p *parser) unexpected(expected string) *Error {
	if p.pos >= len(p.in) {
		return p.fail(Syntax, "JSON incomplet : "+expected+" attendu")
	}
	switch c := p.in[p.pos]; {
	case c == 0:
		return p.fail(NulByte, "octet nul refusé")
	case c >= utf8.RuneSelf:
		if r, n := utf8.DecodeRune(p.in[p.pos:]); r == utf8.RuneError && n == 1 {
			return p.fail(Encoding, "UTF-8 invalide")
		}
	}
	return p.fail(Syntax, "JSON mal formé à l'octet "+strconv.Itoa(p.pos+1)+" : "+expected+" attendu")
}

func (p *parser) space() {
	for p.pos < len(p.in) {
		switch p.in[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *parser) peek() byte { // 0 à la fin, comme pour un octet nul : aucun n'est admis
	if p.pos < len(p.in) {
		return p.in[p.pos]
	}
	return 0
}

func (p *parser) root() *Error {
	if bytes.HasPrefix(p.in, []byte("\xef\xbb\xbf")) {
		return p.fail(Encoding, "marque d'ordre des octets (BOM) refusée")
	}
	p.space()
	switch c := p.peek(); {
	case c == '{':
	case c == '[' || c == '"' || c == '-' || (c >= '0' && c <= '9') || p.literal() != "":
		return p.fail(RootNotObject, "la racine du corps est toujours un objet")
	default:
		return p.unexpected("un objet")
	}
	if err := p.object(); err != nil {
		return err
	}
	p.space()
	if p.pos < len(p.in) {
		if err := p.unexpected("la fin du corps"); err.Cause != Syntax {
			return err
		}
		return p.fail(TrailingData, "données après l'objet racine")
	}
	return nil
}

// literal rend true, false ou null s'il commence à la position courante.
func (p *parser) literal() string {
	for _, l := range [...]string{"true", "false", "null"} {
		if len(p.in)-p.pos >= len(l) && string(p.in[p.pos:p.pos+len(l)]) == l {
			return l
		}
	}
	return ""
}

func (p *parser) value() *Error {
	switch c := p.peek(); {
	case c == '"':
		return p.string()
	case c == '{':
		return p.object()
	case c == '[':
		return p.array()
	case c == '-' || (c >= '0' && c <= '9'):
		return p.number()
	}
	l := p.literal()
	if l == "" {
		return p.unexpected("une valeur")
	}
	p.out = append(p.out, l...)
	p.pos += len(l)
	return nil
}

// open entre dans un conteneur, dont le premier octet est l'octet courant.
func (p *parser) open() *Error {
	if p.depth == MaxDepth {
		return p.fail(TooDeep, strconv.Itoa(MaxDepth)+" niveaux d'imbrication au plus")
	}
	p.depth++
	p.out = append(p.out, p.in[p.pos])
	p.pos++
	return nil
}

func (p *parser) close(c byte) {
	p.depth--
	p.out = append(p.out, c)
	p.pos++
}

func (p *parser) array() *Error {
	limited := !p.opt.Bulk || p.depth != 1
	if err := p.open(); err != nil {
		return err
	}
	at := p.segs
	p.space()
	if p.peek() == ']' {
		p.close(']')
		return nil
	}
	for i := 0; ; i++ {
		if limited && i == MaxItems {
			return p.fail(TooManyItems, strconv.Itoa(MaxItems)+" éléments au plus")
		}
		p.path[at], p.segs = segment{index: i}, at+1
		p.space()
		if err := p.value(); err != nil {
			return err
		}
		p.segs = at
		p.space()
		switch p.peek() {
		case ',':
			p.out = append(p.out, ',')
			p.pos++
		case ']':
			p.close(']')
			return nil
		default:
			return p.unexpected("« , » ou « ] »")
		}
	}
}

// member situe un membre dans out : clé sans guillemets, puis fin de la valeur.
type member struct{ key, keyEnd, end int }

func (p *parser) object() *Error {
	if err := p.open(); err != nil {
		return err
	}
	at := p.segs
	p.space()
	if p.peek() == '}' {
		p.close('}')
		return nil
	}
	var buf [8]member // sans allocation pour un petit objet
	members := buf[:0]
	sorted := true
	first := len(p.out)
	for {
		p.space()
		if p.peek() != '"' {
			return p.unexpected("une clé entre guillemets")
		}
		if len(members) == MaxKeys {
			return p.fail(TooManyKeys, strconv.Itoa(MaxKeys)+" clés au plus par objet")
		}
		m := member{key: len(p.out) + 1}
		if err := p.string(); err != nil {
			return err
		}
		m.keyEnd = len(p.out) - 1
		key := p.out[m.key:m.keyEnd]
		if err := p.checkKey(key); err != nil {
			return err
		}
		for _, o := range members {
			if bytes.Equal(p.out[o.key:o.keyEnd], key) {
				p.path[at], p.segs = segment{from: m.key, to: m.keyEnd, index: -1}, at+1
				return p.fail(DuplicateKey, "clé en double")
			}
		}
		if n := len(members); n > 0 && bytes.Compare(p.out[members[n-1].key:members[n-1].keyEnd], key) > 0 {
			sorted = false
		}
		p.path[at], p.segs = segment{from: m.key, to: m.keyEnd, index: -1}, at+1
		p.space()
		if p.peek() != ':' {
			return p.unexpected("« : »")
		}
		p.out = append(p.out, ':')
		p.pos++
		p.space()
		if err := p.value(); err != nil {
			return err
		}
		m.end = len(p.out)
		members = append(members, m)
		p.segs = at
		p.space()
		switch p.peek() {
		case ',':
			p.out = append(p.out, ',')
			p.pos++
		case '}':
			if !sorted {
				p.sort(first, members)
			}
			p.close('}')
			return nil
		default:
			return p.unexpected("« , » ou « } »")
		}
	}
}

// sort range les membres écrits depuis first dans l'ordre des clés. JCS trie par
// unités UTF-16 : pour des clés ASCII, seules admises, c'est l'ordre des octets.
func (p *parser) sort(first int, members []member) {
	if p.tmp == nil { // une seule zone, assez grande pour toujours : une seule à effacer
		p.tmp = make([]byte, 0, len(p.in))
	}
	p.tmp = append(p.tmp[:0], p.out[first:]...)
	at := func(m member) []byte { return p.tmp[m.key-first : m.keyEnd-first] }
	slices.SortFunc(members, func(a, b member) int { return bytes.Compare(at(a), at(b)) })
	p.out = p.out[:first]
	for i, m := range members {
		if i > 0 {
			p.out = append(p.out, ',')
		}
		p.out = append(p.out, p.tmp[m.key-1-first:m.end-first]...)
	}
}

// checkKey contrôle une clé décodée (forme canonique, sans ses guillemets) :
// motif ^[a-z][a-z0-9_]{0,62}$, hors clés de prototype.
func (p *parser) checkKey(key []byte) *Error {
	bad := func(c Cause, detail string) *Error {
		return &Error{Cause: c, Pointer: KeyPointer(p.pointer(), key), Detail: detail}
	}
	switch string(key) {
	case "__proto__", "constructor", "prototype":
		return bad(PrototypeKey, "clé interdite")
	}
	ok := len(key) > 0 && len(key) <= MaxKeyLen && key[0] >= 'a' && key[0] <= 'z'
	for _, c := range key {
		ok = ok && (c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_')
	}
	if !ok {
		return bad(InvalidKey, "clé hors du motif ^[a-z][a-z0-9_]{0,62}$")
	}
	return nil
}

// KeyPointer rend le pointeur d'une clé inconnue ou refusée d'un objet désigné par
// parent. Une clé de plus de MaxKeyLen octets n'est jamais rendue : le pointeur
// reste celui de l'objet. Tout octet hors des lettres, chiffres, « _ », « - » et
// « . » est échappé (RFC 6901, puis encodage pour cent d'un fragment d'URI).
func KeyPointer(parent string, key []byte) string {
	if len(key) > MaxKeyLen {
		return parent
	}
	if parent == "" {
		parent = "#"
	}
	var b strings.Builder
	b.WriteString(parent)
	b.WriteByte('/')
	const hex = "0123456789ABCDEF"
	for _, c := range key {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_', c == '-', c == '.':
			b.WriteByte(c)
		case c == '~':
			b.WriteString("~0")
		case c == '/':
			b.WriteString("~1")
		default:
			b.Write([]byte{'%', hex[c>>4], hex[c&15]})
		}
	}
	return b.String()
}

// number lit un entier : ^-?(0|[1-9][0-9]*)$, sans -0, dans les entiers sûrs.
func (p *parser) number() *Error {
	start := p.pos
	for p.pos < len(p.in) {
		c := p.in[p.pos]
		if (c < '0' || c > '9') && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && c != '-' && c != '+' && c != '.' {
			break
		}
		p.pos++
	}
	tok := p.in[start:p.pos]
	digits := bytes.TrimPrefix(tok, []byte("-"))
	ok := len(digits) > 0 && (digits[0] != '0' || len(tok) == 1)
	for _, c := range digits {
		ok = ok && c >= '0' && c <= '9'
	}
	if !ok {
		return p.fail(Number, "entier décimal attendu, sans zéro de tête, partie décimale, exposant ni -0")
	}
	// 16 chiffres au plus : la conversion ne déborde jamais.
	if n, err := strconv.ParseInt(string(digits[:min(len(digits), 17)]), 10, 64); err != nil || n > MaxSafeInt {
		return p.fail(Number, "entier hors des entiers sûrs (±9007199254740991)")
	}
	p.out = append(p.out, tok...)
	return nil
}

// string lit une chaîne et l'écrit sous sa forme canonique (RFC 8785 § 3.2.2.2).
func (p *parser) string() *Error {
	p.out = append(p.out, '"')
	p.pos++
	for {
		// Suite d'octets ASCII ordinaires : copiée d'un bloc.
		start := p.pos
		for p.pos < len(p.in) && p.in[p.pos] >= ' ' && p.in[p.pos] < utf8.RuneSelf && p.in[p.pos] != '"' && p.in[p.pos] != '\\' {
			p.pos++
		}
		p.out = append(p.out, p.in[start:p.pos]...)
		if p.pos == len(p.in) {
			return p.unexpected("un guillemet")
		}
		switch c := p.in[p.pos]; {
		case c == '"':
			p.out = append(p.out, '"')
			p.pos++
			return nil
		case c == '\\':
			if err := p.escape(); err != nil {
				return err
			}
		case c < ' ':
			return p.unexpected("un caractère de contrôle échappé")
		default:
			r, n := utf8.DecodeRune(p.in[p.pos:])
			if r == utf8.RuneError && n == 1 {
				return p.fail(Encoding, "UTF-8 invalide")
			}
			if nonCharacter(r) {
				return p.fail(Encoding, "non-caractère Unicode refusé")
			}
			p.out = append(p.out, p.in[p.pos:p.pos+n]...)
			p.pos += n
		}
	}
}

// nonCharacter : points de code réservés par Unicode, refusés par la RFC 7493 § 2.1.
func nonCharacter(r rune) bool { return r&0xfffe == 0xfffe || r >= 0xfdd0 && r <= 0xfdef }

// escape lit une séquence d'échappement et écrit le caractère qu'elle désigne.
func (p *parser) escape() *Error {
	p.pos++
	var r rune
	switch c := p.peek(); c {
	case '"', '\\', '/':
		r = rune(c)
	case 'b':
		r = '\b'
	case 'f':
		r = '\f'
	case 'n':
		r = '\n'
	case 'r':
		r = '\r'
	case 't':
		r = '\t'
	case 'u':
		var ok bool
		if r, ok = p.hex(p.pos + 1); !ok {
			return p.fail(Syntax, "échappement \\u suivi de quatre chiffres hexadécimaux attendu")
		}
		p.pos += 4
		switch {
		case r == 0:
			return p.fail(NulByte, "octet nul refusé")
		case r >= 0xdc00 && r <= 0xdfff:
			return p.fail(Encoding, "substitut isolé refusé")
		case r >= 0xd800 && r <= 0xdbff:
			low, ok := rune(0), false
			if p.pos+2 < len(p.in) && p.in[p.pos+1] == '\\' && p.in[p.pos+2] == 'u' {
				low, ok = p.hex(p.pos + 3)
			}
			if !ok || low < 0xdc00 || low > 0xdfff {
				return p.fail(Encoding, "substitut isolé refusé")
			}
			r = (r-0xd800)<<10 + (low - 0xdc00) + 0x10000
			p.pos += 6
		}
		if nonCharacter(r) {
			return p.fail(Encoding, "non-caractère Unicode refusé")
		}
	default:
		return p.unexpected("un échappement valide")
	}
	p.pos++
	switch r {
	case '"', '\\':
		p.out = append(p.out, '\\', byte(r))
	case '\b':
		p.out = append(p.out, '\\', 'b')
	case '\f':
		p.out = append(p.out, '\\', 'f')
	case '\n':
		p.out = append(p.out, '\\', 'n')
	case '\r':
		p.out = append(p.out, '\\', 'r')
	case '\t':
		p.out = append(p.out, '\\', 't')
	default:
		if r < ' ' {
			const hex = "0123456789abcdef"
			p.out = append(p.out, '\\', 'u', '0', '0', hex[r>>4], hex[r&15])
		} else {
			p.out = utf8.AppendRune(p.out, r)
		}
	}
	return nil
}

// hex lit quatre chiffres hexadécimaux à la position i.
func (p *parser) hex(i int) (rune, bool) {
	if i+4 > len(p.in) {
		return 0, false
	}
	var r rune
	for _, c := range p.in[i : i+4] {
		switch {
		case c >= '0' && c <= '9':
			c -= '0'
		case c >= 'a' && c <= 'f':
			c -= 'a' - 10
		case c >= 'A' && c <= 'F':
			c -= 'A' - 10
		default:
			return 0, false
		}
		r = r<<4 | rune(c)
	}
	return r, true
}
