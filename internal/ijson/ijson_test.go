// SPDX-License-Identifier: BSD-2-Clause

package ijson

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func nest(open, close string, n int) string {
	return strings.Repeat(open, n) + strings.Repeat(close, n)
}

func keys(n int) string {
	var b strings.Builder
	for i := range n {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `"k%d":0`, i)
	}
	return b.String()
}

func items(n int) string { return "[" + strings.TrimSuffix(strings.Repeat("0,", n), ",") + "]" }

// refused : corpus d'attaques, un cas au moins par règle d'ADR-0041. pointer : champ
// fautif attendu.
var refused = []struct {
	name, body string
	cause      Cause
	pointer    string
}{
	// Point 2 : UTF-8 exclusif.
	{"octet 0xFF", "{\"a\":\"x\xffy\"}", Encoding, "#/a"},
	{"UTF-8 sur-long", "{\"a\":\"\xc0\xaf\"}", Encoding, "#/a"},
	{"UTF-8 tronqué", "{\"a\":\"\xe2\x82\"}", Encoding, "#/a"},
	{"au-delà de U+10FFFF", "{\"a\":\"\xf4\x90\x80\x80\"}", Encoding, "#/a"},
	{"substitut encodé en UTF-8", "{\"a\":\"\xed\xa0\x80\"}", Encoding, "#/a"},
	{"UTF-8 invalide hors chaîne", "{\xff}", Encoding, ""},
	{"UTF-8 invalide dans une clé", "{\"a\xff\":1}", Encoding, ""},
	{"UTF-8 invalide après la racine", "{}\xff", Encoding, ""},
	{"BOM", "\xef\xbb\xbf{}", Encoding, ""},
	{"UTF-16", "\xff\xfe{\x00}\x00", Encoding, ""},
	{"substitut haut isolé", `{"a":"\ud800"}`, Encoding, "#/a"},
	{"substitut haut suivi de texte", `{"a":"\ud800xxxxxx"}`, Encoding, "#/a"},
	{"substitut bas isolé", `{"a":"\udc00"}`, Encoding, "#/a"},
	{"substituts inversés", `{"a":"\udc00\ud800"}`, Encoding, "#/a"},
	{"deux substituts hauts", `{"a":"\ud800\ud800"}`, Encoding, "#/a"},
	{"non-caractère U+FFFF échappé", `{"a":"\uffff"}`, Encoding, "#/a"},
	{"non-caractère U+FFFE brut", "{\"a\":\"\uFFFE\"}", Encoding, "#/a"},
	{"non-caractère U+FDD0", "{\"a\":\"\uFDD0\"}", Encoding, "#/a"},
	{"non-caractère U+1FFFF échappé", `{"a":"\ud83f\udfff"}`, Encoding, "#/a"},
	// Point 2 : octet nul.
	{"octet nul brut, valeur", "{\"a\":\"x\x00y\"}", NulByte, "#/a"},
	{"octet nul brut, clé", "{\"a\x00\":1}", NulByte, ""},
	{"octet nul hors chaîne", "{\x00}", NulByte, ""},
	{"octet nul après la racine", "{}\x00", NulByte, ""},
	{"octet nul échappé, valeur", `{"a":"x\u0000y"}`, NulByte, "#/a"},
	{"octet nul échappé, clé", `{"a\u0000":1}`, NulByte, ""},
	// Point 2 : nombres.
	{"2^53", `{"a":9007199254740992}`, Number, "#/a"},
	{"-2^53", `{"a":-9007199254740992}`, Number, "#/a"},
	{"17 chiffres", `{"a":10000000000000000}`, Number, "#/a"},
	{"nombre très long", `{"a":` + strings.Repeat("9", 5000) + `}`, Number, "#/a"},
	{"2^64 + 1 (débordement)", `{"a":18446744073709551617}`, Number, "#/a"},
	{"décimal", `{"a":1.5}`, Number, "#/a"},
	{"décimal nul", `{"a":1.0}`, Number, "#/a"},
	{"exposant", `{"a":1e3}`, Number, "#/a"},
	{"1e400", `{"a":1E400}`, Number, "#/a"},
	{"-0", `{"a":-0}`, Number, "#/a"},
	{"zéro de tête", `{"a":01}`, Number, "#/a"},
	{"signe plus", `{"a":+1}`, Syntax, "#/a"},
	{"moins seul", `{"a":-}`, Number, "#/a"},
	{"double moins", `{"a":--1}`, Number, "#/a"},
	{"point en tête", `{"a":.5}`, Syntax, "#/a"},
	{"hexadécimal", `{"a":0x10}`, Number, "#/a"},
	{"-Infinity", `{"a":-Infinity}`, Number, "#/a"},
	// Point 2 : extensions.
	{"NaN", `{"a":NaN}`, Syntax, "#/a"},
	{"Infinity", `{"a":Infinity}`, Syntax, "#/a"},
	{"undefined", `{"a":undefined}`, Syntax, "#/a"},
	{"True", `{"a":True}`, Syntax, "#/a"},
	{"littéral collé", `{"a":truex}`, Syntax, ""},
	{"commentaire /* */", `{/* x */"a":1}`, Syntax, ""},
	{"commentaire //", "{//x\n\"a\":1}", Syntax, ""},
	{"commentaire #", "{#x\n\"a\":1}", Syntax, ""},
	{"virgule finale, objet", `{"a":1,}`, Syntax, ""},
	{"virgule finale, tableau", `{"a":[1,]}`, Syntax, "#/a/1"},
	{"virgule en tête", `{,"a":1}`, Syntax, ""},
	{"guillemets simples", `{'a':1}`, Syntax, ""},
	{"clé sans guillemets", `{a:1}`, Syntax, ""},
	{"clé nombre", `{1:1}`, Syntax, ""},
	{"valeur absente", `{"a":}`, Syntax, "#/a"},
	{"deux-points absent", `{"a" 1}`, Syntax, "#/a"},
	{"virgule absente", `{"a":1 "b":2}`, Syntax, ""},
	{"crochets croisés", `{"a":[1}`, Syntax, "#/a"},
	{"échappement inconnu", `{"a":"\x41"}`, Syntax, "#/a"},
	{"\\u incomplet", `{"a":"\u12"}`, Syntax, "#/a"},
	{"\\u non hexadécimal", `{"a":"\u12g4"}`, Syntax, "#/a"},
	{"tabulation brute", "{\"a\":\"x\ty\"}", Syntax, "#/a"},
	{"saut de ligne brut", "{\"a\":\"x\ny\"}", Syntax, "#/a"},
	{"espace insécable hors chaîne", "{\u00a0}", Syntax, ""},
	{"saut de page hors chaîne", "{\f}", Syntax, ""},
	{"vide", "", Syntax, ""},
	{"espaces seuls", " \n", Syntax, ""},
	{"tronqué, objet", `{"a":1`, Syntax, ""},
	{"tronqué, chaîne", `{"a":"x`, Syntax, "#/a"},
	{"tronqué, échappement", `{"a":"\`, Syntax, "#/a"},
	{"tronqué, substitut", `{"a":"\ud83d\u`, Encoding, "#/a"},
	{"objet suivi d'un second", `{}{}`, TrailingData, ""},
	{"objet suivi de texte", `{} x`, TrailingData, ""},
	{"objet suivi d'une virgule", `{},`, TrailingData, ""},
	// Racine objet.
	{"racine tableau", `[{"a":1}]`, RootNotObject, ""},
	{"racine chaîne", `"a"`, RootNotObject, ""},
	{"racine nombre", `-1`, RootNotObject, ""},
	{"racine null", `null`, RootNotObject, ""},
	{"racine true", ` true`, RootNotObject, ""},
	// Point 3 : clés en double.
	{"clé en double", `{"a":1,"b":2,"a":1}`, DuplicateKey, "#/a"},
	{"clé en double, échappée", `{"a":1,"\u0061":2}`, DuplicateKey, "#/a"},
	{"clé en double, imbriquée", `{"b":[{"a":1,"a":2}]}`, DuplicateKey, "#/b/0/a"},
	// Point 4 : prototype, forme des clés.
	{"__proto__", `{"__proto__":{"admin":true}}`, PrototypeKey, "#/__proto__"},
	{"__proto__ échappé", `{"\u005f_proto__":1}`, PrototypeKey, "#/__proto__"},
	{"constructor", `{"constructor":1}`, PrototypeKey, "#/constructor"},
	{"prototype", `{"prototype":1}`, PrototypeKey, "#/prototype"},
	{"__proto__ imbriqué", `{"a":[{"b":{"__proto__":1}}]}`, PrototypeKey, "#/a/0/b/__proto__"},
	{"$where", `{"$where":"1"}`, InvalidKey, "#/%24where"},
	{"clé à point", `{"a.b":1}`, InvalidKey, "#/a.b"},
	{"majuscule", `{"User":1}`, InvalidKey, "#/User"},
	{"clé vide", `{"":1}`, InvalidKey, "#/"},
	{"clé à barre et tilde", `{"a/b~":1}`, InvalidKey, "#/a~1b~0"},
	{"clé accentuée", `{"é":1}`, InvalidKey, "#/%C3%A9"},
	{"clé en balise", `{"<b>":1}`, InvalidKey, "#/%3Cb%3E"},
	{"clé de 64 caractères", `{"` + strings.Repeat("a", 64) + `":1}`, InvalidKey, ""},
	{"clé énorme, jamais rendue", `{"b":{"` + strings.Repeat("a", 100000) + `":1}}`, InvalidKey, "#/b"},
	// Bornes : juste au-dessus.
	{"profondeur 17, tableaux", `{"a":` + nest("[", "]", 16) + `}`, TooDeep, "#/a" + strings.Repeat("/0", 15)},
	{"profondeur 17, objets", strings.Repeat(`{"a":`, 16) + `{}` + strings.Repeat("}", 16), TooDeep, "#" + strings.Repeat("/a", 16)},
	{"profondeur 100 000", `{"a":` + strings.Repeat("[", 100000), TooDeep, "#/a" + strings.Repeat("/0", 15)},
	{"65 clés", `{` + keys(65) + `}`, TooManyKeys, ""},
	{"1 001 éléments", `{"a":` + items(1001) + `}`, TooManyItems, "#/a"},
}

func TestRefused(t *testing.T) {
	for _, c := range refused {
		out, err := Canonical([]byte(c.body), Options{})
		if err == nil {
			t.Errorf("%s : accepté, %.100s", c.name, out)
			continue
		}
		if err.Cause != c.cause || err.Pointer != c.pointer || err.Detail == "" {
			t.Errorf("%s : %s %q (%s), attendu %s %q", c.name, err.Cause, err.Pointer, err.Detail, c.cause, c.pointer)
		}
		if out != nil {
			t.Errorf("%s : sortie rendue avec l'erreur", c.name)
		}
	}
}

// Corps admis, et leur forme canonique ; bornes : juste en dessous.
func TestCanonical(t *testing.T) {
	long := strings.Repeat("a", MaxKeyLen)
	for _, c := range []struct{ name, body, want string }{
		{"vide", " { } ", `{}`},
		{"espaces", "\t{\r\n\"a\" : [ 1 , 2 ] }\n ", `{"a":[1,2]}`},
		{"clés triées", `{"b":1,"a":{"d":[{"z":1,"y":2}],"c":3},"a1":0,"a_":0}`, `{"a":{"c":3,"d":[{"y":2,"z":1}]},"a1":0,"a_":0,"b":1}`},
		{"clé échappée", `{"\u0062":1,"\u0061":2}`, `{"a":2,"b":1}`},
		{"échappements", `{"a":"\"\\\/\b\f\n\r\t\u0001\u001F\u007f\u0041\u00e9\u20AC\ud83d\ude00"}`,
			"{\"a\":\"\\\"\\\\/\\b\\f\\n\\r\\t\\u0001\\u001f\x7fAé€😀\"}"},
		{"UTF-8 brut", "{\"a\":\"é€😀\u2028<&>\uFFFD\"}", "{\"a\":\"é€😀\u2028<&>\uFFFD\"}"},
		{"littéraux", `{"a":true,"b":false,"c":null}`, `{"a":true,"b":false,"c":null}`},
		{"entiers sûrs", `{"a":[0,-1,10,9007199254740991,-9007199254740991]}`, `{"a":[0,-1,10,9007199254740991,-9007199254740991]}`},
		{"tableau vide", `{"a":[]}`, `{"a":[]}`},
		{"même clé, objets distincts", `{"a":{"a":1},"b":[{"a":1},{"a":1}]}`, `{"a":{"a":1},"b":[{"a":1},{"a":1}]}`},
		{"clé de 63 caractères", `{"` + long + `":1}`, `{"` + long + `":1}`},
		{"profondeur 16", `{"a":` + nest("[", "]", 15) + `}`, `{"a":` + nest("[", "]", 15) + `}`},
		{"1 000 éléments", `{"a":` + items(1000) + `}`, `{"a":` + items(1000) + `}`},
	} {
		out, err := Canonical([]byte(c.body), Options{})
		if err != nil || string(out) != c.want {
			t.Errorf("%s : %.200s, %v", c.name, out, err)
		}
	}
	if _, err := Canonical([]byte(`{`+keys(64)+`}`), Options{}); err != nil {
		t.Errorf("64 clés : %v", err)
	}
}

// Opération groupée : seul un tableau de la racine dépasse MaxItems.
func TestBulk(t *testing.T) {
	bulk := Options{Bulk: true}
	if _, err := Canonical([]byte(`{"items":`+items(100000)+`}`), bulk); err != nil {
		t.Errorf("tableau de la racine : %v", err)
	}
	for _, b := range []string{`{"items":[` + items(1001) + `]}`, `{"a":{"items":` + items(1001) + `}}`} {
		if _, err := Canonical([]byte(b), bulk); err == nil || err.Cause != TooManyItems {
			t.Errorf("tableau imbriqué de 1 001 éléments : %v", err)
		}
	}
}

// Une erreur ne porte jamais une valeur reçue.
func TestNoValueInError(t *testing.T) {
	for _, b := range []string{`{"password":"secret-`, "{\"password\":\"secret-\xff\"}", `{"password":"secret-\u0000"}`,
		`{"password":secret-}`, `{"password":"secret-","password":"secret-"}`, `{"password":"secret-" secret-}`,
		`{"password":"secret-"}secret-`} {
		_, err := Canonical([]byte(b), Options{})
		if err == nil || strings.Contains(err.Error()+err.Pointer, "secret-") {
			t.Errorf("%q : %v", b, err)
		}
	}
}

var (
	intRe = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)
	keyRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)
)

// Le lecteur de nombres suit exactement le motif d'ADR-0041.
func TestNumberPattern(t *testing.T) {
	const alphabet = "-+01.9eEx"
	var walk func(s string)
	walk = func(s string) {
		if s != "" {
			_, err := Canonical([]byte(`{"a":`+s+`}`), Options{})
			if want := intRe.MatchString(s) && s != "-0"; (err == nil) != want {
				t.Errorf("%s : %v", s, err)
			}
		}
		if len(s) < 5 {
			for _, c := range alphabet {
				walk(s + string(c))
			}
		}
	}
	walk("")
}

// checkTree contrôle l'arbre qu'en lit encoding/json.
func checkTree(t *testing.T, v any, depth int) {
	switch v := v.(type) {
	case map[string]any:
		if depth > MaxDepth || len(v) > MaxKeys {
			t.Fatalf("objet : profondeur %d, %d clés", depth, len(v))
		}
		for k, x := range v {
			if !keyRe.MatchString(k) || k == "constructor" || k == "prototype" {
				t.Fatalf("clé %q", k)
			}
			checkTree(t, x, depth+1)
		}
	case []any:
		if depth > MaxDepth || len(v) > MaxItems {
			t.Fatalf("tableau : profondeur %d, %d éléments", depth, len(v))
		}
		for _, x := range v {
			checkTree(t, x, depth+1)
		}
	case string:
		if !utf8.ValidString(v) || strings.ContainsRune(v, 0) {
			t.Fatalf("chaîne %q", v)
		}
	case json.Number:
		if n, err := v.Int64(); err != nil || n > MaxSafeInt || n < -MaxSafeInt || !intRe.MatchString(v.String()) {
			t.Fatalf("nombre %s", v)
		}
	}
}

func decode(b []byte) (v any, err error) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	err = d.Decode(&v)
	return v, err
}

// FuzzCanonical : jamais de panique ; tout ce qui est accepté l'est aussi par
// encoding/json, avec la même valeur, respecte les bornes, n'est pas plus long que
// l'entrée, et se ré-analyse à l'identique.
func FuzzCanonical(f *testing.F) {
	for _, c := range refused {
		if len(c.body) < 4096 {
			f.Add([]byte(c.body))
		}
	}
	for _, s := range []string{`{"b":[1,{"d":null,"c":"\ud83d\ude00é"}],"a":{"z":true,"y":-12}}`,
		`{"user":"alice","password":"p\u00e9\"\\","code":"123456","transport":"cookie"}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		in := bytes.Clone(data)
		out, err := Canonical(data, Options{})
		if !bytes.Equal(in, data) {
			t.Fatal("entrée modifiée")
		}
		if err != nil {
			if out != nil || err.Cause == "" || err.Detail == "" || len(err.Pointer) > MaxDepth*(1+MaxKeyLen)+3*MaxKeyLen+2 ||
				!utf8.ValidString(err.Pointer) || strings.ContainsAny(err.Pointer, "<>\"\\\x00\n ") {
				t.Fatalf("erreur %+v", err)
			}
			return
		}
		if len(out) > len(data) {
			t.Fatalf("sortie de %d octets pour %d reçus", len(out), len(data))
		}
		a, e1 := decode(data)
		b, e2 := decode(out)
		if e1 != nil || e2 != nil || !reflect.DeepEqual(a, b) {
			t.Fatalf("encoding/json : %v, %v\n%q\n%q", e1, e2, data, out)
		}
		checkTree(t, a, 1)
		again, err := Canonical(out, Options{})
		if err != nil || !bytes.Equal(again, out) {
			t.Fatalf("forme canonique instable : %q puis %q, %v", out, again, err)
		}
	})
}

// hostile : corps d'au plus size octets, choisis pour coûter cher.
func hostile(size int) map[string][]byte {
	fill := func(prefix, unit, suffix string) []byte {
		n := (size - len(prefix) - len(suffix)) / len(unit)
		return []byte(prefix + strings.Repeat(unit, n) + suffix)
	}
	// Clés en ordre inverse à chaque niveau : tout est recopié pour le tri, 15 fois.
	deep := strings.Repeat(`{"b":`, 14)
	tail := strings.Repeat(`,"a":0}`, 14)
	return map[string][]byte{
		"espaces":              fill(`{`, " ", `}`),
		"chaîne":               fill(`{"a":"`, "x", `"}`),
		"échappements":         fill(`{"a":"`, `\u0001`, `"}`),
		"substituts":           fill(`{"a":"`, `\ud83d\ude00`, `"}`),
		"éléments":             fill(`{"a":[`, "0,", `0]}`),
		"objets vides":         fill(`{"a":[`, "{},", `{}]}`),
		"objets de 64 clés":    fill(`{"a":[`, reversed(64)+",", `0]}`),
		"tri à chaque niveau":  fill(deep+`"`, "x", `"`+tail),
		"chiffres":             fill(`{"a":`, "9", `}`),
		"clé énorme":           fill(`{"`, "a", `":1}`),
		"crochets ouvrants":    fill(`{"a":`, "[", ``),
		"accolades ouvrantes":  fill(``, `{"a":`, ``),
		"clés, beaucoup trop":  fill(`{"a":0`, `,"b":0`, `}`),
		"chaîne sans fin":      fill(`{"a":"`, "x", ``),
		"échappement sans fin": fill(`{"a":"`, `\\`, ``),
	}
}

func reversed(n int) string {
	var b strings.Builder
	b.WriteByte('{')
	for i := n; i > 0; i-- {
		if i < n {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `"a%03d":0`, i)
	}
	b.WriteByte('}')
	return b.String()
}

// Coût sur 2 Mio hostiles, et linéarité : quatre fois plus d'octets ne coûtent pas
// plus de dix fois plus (marge pour une machine chargée ; un coût quadratique
// donnerait seize). Le temps absolu se mesure avec BenchmarkHostile.
func TestHostileCost(t *testing.T) {
	best := func(b []byte) time.Duration {
		d := time.Hour
		for range 3 {
			start := time.Now()
			_, _ = Canonical(b, Options{Bulk: true})
			d = min(d, time.Since(start))
		}
		return d
	}
	small := hostile(512 << 10)
	for name, b := range hostile(2 << 20) {
		d, s := best(b), best(small[name])
		t.Logf("%-22s %8d octets : %v", name, len(b), d)
		if d > 20*time.Millisecond && d > 10*s {
			t.Errorf("%s : %v pour 2 Mio, %v pour 512 Kio", name, d, s)
		}
		if d > 5*time.Second {
			t.Errorf("%s : %v", name, d)
		}
	}
}

func BenchmarkHostile(b *testing.B) {
	for name, body := range hostile(2 << 20) {
		b.Run(name, func(b *testing.B) {
			b.SetBytes(int64(len(body)))
			b.ReportAllocs()
			for b.Loop() {
				_, _ = Canonical(body, Options{Bulk: true})
			}
		})
	}
}
