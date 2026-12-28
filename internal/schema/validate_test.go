// SPDX-License-Identifier: BSD-2-Clause

package schema

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/ijson"
)

type vItem struct {
	Port uint16 `json:"port"`
}

func (vItem) Schema() Object {
	return Object{Name: "VItem", Fields: map[string]Field{"port": {Min: Int(1)}}}
}

type vBody struct {
	Name  string    `json:"name"`
	Kind  string    `json:"kind"`
	On    bool      `json:"on"`
	Count *int      `json:"count,omitempty"`
	At    time.Time `json:"at,omitzero"`
	Tags  []string  `json:"tags"`
	Items []vItem   `json:"items"`
	Note  string    `json:"note"`
	Blob  string    `json:"blob"`
	Item  *vItem    `json:"item,omitempty"`
}

func (vBody) Schema() Object {
	return Object{Name: "VBody", Fields: map[string]Field{
		"name":  {MinLength: 2, MaxLength: 8},
		"kind":  {Enum: []string{"a", "b"}, Optional: true},
		"on":    {Optional: true},
		"count": {Min: Int(-5), Max: Int(5)},
		"at":    {},
		"tags":  {Optional: true, MaxItems: 3, Items: &Field{Pattern: `^[a-z]+$`, MaxLength: 4}},
		"items": {Optional: true},
		"note":  {Optional: true},
		"blob":  {Optional: true, Binary: true, MaxLength: 8192},
		"item":  {},
	}}
}

func TestValidate(t *testing.T) {
	val, err := NewValidator(vBody{})
	if err != nil {
		t.Fatal(err)
	}
	ok := func(rest string) string { return `{"name":"nom"` + rest + `}` }
	for _, c := range []struct{ name, body, want string }{ // want : pointeurs fautifs, « ! » : champ inconnu
		{"minimal", ok(""), ""},
		{"complet", ok(`,"kind":"b","on":false,"count":-5,"at":"2026-12-28T10:00:00.123456789Z","tags":["a","abcd"],` +
			`"items":[{"port":1},{"port":65535}],"note":"","blob":"aZ-_","item":{"port":80}`), ""},
		{"champ inconnu", ok(`,"admin":true`), "!#/admin"},
		{"champ inconnu imbriqué", ok(`,"items":[{"port":1},{"port":1,"x":{"a":[1]}}]`), "!#/items/1/x"},
		{"champ inconnu avant tout", `{"admin":1,"name":3}`, "!#/admin"},
		{"champ inconnu après une valeur refusée", `{"name":3,"zz":1}`, "!#/zz"},
		{"obligatoire absent", `{}`, "#/name"},
		{"obligatoire absent, imbriqué", ok(`,"items":[{}]`), "#/items/0/port"},
		{"nombre pour une chaîne", `{"name":12}`, "#/name"},
		{"booléen pour une chaîne", `{"name":true}`, "#/name"},
		{"tableau pour une chaîne", `{"name":["nom"]}`, "#/name"},
		{"objet pour une chaîne", `{"name":{"gt":""}}`, "#/name"},
		{"chaîne pour un nombre", ok(`,"count":"1"`), "#/count"},
		{"chaîne pour un booléen", ok(`,"on":"true"`), "#/on"},
		{"nombre pour un booléen", ok(`,"on":1`), "#/on"},
		{"objet pour un tableau", ok(`,"items":{"port":1}`), "#/items"},
		{"chaîne pour un tableau", ok(`,"tags":"a"`), "#/tags"},
		{"tableau pour un objet", ok(`,"item":[{"port":1}]`), "#/item"},
		{"null, chaîne", `{"name":null}`, "#/name"},
		{"null, facultatif", ok(`,"count":null,"kind":null,"item":null,"tags":null`), "#/count #/item #/kind #/tags"},
		{"énumération, casse", ok(`,"kind":"A"`), "#/kind"},
		{"énumération, espace", ok(`,"kind":"a "`), "#/kind"},
		{"énumération, vide", ok(`,"kind":""`), "#/kind"},
		{"borne basse", ok(`,"count":-6`), "#/count"},
		{"borne haute", ok(`,"count":6`), "#/count"},
		{"borne du type", ok(`,"items":[{"port":65536}]`), "#/items/0/port"},
		{"borne basse, imbriquée", ok(`,"items":[{"port":0}]`), "#/items/0/port"},
		{"2 caractères", `{"name":"ab"}`, ""},
		{"1 caractère de 2 octets", `{"name":"é"}`, "#/name"},
		{"8 octets", `{"name":"éééé"}`, ""},
		{"9 octets, 5 caractères", `{"name":"éééés"}`, "#/name"},
		{"9 octets", `{"name":"abcdefghi"}`, "#/name"},
		{"8 octets décodés", `{"name":"\u0061\n\"\\\u0001\t\b\f"}`, ""},
		{"9 octets décodés", `{"name":"\u0061\n\"\\\u0001\t\b\f\r"}`, "#/name"},
		{"motif", ok(`,"tags":["a","B"]`), "#/tags/1"},
		{"motif, saut de ligne final", ok(`,"tags":["a\n"]`), "#/tags/0"},
		{"tableau trop long", ok(`,"tags":["a","a","a","a"]`), "#/tags"},
		{"défaut de 4 Kio", ok(`,"note":"` + strings.Repeat("a", 4096) + `"`), ""},
		{"défaut de 4 Kio dépassé", ok(`,"note":"` + strings.Repeat("a", 4097) + `"`), "#/note"},
		{"binaire de 8 Kio", ok(`,"blob":"` + strings.Repeat("a", 8192) + `"`), ""},
		{"binaire avec remplissage", ok(`,"blob":"YQ=="`), "#/blob"},
		{"PEM au lieu de base64url", ok(`,"blob":"-----BEGIN CERTIFICATE-----"`), "#/blob"},
		{"date non UTC", ok(`,"at":"2026-12-28T10:00:00+01:00"`), "#/at"},
		{"date sans heure", ok(`,"at":"2026-12-28"`), "#/at"},
		{"date impossible", ok(`,"at":"2026-02-30T10:00:00Z"`), "#/at"},
		{"date laxiste", ok(`,"at":"2026-12-28T1:00:00Z"`), "#/at"},
		{"date trop précise", ok(`,"at":"2026-12-28T10:00:00.1234567890Z"`), "#/at"},
		{"date vide", ok(`,"at":""`), "#/at"},
	} {
		body, refusal := ijson.Canonical([]byte(c.body), ijson.Options{})
		if refusal != nil {
			t.Fatalf("%s : %v", c.name, refusal)
		}
		var got []string
		for _, v := range val.Validate(body) {
			p := v.Pointer
			if v.Unknown {
				p = "!" + p
			}
			if v.Detail == "" {
				t.Errorf("%s : %s sans explication", c.name, p)
			}
			got = append(got, p)
		}
		if g := strings.Join(got, " "); g != c.want {
			t.Errorf("%s : %q, attendu %q", c.name, g, c.want)
		}
		// Ce que le schéma admet se décode toujours dans le type.
		if len(got) == 0 {
			if err := json.Unmarshal(body, new(vBody)); err != nil {
				t.Errorf("%s : admis mais non décodé : %v", c.name, err)
			}
		}
	}
	// Tableau sans borne déclarée : 1 000 au plus ; écarts rendus : 64 au plus.
	many := func(n int, port string) []byte {
		return []byte(`{"items":[` + strings.TrimSuffix(strings.Repeat(fmt.Sprintf(`{"port":%s},`, port), n), ",") + `],"name":"nom"}`)
	}
	if v := val.Validate(many(1000, "1")); len(v) != 0 {
		t.Errorf("1 000 éléments : %+v", v)
	}
	if v := val.Validate(many(1001, "1")); len(v) != 1 || v[0].Pointer != "#/items" {
		t.Errorf("1 001 éléments : %+v", v)
	}
	if v := val.Validate(many(1000, "0")); len(v) != MaxViolations {
		t.Errorf("%d écarts rendus", len(v))
	}
}

type vUUID struct {
	ID string `json:"id"`
}

func (vUUID) Schema() Object {
	return Object{Name: "VUUID", Fields: map[string]Field{"id": {Format: "uuid"}}}
}

// Un format que le validateur ne contrôle pas est refusé à la préparation.
func TestValidatorUnsupported(t *testing.T) {
	if _, err := NewValidator(vUUID{}); err == nil {
		t.Error("format uuid admis sans contrôle")
	}
	if _, err := NewValidator(struct{}{}); err == nil {
		t.Error("type sans déclaration admis")
	}
}

// Les motifs déclarés ici et dans ijson restent les mêmes.
func TestSameBounds(t *testing.T) {
	if MaxSafeInt != ijson.MaxSafeInt || DefaultMaxItems != ijson.MaxItems ||
		KeyPattern != fmt.Sprintf("^[a-z][a-z0-9_]{0,%d}$", ijson.MaxKeyLen-1) {
		t.Error("bornes de schema et d'ijson différentes")
	}
}

// FuzzValidate : jamais de panique ; tout corps admis se décode dans le type et
// tient ses bornes.
func FuzzValidate(f *testing.F) {
	val, err := NewValidator(vBody{})
	if err != nil {
		f.Fatal(err)
	}
	for _, s := range []string{`{"name":"nom"}`, `{"name":"n\u0001m","kind":"a","on":true,"count":3,"tags":["a"],"items":[{"port":1}],"at":"2026-12-28T10:00:00Z"}`,
		`{"name":["x",{"a":"\\\""}],"item":{"port":-1}}`, `{"note":null}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		body, refusal := ijson.Canonical(data, ijson.Options{})
		if refusal != nil {
			return
		}
		if v := val.Validate(body); len(v) > 0 {
			for _, x := range v {
				if !strings.HasPrefix(x.Pointer, "#/") && x.Pointer != "#" || x.Detail == "" {
					t.Fatalf("%q : %+v", body, x)
				}
			}
			return
		}
		var b vBody
		if err := json.Unmarshal(body, &b); err != nil {
			t.Fatalf("%q admis mais non décodé : %v", body, err)
		}
		if len(b.Name) < 2 || len(b.Name) > 8 || len(b.Tags) > 3 || len(b.Note) > DefaultMaxLength ||
			b.Count != nil && (*b.Count < -5 || *b.Count > 5) {
			t.Fatalf("%q : %+v", body, b)
		}
	})
}
