// SPDX-License-Identifier: BSD-2-Clause

package schema

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

type inner struct {
	ID uint16 `json:"id"`
}

func (inner) Schema() Object {
	return Object{Name: "Inner", Fields: map[string]Field{"id": {Description: "identifiant", Max: Int(100)}}}
}

type sample struct {
	Name    string    `json:"name"`
	Kind    string    `json:"kind,omitempty"`
	At      time.Time `json:"at"`
	Count   *int      `json:"count,omitempty"`
	Tags    []string  `json:"tags"`
	Inner   inner     `json:"inner"`
	Blob    string    `json:"blob"`
	Skipped string    `json:"-"`
}

func (sample) Schema() Object {
	return Object{Name: "Sample", Description: "exemple", Fields: map[string]Field{
		"name":  {Pattern: `^[a-z]+$`, MaxLength: 31},
		"kind":  {Enum: []string{"a", "b"}},
		"at":    {},
		"count": {Min: Int(0)},
		"tags":  {MaxItems: 10, Items: &Field{MaxLength: 8}},
		"inner": {Description: "objet imbriqué"},
		"blob":  {Binary: true},
	}}
}

func TestOf(t *testing.T) {
	s := NewSet()
	ref, err := s.Of(&sample{}, Request)
	if err != nil {
		t.Fatal(err)
	}
	if ref.Ref != RefPrefix+"Sample" {
		t.Fatalf("référence %q", ref.Ref)
	}
	sc := s.Lookup(ref.Ref)
	b, _ := json.Marshal(sc)
	got := string(b)
	for _, want := range []string{`"additionalProperties":false`, `"required":["at","blob","inner","name","tags"]`,
		`"at":{"type":"string","format":"date-time"}`, `"count":{"type":"integer","minimum":0,"maximum":9007199254740991}`,
		`"kind":{"type":"string","enum":["a","b"]}`, `"name":{"type":"string","pattern":"^[a-z]+$","maxLength":31,"x-cloison-max-bytes":31}`,
		`"tags":{"type":"array","items":{"type":"string","maxLength":8,"x-cloison-max-bytes":8},"maxItems":10}`,
		`"inner":{"$ref":"#/components/schemas/Inner","description":"objet imbriqué"}`,
		`"blob":{"type":"string","contentEncoding":"base64url","pattern":"^[A-Za-z0-9_-]*$","maxLength":4096,"x-cloison-max-bytes":4096}`} {
		if !strings.Contains(got, want) {
			t.Errorf("sans %s :\n%s", want, got)
		}
	}
	if in := s.Lookup(RefPrefix + "Inner"); in == nil || *in.Properties["id"].Maximum != 100 || *in.Properties["id"].Minimum != 0 {
		t.Errorf("Inner : %+v", in)
	}
	// Même type, même sens : même composant ; sens opposé : refusé.
	if _, err := s.Of(sample{}, Request); err != nil {
		t.Error(err)
	}
	if _, err := s.Of(sample{}, Response); err == nil {
		t.Error("même type dans les deux sens accepté")
	}
	// Deux productions identiques.
	s2 := NewSet()
	_, _ = s2.Of(sample{}, Request)
	a, _ := json.Marshal(s.Components())
	c, _ := json.Marshal(s2.Components())
	if string(a) != string(c) {
		t.Error("sortie instable")
	}
}

// Types refusés : ce que l'API ne rend ni ne reçoit jamais (ADR-0041).
type (
	noDecl    struct{ A string }
	withFloat struct {
		F float64 `json:"f"`
	}
	withUint64 struct {
		N uint64 `json:"n"`
	}
	withDuration struct {
		D time.Duration `json:"d"`
	}
	withBytes struct {
		B []byte `json:"b"`
	}
	withMap struct {
		M map[string]string `json:"m"`
	}
	undeclared struct {
		A string `json:"a"`
		B string `json:"b"`
	}
	extra struct {
		A string `json:"a"`
	}
	badKey struct {
		A string `json:"Bad"`
	}
	badPattern struct {
		A string `json:"a"`
	}
	badBound struct {
		A uint8 `json:"a"`
	}
	strBound struct {
		A string `json:"a"`
	}
)

func decl(name string, f map[string]Field) Object { return Object{Name: name, Fields: f} }

func (withFloat) Schema() Object    { return decl("F", map[string]Field{"f": {}}) }
func (withUint64) Schema() Object   { return decl("U", map[string]Field{"n": {}}) }
func (withDuration) Schema() Object { return decl("D", map[string]Field{"d": {}}) }
func (withBytes) Schema() Object    { return decl("B", map[string]Field{"b": {}}) }
func (withMap) Schema() Object      { return decl("M", map[string]Field{"m": {}}) }
func (undeclared) Schema() Object   { return decl("Und", map[string]Field{"a": {}}) }
func (extra) Schema() Object        { return decl("Extra", map[string]Field{"a": {}, "z": {}}) }
func (badKey) Schema() Object       { return decl("Key", map[string]Field{"Bad": {}}) }
func (badPattern) Schema() Object   { return decl("Pat", map[string]Field{"a": {Pattern: "[a-z]+"}}) }
func (badBound) Schema() Object     { return decl("Bound", map[string]Field{"a": {Max: Int(300)}}) }
func (strBound) Schema() Object     { return decl("Str", map[string]Field{"a": {Min: Int(1)}}) }

func TestOfRefuses(t *testing.T) {
	for name, v := range map[string]any{
		"sans déclaration": noDecl{}, "flottant": withFloat{}, "uint64": withUint64{}, "durée": withDuration{},
		"[]byte": withBytes{}, "table": withMap{}, "champ non déclaré": undeclared{}, "déclaration en trop": extra{},
		"clé": badKey{}, "motif non ancré": badPattern{}, "borne hors du type": badBound{}, "borne sur chaîne": strBound{},
		"racine non objet": "x",
	} {
		if _, err := NewSet().Of(v, Response); err == nil {
			t.Errorf("%s : accepté", name)
		}
	}
}
