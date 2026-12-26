// SPDX-License-Identifier: BSD-2-Clause

package plan

import (
	"bytes"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Bornes de l'analyse YAML.
const (
	maxDepth = 24      // profondeur d'imbrication
	maxNodes = 200_000 // nœuds par document
)

// Error est un refus d'analyse. Code est stable et ne reprend jamais le contenu
// analysé ; Line vaut 0 si la ligne est inconnue.
type Error struct {
	Code string
	Line int
}

func (e *Error) Error() string {
	if e.Line > 0 {
		return e.Code + " (ligne " + strconv.Itoa(e.Line) + ")"
	}
	return e.Code
}

func fail(code string, n *yaml.Node) *Error {
	e := &Error{Code: code}
	if n != nil {
		e.Line = n.Line
	}
	return e
}

// asError ramène toute erreur à un *Error.
func asError(err error) *Error {
	var e *Error
	if errors.As(err, &e) {
		return e
	}
	return &Error{Code: "invalid"}
}

var yamlLine = regexp.MustCompile(`line ([0-9]{1,7})`)

// parseYAML analyse un document YAML unique et rend sa racine (nil si le document
// est vide). Sont refusés : plusieurs documents, ancres, alias et fusions, étiquettes
// hors du schéma de base, clés non scalaires ou en double, imbrication profonde.
func parseYAML(data []byte) (root *yaml.Node, err error) {
	// La bibliothèque ne doit jamais faire tomber l'analyse : une panique devient un refus.
	defer func() {
		if r := recover(); r != nil {
			root, err = nil, &Error{Code: "yaml_panic"}
		}
	}()
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if e := dec.Decode(&doc); e != nil {
		if errors.Is(e, io.EOF) {
			return nil, nil
		}
		return nil, yamlError(e)
	}
	var extra yaml.Node
	if e := dec.Decode(&extra); !errors.Is(e, io.EOF) {
		if e != nil {
			return nil, yamlError(e)
		}
		return nil, &Error{Code: "yaml_multiple_documents", Line: extra.Line}
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		return nil, &Error{Code: "yaml_document"}
	}
	count := 0
	if e := checkTree(doc.Content[0], 0, &count); e != nil {
		return nil, e
	}
	r := doc.Content[0]
	if r.Kind == yaml.ScalarNode && r.ShortTag() == "!!null" {
		return nil, nil
	}
	return r, nil
}

// yamlError garde seulement le numéro de ligne du message de la bibliothèque, qui
// peut citer le contenu.
func yamlError(err error) *Error {
	e := &Error{Code: "yaml_syntax"}
	if m := yamlLine.FindStringSubmatch(err.Error()); m != nil {
		e.Line, _ = strconv.Atoi(m[1])
	}
	return e
}

func checkTree(n *yaml.Node, depth int, count *int) *Error {
	if depth > maxDepth {
		return fail("yaml_too_deep", n)
	}
	if *count++; *count > maxNodes {
		return fail("yaml_too_large", n)
	}
	if n.Anchor != "" || n.Alias != nil || n.Kind == yaml.AliasNode {
		return fail("yaml_anchor_refused", n)
	}
	switch n.Kind {
	case yaml.ScalarNode:
		switch n.ShortTag() {
		case "!!str", "!!int", "!!float", "!!bool", "!!null", "!!binary":
		default:
			return fail("yaml_tag_refused", n)
		}
	case yaml.SequenceNode:
		if n.ShortTag() != "!!seq" {
			return fail("yaml_tag_refused", n)
		}
		for _, c := range n.Content {
			if e := checkTree(c, depth+1, count); e != nil {
				return e
			}
		}
	case yaml.MappingNode:
		if n.ShortTag() != "!!map" || len(n.Content)%2 != 0 {
			return fail("yaml_tag_refused", n)
		}
		seen := make(map[string]bool, len(n.Content)/2)
		for i := 0; i < len(n.Content); i += 2 {
			k := n.Content[i]
			if k.Kind != yaml.ScalarNode || k.Anchor != "" {
				return fail("yaml_key_not_scalar", k)
			}
			switch k.ShortTag() {
			case "!!str", "!!int", "!!bool", "!!float", "!!null":
			default: // dont !!merge (« << »)
				return fail("yaml_key_refused", k)
			}
			if seen[k.Value] {
				return fail("yaml_duplicate_key", k)
			}
			seen[k.Value] = true
			if e := checkTree(n.Content[i+1], depth+1, count); e != nil {
				return e
			}
		}
	default:
		return fail("yaml_node_refused", n)
	}
	return nil
}

// pair est une entrée de mapping.
type pair struct {
	key   string
	knode *yaml.Node
	val   *yaml.Node
}

// pairs rend les entrées d'un mapping, dans l'ordre du document.
func pairs(n *yaml.Node) ([]pair, *Error) {
	if n == nil {
		return nil, nil
	}
	if n.Kind != yaml.MappingNode {
		return nil, fail("not_a_mapping", n)
	}
	out := make([]pair, 0, len(n.Content)/2)
	for i := 0; i+1 < len(n.Content); i += 2 {
		out = append(out, pair{key: n.Content[i].Value, knode: n.Content[i], val: n.Content[i+1]})
	}
	return out, nil
}

// items rend les éléments d'une séquence.
func items(n *yaml.Node) ([]*yaml.Node, *Error) {
	if n == nil || n.Kind != yaml.SequenceNode {
		return nil, fail("not_a_sequence", n)
	}
	return n.Content, nil
}

func isNull(n *yaml.Node) bool {
	return n == nil || (n.Kind == yaml.ScalarNode && n.ShortTag() == "!!null")
}

// str rend le texte d'un scalaire. Un nombre ou un booléen non cité est rendu tel
// qu'il est écrit (« 0644 », « 52:54:00:12:34:56 », « yes »).
func str(n *yaml.Node) (string, bool) {
	if n == nil || n.Kind != yaml.ScalarNode {
		return "", false
	}
	switch n.ShortTag() {
	case "!!str", "!!int", "!!float", "!!bool":
		return n.Value, true
	}
	return "", false
}

// boolean accepte les booléens de YAML 1.2 et ceux de YAML 1.1 (yes, no, on, off)
// non cités, que cloud-init accepte.
func boolean(n *yaml.Node) (value, ok bool) {
	if n == nil || n.Kind != yaml.ScalarNode {
		return false, false
	}
	quoted := n.Style&(yaml.SingleQuotedStyle|yaml.DoubleQuotedStyle) != 0
	if quoted {
		return false, false
	}
	switch strings.ToLower(n.Value) {
	case "true", "yes", "on":
		return true, true
	case "false", "no", "off":
		return false, true
	}
	return false, false
}

// integer accepte un entier décimal non cité ou cité.
func integer(n *yaml.Node) (int64, bool) {
	s, ok := str(n)
	if !ok || len(s) == 0 || len(s) > 18 {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	if len(s) > 1 && s[0] == '0' {
		return 0, false
	}
	v, err := strconv.ParseInt(s, 10, 64)
	return v, err == nil
}

// safeKey rend une clé telle quelle si elle a la forme d'un identifiant, sinon un
// marqueur : une clé de forme libre n'entre jamais dans le journal.
func safeKey(k string) string {
	if len(k) == 0 || len(k) > 48 {
		return "(invalide)"
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_', c == '-', c == '.':
		default:
			return "(invalide)"
		}
	}
	return k
}
