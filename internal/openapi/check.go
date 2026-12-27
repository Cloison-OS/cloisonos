// SPDX-License-Identifier: BSD-2-Clause

package openapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Check contrôle qu'un document est un document OpenAPI 3.1 valide dans ses
// grandes lignes, et qu'il suit les règles du projet (ADR-0041). Le contrôle
// porte sur le JSON lui-même, pas sur les types Go qui l'ont produit : il vaut
// pour le fichier versionné comme pour celui que sert l'API. Il rend toutes les
// fautes trouvées, jointes.
//
// OpenAPI 3.1 : champs obligatoires (openapi, info.title, info.version, réponses
// et leur description), champs connus seulement (hors extensions x-), chemins
// commençant par « / », paramètres de chemin déclarés et requis pour chaque
// segment {nom} et rien de plus, identifiants d'opération uniques, statuts de
// réponse valides, références internes résolues, exigences de sécurité qui
// nomment un schéma déclaré, schémas de sécurité complets, mots-clés JSON Schema
// connus, types valides, motifs compilables, required inclus dans properties.
//
// Projet : tout objet d'un schéma est fermé (additionalProperties: false), sauf
// s'il se déclare libre (x-cloison-open) ; toute clé de propriété suit le motif
// des clés de l'API (^[a-z][a-z0-9_]{0,62}$) ; toute opération déclare sa
// sécurité, liste vide comprise (route publique).
func Check(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return fmt.Errorf("JSON illisible : %w", err)
	}
	if dec.More() {
		return errors.New("contenu après le document")
	}
	c := &checker{root: root, opIDs: map[string]bool{}}
	c.document()
	return errors.Join(c.errs...)
}

type checker struct {
	root  any
	errs  []error
	opIDs map[string]bool
}

func (c *checker) fail(at, format string, args ...any) {
	c.errs = append(c.errs, fmt.Errorf("%s : %s", at, fmt.Sprintf(format, args...)))
}

// obj rend v comme objet, ou nil avec une faute.
func (c *checker) obj(at string, v any) map[string]any {
	m, ok := v.(map[string]any)
	if !ok {
		c.fail(at, "objet attendu")
		return nil
	}
	return m
}

func (c *checker) str(at string, m map[string]any, key string, required bool) string {
	v, ok := m[key]
	if !ok {
		if required {
			c.fail(at, "champ %q obligatoire", key)
		}
		return ""
	}
	s, ok := v.(string)
	if !ok || (required && s == "") {
		c.fail(at+"/"+key, "chaîne non vide attendue")
	}
	return s
}

// keys contrôle que m n'a que des champs connus (et des extensions x-).
func (c *checker) keys(at string, m map[string]any, known ...string) {
	for k := range m {
		if !slices.Contains(known, k) && !strings.HasPrefix(k, "x-") {
			c.fail(at, "champ inconnu %q", k)
		}
	}
}

var (
	versionRe = regexp.MustCompile(`^3\.1\.[0-9]+$`)
	statusRe  = regexp.MustCompile(`^([1-5][0-9]{2}|[1-5]XX|default)$`)
	keyRe     = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)
	compRe    = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)
	segmentRe = regexp.MustCompile(`\{([^{}/]+)\}`)
)

func (c *checker) document() {
	d := c.obj("#", c.root)
	if d == nil {
		return
	}
	c.keys("#", d, "openapi", "info", "jsonSchemaDialect", "servers", "paths", "webhooks", "components",
		"security", "tags", "externalDocs")
	if v := c.str("#", d, "openapi", true); !versionRe.MatchString(v) {
		c.fail("#/openapi", "version 3.1.x attendue, %q", v)
	}
	if info := c.obj("#/info", d["info"]); info != nil {
		c.keys("#/info", info, "title", "summary", "description", "termsOfService", "contact", "license", "version")
		c.str("#/info", info, "title", true)
		c.str("#/info", info, "version", true)
	}
	if v, ok := d["servers"]; ok {
		servers, _ := v.([]any)
		if servers == nil {
			c.fail("#/servers", "tableau attendu")
		}
		for i, s := range servers {
			if m := c.obj(fmt.Sprintf("#/servers/%d", i), s); m != nil {
				c.keys(fmt.Sprintf("#/servers/%d", i), m, "url", "description", "variables")
				c.str(fmt.Sprintf("#/servers/%d", i), m, "url", true)
			}
		}
	}
	schemes := map[string]bool{}
	if comp, ok := d["components"]; ok {
		schemes = c.components(c.obj("#/components", comp))
	}
	paths := c.obj("#/paths", d["paths"])
	for _, p := range sortedKeys(paths) {
		c.pathItem(p, paths[p], schemes)
	}
	if v, ok := d["security"]; ok {
		c.security("#/security", v, schemes)
	}
	c.refs("#", c.root)
}

func (c *checker) components(comp map[string]any) map[string]bool {
	schemes := map[string]bool{}
	if comp == nil {
		return schemes
	}
	c.keys("#/components", comp, "schemas", "responses", "parameters", "examples", "requestBodies", "headers",
		"securitySchemes", "links", "callbacks", "pathItems")
	for kind, v := range comp {
		if strings.HasPrefix(kind, "x-") {
			continue
		}
		m := c.obj("#/components/"+kind, v)
		for _, name := range sortedKeys(m) {
			at := "#/components/" + kind + "/" + jsonPointerEscape(name)
			if !compRe.MatchString(name) {
				c.fail(at, "nom de composant invalide")
			}
			switch kind {
			case "schemas":
				c.schema(at, m[name])
			case "responses":
				c.response(at, m[name])
			case "parameters":
				c.parameter(at, m[name])
			case "headers":
				c.header(at, m[name])
			case "securitySchemes":
				schemes[name] = true
				c.securityScheme(at, m[name])
			}
		}
	}
	return schemes
}

func (c *checker) securityScheme(at string, v any) {
	m := c.obj(at, v)
	if m == nil {
		return
	}
	c.keys(at, m, "type", "description", "name", "in", "scheme", "bearerFormat", "flows", "openIdConnectUrl")
	switch t := c.str(at, m, "type", true); t {
	case "apiKey":
		c.str(at, m, "name", true)
		if in := c.str(at, m, "in", true); in != "query" && in != "header" && in != "cookie" {
			c.fail(at+"/in", "query, header ou cookie attendu")
		}
	case "http":
		c.str(at, m, "scheme", true)
	case "mutualTLS":
	case "oauth2":
		c.obj(at+"/flows", m["flows"])
	case "openIdConnect":
		c.str(at, m, "openIdConnectUrl", true)
	default:
		c.fail(at+"/type", "type de sécurité inconnu %q", t)
	}
}

func (c *checker) pathItem(p string, v any, schemes map[string]bool) {
	at := "#/paths/" + jsonPointerEscape(p)
	if !strings.HasPrefix(p, "/") {
		c.fail(at, "un chemin commence par « / »")
	}
	item := c.obj(at, v)
	if item == nil {
		return
	}
	methods := []string{"get", "put", "post", "delete", "options", "head", "patch", "trace"}
	c.keys(at, item, append([]string{"summary", "description", "servers", "parameters", "$ref"}, methods...)...)
	template := map[string]bool{}
	for _, m := range segmentRe.FindAllStringSubmatch(p, -1) {
		if template[m[1]] {
			c.fail(at, "paramètre {%s} répété", m[1])
		}
		template[m[1]] = true
	}
	common := c.parameters(at+"/parameters", item["parameters"])
	ops := 0
	for _, method := range methods {
		op, ok := item[method]
		if !ok {
			continue
		}
		ops++
		oat := at + "/" + method
		own := c.operation(oat, op, schemes)
		declared := map[string]bool{}
		for k, in := range common {
			declared[k] = in
		}
		for k, in := range own {
			declared[k] = in
		}
		for name := range template {
			if !declared[name] {
				c.fail(oat, "paramètre de chemin {%s} non déclaré (ou non requis)", name)
			}
		}
		for name := range declared {
			if !template[name] {
				c.fail(oat, "paramètre de chemin %q absent du chemin", name)
			}
		}
	}
	if ops == 0 {
		c.fail(at, "aucune opération")
	}
}

// parameters contrôle une liste de paramètres et rend ceux du chemin (requis).
func (c *checker) parameters(at string, v any) map[string]bool {
	path := map[string]bool{}
	if v == nil {
		return path
	}
	list, ok := v.([]any)
	if !ok {
		c.fail(at, "tableau attendu")
		return path
	}
	seen := map[string]bool{}
	for i, p := range list {
		pat := fmt.Sprintf("%s/%d", at, i)
		m := c.obj(pat, p)
		if m == nil {
			continue
		}
		if ref, ok := m["$ref"].(string); ok {
			if r, ok := c.resolve(ref).(map[string]any); ok {
				m = r
			} else {
				continue // faute rendue par refs
			}
		} else {
			c.parameter(pat, p)
		}
		name, _ := m["name"].(string)
		in, _ := m["in"].(string)
		if seen[in+":"+name] {
			c.fail(pat, "paramètre %s %q répété", in, name)
		}
		seen[in+":"+name] = true
		if in == "path" {
			req, _ := m["required"].(bool)
			path[name] = req
		}
	}
	return path
}

func (c *checker) parameter(at string, v any) {
	m := c.obj(at, v)
	if m == nil {
		return
	}
	if _, ok := m["$ref"]; ok {
		c.keys(at, m, "$ref", "summary", "description")
		return
	}
	c.keys(at, m, "name", "in", "description", "required", "deprecated", "allowEmptyValue", "style", "explode",
		"allowReserved", "schema", "example", "examples", "content")
	c.str(at, m, "name", true)
	in := c.str(at, m, "in", true)
	if !slices.Contains([]string{"path", "query", "header", "cookie"}, in) {
		c.fail(at+"/in", "path, query, header ou cookie attendu")
	}
	if req, _ := m["required"].(bool); in == "path" && !req {
		c.fail(at, "un paramètre de chemin est requis")
	}
	_, hasSchema := m["schema"]
	_, hasContent := m["content"]
	if hasSchema == hasContent {
		c.fail(at, "schema ou content, l'un des deux")
	}
	if hasSchema {
		c.schema(at+"/schema", m["schema"])
	}
}

func (c *checker) operation(at string, v any, schemes map[string]bool) map[string]bool {
	op := c.obj(at, v)
	if op == nil {
		return nil
	}
	c.keys(at, op, "tags", "summary", "description", "externalDocs", "operationId", "parameters", "requestBody",
		"responses", "callbacks", "deprecated", "security", "servers")
	if id := c.str(at, op, "operationId", true); id != "" {
		if c.opIDs[id] {
			c.fail(at, "operationId %q répété", id)
		}
		c.opIDs[id] = true
	}
	c.str(at, op, "summary", true)
	path := c.parameters(at+"/parameters", op["parameters"])
	if rb, ok := op["requestBody"]; ok {
		if m := c.obj(at+"/requestBody", rb); m != nil {
			c.keys(at+"/requestBody", m, "description", "content", "required", "$ref")
			c.content(at+"/requestBody/content", m["content"], true)
		}
	}
	responses := c.obj(at+"/responses", op["responses"])
	if len(responses) == 0 {
		c.fail(at+"/responses", "au moins une réponse")
	}
	for _, code := range sortedKeys(responses) {
		if !statusRe.MatchString(code) {
			c.fail(at+"/responses", "statut %q invalide", code)
		}
		c.response(at+"/responses/"+code, responses[code])
	}
	sec, ok := op["security"]
	if !ok {
		c.fail(at, "sécurité non déclarée (liste vide pour une route publique)")
	} else {
		c.security(at+"/security", sec, schemes)
	}
	return path
}

func (c *checker) security(at string, v any, schemes map[string]bool) {
	list, ok := v.([]any)
	if !ok {
		c.fail(at, "tableau attendu")
		return
	}
	for i, req := range list {
		m := c.obj(fmt.Sprintf("%s/%d", at, i), req)
		for name, scopes := range m {
			if !schemes[name] {
				c.fail(fmt.Sprintf("%s/%d", at, i), "schéma de sécurité %q non déclaré", name)
			}
			if _, ok := scopes.([]any); !ok {
				c.fail(fmt.Sprintf("%s/%d/%s", at, i, name), "tableau attendu")
			}
		}
	}
}

func (c *checker) response(at string, v any) {
	m := c.obj(at, v)
	if m == nil {
		return
	}
	if _, ok := m["$ref"]; ok {
		c.keys(at, m, "$ref", "summary", "description")
		return
	}
	c.keys(at, m, "description", "headers", "content", "links")
	c.str(at, m, "description", true)
	if h, ok := m["headers"]; ok {
		hm := c.obj(at+"/headers", h)
		for _, name := range sortedKeys(hm) {
			if strings.EqualFold(name, "Content-Type") {
				c.fail(at+"/headers", "Content-Type ne se déclare pas en en-tête")
			}
			c.header(at+"/headers/"+name, hm[name])
		}
	}
	if ct, ok := m["content"]; ok {
		c.content(at+"/content", ct, false)
	}
}

func (c *checker) header(at string, v any) {
	m := c.obj(at, v)
	if m == nil {
		return
	}
	if _, ok := m["$ref"]; ok {
		c.keys(at, m, "$ref", "summary", "description")
		return
	}
	c.keys(at, m, "description", "required", "deprecated", "schema", "content", "style", "explode", "example", "examples")
	if _, ok := m["schema"]; !ok {
		c.fail(at, "schema attendu")
		return
	}
	c.schema(at+"/schema", m["schema"])
}

func (c *checker) content(at string, v any, request bool) {
	m := c.obj(at, v)
	if len(m) == 0 {
		c.fail(at, "au moins un type de contenu")
	}
	for _, mt := range sortedKeys(m) {
		mat := at + "/" + jsonPointerEscape(mt)
		if !strings.Contains(mt, "/") {
			c.fail(mat, "type de contenu invalide")
		}
		media := c.obj(mat, m[mt])
		if media == nil {
			continue
		}
		c.keys(mat, media, "schema", "example", "examples", "encoding")
		if _, ok := media["schema"]; !ok {
			c.fail(mat, "schema attendu")
			continue
		}
		c.schema(mat+"/schema", media["schema"])
		if request {
			// Corps reçu : racine objet (RFC 7493 § 4.1) ; fermé, contrôlé par schema.
			if s := c.deref(media["schema"]); s != nil && s["type"] != "object" {
				c.fail(mat+"/schema", "un corps reçu est un objet")
			}
		}
	}
}

// Mots-clés JSON Schema 2020-12 admis dans un schéma (avec ceux d'OpenAPI).
var schemaKeywords = []string{"$ref", "$id", "$schema", "$defs", "$comment", "$anchor", "$dynamicRef",
	"type", "title", "description", "format", "contentEncoding", "contentMediaType", "const", "enum", "default",
	"examples", "deprecated", "readOnly", "writeOnly", "pattern", "minLength", "maxLength", "minimum", "maximum",
	"exclusiveMinimum", "exclusiveMaximum", "multipleOf", "items", "prefixItems", "minItems", "maxItems",
	"uniqueItems", "contains", "properties", "patternProperties", "required", "additionalProperties",
	"propertyNames", "minProperties", "maxProperties", "allOf", "anyOf", "oneOf", "not", "if", "then", "else",
	"dependentRequired", "dependentSchemas", "unevaluatedProperties", "unevaluatedItems",
	"discriminator", "xml", "externalDocs", "example"}

var schemaTypes = []string{"null", "boolean", "object", "array", "number", "string", "integer"}

func (c *checker) schema(at string, v any) {
	if _, ok := v.(bool); ok {
		return
	}
	m := c.obj(at, v)
	if m == nil {
		return
	}
	c.keys(at, m, schemaKeywords...)
	if t, ok := m["type"]; ok {
		var ts []any
		switch t := t.(type) {
		case string:
			ts = []any{t}
		case []any:
			ts = t
		}
		if len(ts) == 0 {
			c.fail(at+"/type", "type invalide")
		}
		for _, x := range ts {
			if s, _ := x.(string); !slices.Contains(schemaTypes, s) {
				c.fail(at+"/type", "type %v inconnu", x)
			}
		}
	}
	if p, ok := m["pattern"]; ok {
		s, _ := p.(string)
		if _, err := regexp.Compile(s); err != nil || s == "" {
			c.fail(at+"/pattern", "motif invalide %q", s)
		}
	}
	if e, ok := m["enum"]; ok {
		list, _ := e.([]any)
		if len(list) == 0 {
			c.fail(at+"/enum", "liste non vide attendue")
		}
		seen := map[string]bool{}
		for _, x := range list {
			k := fmt.Sprint(x)
			if seen[k] {
				c.fail(at+"/enum", "valeur %q répétée", k)
			}
			seen[k] = true
		}
	}
	lo, loOK := number(m["minimum"])
	hi, hiOK := number(m["maximum"])
	if loOK && hiOK && lo > hi {
		c.fail(at, "minimum au-dessus du maximum")
	}
	for _, k := range []string{"minLength", "maxLength", "minItems", "maxItems"} {
		if x, ok := m[k]; ok {
			if n, ok := number(x); !ok || n < 0 {
				c.fail(at+"/"+k, "entier positif attendu")
			}
		}
	}
	props, _ := m["properties"].(map[string]any)
	if _, ok := m["properties"]; ok && props == nil {
		c.fail(at+"/properties", "objet attendu")
	}
	for _, name := range sortedKeys(props) {
		if !keyRe.MatchString(name) {
			c.fail(at+"/properties", "clé %q hors du motif des clés de l'API", name)
		}
		c.schema(at+"/properties/"+jsonPointerEscape(name), props[name])
	}
	if r, ok := m["required"]; ok {
		list, _ := r.([]any)
		seen := map[string]bool{}
		for _, x := range list {
			s, _ := x.(string)
			if _, ok := props[s]; !ok {
				c.fail(at+"/required", "%q requis mais absent de properties", s)
			}
			if seen[s] {
				c.fail(at+"/required", "%q répété", s)
			}
			seen[s] = true
		}
	}
	if m["type"] == "object" {
		open, _ := m["x-cloison-open"].(bool)
		if ap, ok := m["additionalProperties"]; !open && (!ok || ap != false) {
			c.fail(at, "objet non fermé (additionalProperties: false, ADR-0041)")
		}
	}
	for _, k := range []string{"items", "not", "additionalProperties"} {
		if x, ok := m[k]; ok {
			c.schema(at+"/"+k, x)
		}
	}
	for _, k := range []string{"allOf", "anyOf", "oneOf"} {
		if x, ok := m[k]; ok {
			list, _ := x.([]any)
			if len(list) == 0 {
				c.fail(at+"/"+k, "liste non vide attendue")
			}
			for i, s := range list {
				c.schema(fmt.Sprintf("%s/%s/%d", at, k, i), s)
			}
		}
	}
}

// deref suit une référence de schéma, une seule fois.
func (c *checker) deref(v any) map[string]any {
	m, _ := v.(map[string]any)
	if ref, ok := m["$ref"].(string); ok {
		m, _ = c.resolve(ref).(map[string]any)
	}
	return m
}

// refs contrôle que toute référence du document se résout dans le document.
func (c *checker) refs(at string, v any) {
	switch v := v.(type) {
	case map[string]any:
		for _, k := range sortedKeys(v) {
			if k == "$ref" {
				ref, ok := v[k].(string)
				if !ok || !strings.HasPrefix(ref, "#/") {
					c.fail(at, "référence interne attendue, %v", v[k])
				} else if c.resolve(ref) == nil {
					c.fail(at, "référence %s non résolue", ref)
				}
				continue
			}
			c.refs(at+"/"+jsonPointerEscape(k), v[k])
		}
	case []any:
		for i, x := range v {
			c.refs(at+"/"+strconv.Itoa(i), x)
		}
	}
}

// resolve suit un pointeur JSON (RFC 6901) en fragment, depuis la racine.
func (c *checker) resolve(ref string) any {
	p, ok := strings.CutPrefix(ref, "#/")
	if !ok {
		return nil
	}
	cur := c.root
	for _, tok := range strings.Split(p, "/") {
		tok = strings.ReplaceAll(strings.ReplaceAll(tok, "~1", "/"), "~0", "~")
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		if cur, ok = m[tok]; !ok {
			return nil
		}
	}
	return cur
}

func jsonPointerEscape(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "~", "~0"), "/", "~1")
}

func number(v any) (float64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	f, err := n.Float64()
	return f, err == nil
}

func sortedKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
