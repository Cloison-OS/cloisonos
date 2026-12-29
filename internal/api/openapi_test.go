// SPDX-License-Identifier: BSD-2-Clause

package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"mime"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/Cloison-OS/cloisonos/apispec"
	"github.com/Cloison-OS/cloisonos/internal/apiv0"
	"github.com/Cloison-OS/cloisonos/internal/openapi"
)

// Test de conformité de la spécification OpenAPI (cloisonos#45, ADR-0038). Il
// porte sur le fichier versionné apispec/openapi.json, celui que sert l'API :
//   - il est identique à ce que produit le générateur (aucune dérive), et stable ;
//   - c'est un document OpenAPI 3.1 valide dans ses grandes lignes (openapi.Check) ;
//   - les routes enregistrées par le routeur et celles du fichier coïncident
//     exactement, et chacune atteint bien un gestionnaire ;
//   - ses codes d'erreur et leur type coïncident avec ceux du paquet apiv0 ;
//   - les erreurs et statuts réellement rendus pendant les tests du paquet sont
//     ceux que le fichier déclare pour la route (TestMain).

// spec : le fichier versionné, lu comme JSON.
func spec(t *testing.T) map[string]any {
	t.Helper()
	var d map[string]any
	if err := json.Unmarshal(apispec.OpenAPIJSON, &d); err != nil {
		t.Fatalf("apispec/openapi.json illisible : %v", err)
	}
	return d
}

// get suit un chemin de clés dans un document JSON.
func get(v any, keys ...string) any {
	for _, k := range keys {
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = m[k]
	}
	return v
}

func TestOpenAPIUpToDate(t *testing.T) {
	a, err := OpenAPI()
	if err != nil {
		t.Fatal(err)
	}
	b, err := OpenAPI()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Fatal("deux productions de la spécification diffèrent")
	}
	if !bytes.Equal(a, apispec.OpenAPIJSON) {
		t.Fatal("apispec/openapi.json diffère de la spécification produite par le code : lancer « go generate ./apispec » et versionner le fichier")
	}
}

func TestOpenAPIValid(t *testing.T) {
	if err := openapi.Check(apispec.OpenAPIJSON); err != nil {
		t.Fatalf("spécification invalide :\n%v", err)
	}
}

// specRoutes rend les opérations du fichier, en motifs du ServeMux.
func specRoutes(t *testing.T, d map[string]any) []string {
	t.Helper()
	servers, _ := d["servers"].([]any)
	if len(servers) != 1 || get(servers[0], "url") != apiv0.Base {
		t.Fatalf("serveur attendu : %s seul, %v", apiv0.Base, servers)
	}
	var out []string
	for p, item := range d["paths"].(map[string]any) {
		for m := range item.(map[string]any) {
			if m == "parameters" || strings.HasPrefix(m, "x-") {
				continue
			}
			out = append(out, strings.ToUpper(m)+" "+apiv0.Base+p)
		}
	}
	slices.Sort(out)
	return out
}

func TestRoutesMatchSpec(t *testing.T) {
	var registered []string
	(&Server{}).apiMux(func(p string) { registered = append(registered, p) })
	slices.Sort(registered)
	if i := slices.Compact(slices.Clone(registered)); len(i) != len(registered) {
		t.Fatalf("route enregistrée deux fois : %v", registered)
	}
	documented := specRoutes(t, spec(t))
	for _, r := range registered {
		if !slices.Contains(documented, r) {
			t.Errorf("route enregistrée absente de la spécification : %s", r)
		}
	}
	for _, r := range documented {
		if !slices.Contains(registered, r) {
			t.Errorf("route de la spécification non enregistrée : %s", r)
		}
	}
	// Garde-fou du test lui-même : toutes les routes du référentiel (§ 7).
	for _, want := range []string{"POST /api/v0/session", "DELETE /api/v0/session", "GET /api/v0/whoami",
		"GET /api/v0/status", "GET /api/v0/enclaves/automatic", "GET /api/v0/enclaves/{enclave}/automatic",
		"GET /api/v0/enclaves/{enclave}/tunnels/{tunnel}/automatic", "GET /api/v0/openapi.json",
		"GET /api/v0/enclaves", "GET /api/v0/enclaves/{enclave}", "GET /api/v0/interfaces", "GET /api/v0/interfaces/{interface}"} {
		if !slices.Contains(registered, want) {
			t.Errorf("route %s absente", want)
		}
	}
}

// Chaque opération de la spécification atteint un gestionnaire à travers tout le
// service (ni 404 ni 405), avec la sécurité qu'elle déclare : sans session, une
// route qui en exige une répond 401 unauthenticated ; la route publique répond
// sans session (ici 415, aucun corps).
func TestSpecRoutesReachHandlers(t *testing.T) {
	hz := newHarness(t)
	d := spec(t)
	for _, r := range specRoutes(t, d) {
		method, path, _ := strings.Cut(r, " ")
		rel := strings.TrimPrefix(path, apiv0.Base)
		op := get(d, "paths", rel, strings.ToLower(method))
		sec, _ := get(op, "security").([]any)
		concrete := strings.NewReplacer("{enclave}", "edge", "{tunnel}", "1", "{interface}", "vtnet1", "{alias}", "NET_BOGON").Replace(path)
		w := hz.do(method, concrete, "", "")
		var p apiv0.Problem
		_ = json.Unmarshal(w.Body.Bytes(), &p)
		if p.Code == apiv0.CodeNotFound || p.Code == apiv0.CodeMethodNotAllowed {
			t.Errorf("%s : aucun gestionnaire (%d %s)", r, w.Code, p.Code)
		}
		// Exigence vide : session facultative (GET /status), réponse sans session.
		optional := slices.ContainsFunc(sec, func(v any) bool { m, _ := v.(map[string]any); return len(m) == 0 })
		if optional && w.Code >= 400 {
			t.Errorf("%s : session déclarée facultative, réponse %d %s", r, w.Code, p.Code)
		}
		if len(sec) > 0 && !optional && p.Code != apiv0.CodeUnauthenticated {
			t.Errorf("%s : session déclarée exigée, réponse %d %s", r, w.Code, p.Code)
		}
		if len(sec) == 0 && p.Code == apiv0.CodeUnauthenticated {
			t.Errorf("%s : déclarée publique, session exigée", r)
		}
		if _, ok := get(op, "responses", strconv.Itoa(w.Code)).(map[string]any); !ok {
			t.Errorf("%s : statut %d non déclaré", r, w.Code)
		}
	}
}

func TestErrorCodesMatchSpec(t *testing.T) {
	d := spec(t)
	schemas, _ := get(d, "components", "schemas").(map[string]any)
	enum, _ := get(schemas, "Problem", "properties", "code", "enum").([]any)
	var got []string
	for _, c := range enum {
		got = append(got, c.(string))
	}
	if !slices.Equal(got, apiv0.Codes()) {
		t.Fatalf("codes de la spécification %v, du paquet apiv0 %v", got, apiv0.Codes())
	}
	var variants []string
	for name := range schemas {
		if code, ok := strings.CutPrefix(name, "Problem."); ok {
			variants = append(variants, code)
		}
	}
	sort.Strings(variants)
	want := slices.Sorted(slices.Values(apiv0.Codes()))
	if !slices.Equal(variants, want) {
		t.Fatalf("variantes Problem.<code> %v, codes %v", variants, want)
	}
	for _, code := range apiv0.Codes() {
		props := get(schemas, "Problem."+code, "allOf")
		list, _ := props.([]any)
		if len(list) != 2 || get(list[0], "$ref") != "#/components/schemas/Problem" {
			t.Errorf("Problem.%s : allOf [Problem, constantes] attendu", code)
			continue
		}
		if c := get(list[1], "properties", "code", "const"); c != code {
			t.Errorf("Problem.%s : code %v", code, c)
		}
		if ty := get(list[1], "properties", "type", "const"); ty != apiv0.TypeOf(code) {
			t.Errorf("Problem.%s : type %v, attendu %s", code, ty, apiv0.TypeOf(code))
		}
		if st := get(list[1], "properties", "status", "const"); st != float64(apiv0.StatusOf(code)) {
			t.Errorf("Problem.%s : statut %v, attendu %d", code, st, apiv0.StatusOf(code))
		}
	}
	// Chaque code a un statut d'erreur, et about:blank reste réservé aux deux
	// erreurs génériques.
	for _, code := range apiv0.Codes() {
		if st := apiv0.StatusOf(code); st < 400 || st > 599 {
			t.Errorf("%s : statut %d", code, st)
		}
		blank := apiv0.TypeOf(code) == "about:blank"
		if blank != (code == apiv0.CodeNotFound || code == apiv0.CodeMethodNotAllowed) {
			t.Errorf("%s : type %s", code, apiv0.TypeOf(code))
		}
	}
	// Tailles et en-têtes d'opération groupée.
	limits := get(d, "x-cloison-body-limits")
	for k, v := range map[string]int64{"session": MaxSessionBody, "object": MaxObjectBody, "bulk": MaxBulkBody,
		"absolute": MaxRequestBody} {
		if get(limits, k) != float64(v) {
			t.Errorf("x-cloison-body-limits.%s : %v, attendu %d", k, get(limits, k), v)
		}
	}
	for _, h := range []string{ForceCreateHeader, ForceDeleteHeader} {
		if get(d, "components", "parameters", h, "in") != "header" {
			t.Errorf("en-tête %s non déclaré", h)
		}
	}
	if get(d, "paths", apiv0.PathSession, "post", "x-cloison-max-body") != float64(MaxSessionBody) {
		t.Error("POST /session : x-cloison-max-body")
	}
	// Sécurité : Bearer, cookie et jeton anti-CSRF, mTLS déclaré.
	for name, want := range map[string]string{secBearer: "http", secCookie: "apiKey", secCSRF: "apiKey", secMTLS: "mutualTLS"} {
		if get(d, "components", "securitySchemes", name, "type") != want {
			t.Errorf("schéma de sécurité %s", name)
		}
	}
	if get(d, "components", "securitySchemes", secCookie, "name") != SessionCookie ||
		get(d, "components", "securitySchemes", secCSRF, "name") != CSRFHeader {
		t.Error("noms du cookie de session ou de l'en-tête anti-CSRF")
	}
}

// GET /api/v0/openapi.json : après authentification seulement, le fichier
// versionné à l'octet près, no-store.
func TestServeOpenAPI(t *testing.T) {
	hz := newHarness(t)
	if w := hz.do("GET", apiv0.Base+apiv0.PathOpenAPI, "", ""); w.Code != http.StatusUnauthorized ||
		w.Header().Get("WWW-Authenticate") == "" {
		t.Fatalf("sans session : %d", w.Code)
	}
	w := hz.do("POST", apiv0.Base+apiv0.PathSession, login("alice", "bonne", "123456"), "")
	var s loginResponse
	_ = json.Unmarshal(w.Body.Bytes(), &s)
	for _, m := range []string{"GET", "HEAD"} {
		w = hz.do(m, apiv0.Base+apiv0.PathOpenAPI, "", s.Token)
		if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" ||
			!strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
			t.Fatalf("%s : %d %v", m, w.Code, w.Header())
		}
		if m == "GET" && !bytes.Equal(w.Body.Bytes(), apispec.OpenAPIJSON) {
			t.Fatal("corps différent du fichier versionné")
		}
	}
	if w := hz.do("PUT", apiv0.Base+apiv0.PathOpenAPI, "", s.Token); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("PUT : %d", w.Code)
	}
	// Par cookie (interface web) aussi.
	w = hz.doWeb("POST", apiv0.Base+apiv0.PathSession, webLogin("alice", "bonne", "123456"), nil, "")
	if w = hz.doWeb("GET", apiv0.Base+apiv0.PathOpenAPI, "", sessionCookie(w), ""); w.Code != http.StatusOK {
		t.Fatalf("par cookie : %d", w.Code)
	}
}

// Observation des réponses rendues pendant les tests du paquet : chaque réponse
// d'une route de la table doit avoir un statut et, pour une erreur, un code que
// la spécification déclare pour cette route. TestMain contrôle après tous les
// tests ; observe enveloppe le routeur du banc d'essai (newHarness).
var observed sync.Map // "méthode motif statut code" → struct{}

func observe(h http.Handler) http.Handler {
	mux := (&Server{}).apiMux(nil)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeHTTP(w, r)
		rec, ok := w.(*httptest.ResponseRecorder)
		if !ok {
			return
		}
		_, pattern := mux.Handler(r)
		if pattern == "" {
			return // chemin ou méthode hors de la table : 404 ou 405 génériques
		}
		code := ""
		if mt, _, _ := mime.ParseMediaType(rec.Header().Get("Content-Type")); mt == apiv0.ProblemType {
			var p apiv0.Problem
			_ = json.Unmarshal(rec.Body.Bytes(), &p)
			code = p.Code
		}
		observed.Store(fmt.Sprintf("%s|%d|%s", pattern, rec.Code, code), struct{}{})
	})
}

// checkObserved rend les réponses observées que la spécification ne déclare pas.
func checkObserved() []string {
	var d map[string]any
	if err := json.Unmarshal(apispec.OpenAPIJSON, &d); err != nil {
		return []string{err.Error()}
	}
	var bad []string
	observed.Range(func(k, _ any) bool {
		parts := strings.Split(k.(string), "|")
		method, path, _ := strings.Cut(parts[0], " ")
		path = strings.TrimPrefix(path, apiv0.Base)
		resp := get(d, "paths", path, strings.ToLower(method), "responses", parts[1])
		switch {
		case resp == nil:
			bad = append(bad, fmt.Sprintf("%s : statut %s non déclaré", parts[0], parts[1]))
		case parts[2] != "" && !slices.Contains(refs(get(resp, "content")), "#/components/schemas/Problem."+parts[2]):
			bad = append(bad, fmt.Sprintf("%s : %s %s non déclaré", parts[0], parts[1], parts[2]))
		}
		return true
	})
	slices.Sort(bad)
	return bad
}

// refs rend les références ($ref) contenues dans v.
func refs(v any) []string {
	var out []string
	switch v := v.(type) {
	case map[string]any:
		for k, x := range v {
			if s, ok := x.(string); ok && k == "$ref" {
				out = append(out, s)
			}
			out = append(out, refs(x)...)
		}
	case []any:
		for _, x := range v {
			out = append(out, refs(x)...)
		}
	}
	return out
}

func TestMain(m *testing.M) {
	code := m.Run()
	if code == 0 {
		if bad := checkObserved(); len(bad) > 0 {
			fmt.Fprintln(os.Stderr, "réponses rendues mais absentes de la spécification :")
			for _, b := range bad {
				fmt.Fprintln(os.Stderr, "  "+b)
			}
			code = 1
		}
	}
	os.Exit(code)
}
