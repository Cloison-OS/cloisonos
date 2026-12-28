// SPDX-License-Identifier: BSD-2-Clause

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/Cloison-OS/cloisonos/internal/apiv0"
)

// doHeaders : requête avec des en-têtes bruts (noms tels quels, sans mise en
// forme canonique : ce que reçoit le serveur d'un client quelconque).
func (hz *harness) doHeaders(method, path, body string, hdr [][2]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.RemoteAddr = "192.0.2.50:41000"
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	for _, h := range hdr {
		k := http.CanonicalHeaderKey(h[0]) // comme le serveur HTTP à la lecture
		r.Header[k] = append(r.Header[k], h[1])
	}
	w := httptest.NewRecorder()
	hz.h.ServeHTTP(w, r)
	return w
}

// Norme des en-têtes (A43) : noms et liste blanche.
func TestHeaderNames(t *testing.T) {
	for name, want := range map[string]string{ForceCreateHeader: "CloisonOS-API-Force-Create",
		ForceDeleteHeader: "CloisonOS-API-Force-Delete", CSRFHeader: "CloisonOS-API-CSRF-Token",
		VersionHeader: "CloisonOS-API-Version"} {
		if name != want {
			t.Errorf("%s, attendu %s", name, want)
		}
	}
	for name, own := range map[string]bool{"CloisonOS-API-Force-Create": true, "cloisonos-x": true, "CLOISONOS_API_X": true,
		"Cloisonos-": true, "CloisonOS": false, "CloisonOSX": false, "X-CloisonOS-API": false, "Cloison-API": false,
		"X-Force-Create": false, "X-CSRF-Token": false} {
		if ownHeader(name) != own {
			t.Errorf("ownHeader(%q) : %v", name, !own)
		}
	}
	for _, name := range []string{"cloisonos-api-force-create", "CLOISONOS-API-FORCE-DELETE", "Cloisonos-Api-Csrf-Token"} {
		if !clientHeader(name) {
			t.Errorf("%s non admis", name)
		}
	}
	for _, name := range []string{VersionHeader, "CloisonOS-API-Force", "CloisonOS-HTTP-Force-Create",
		"CloisonOS-ALLOY-Target", "CloisonOS_API_Force_Create"} {
		if clientHeader(name) {
			t.Errorf("%s admis", name)
		}
	}
}

// Espaces de noms protégés (A43, point 4) : tout en-tête CloisonOS-* qu'un client
// n'a pas à envoyer reçoit 400 invalid_header, sur tout chemin, avant le routage,
// l'authentification et l'appliance non initialisée ; le nom en errors[], jamais
// la valeur.
func TestUnexpectedHeaders(t *testing.T) {
	hz := newHarness(t)
	w := hz.do("POST", apiv0.Base+apiv0.PathSession, login("alice", "bonne", "123456"), "")
	var lr loginResponse
	_ = json.Unmarshal(w.Body.Bytes(), &lr)
	calls := hz.auth.calls
	const secret = "valeur-a-ne-jamais-rendre"
	paths := [][2]string{{"POST", apiv0.Base + apiv0.PathSession}, {"GET", apiv0.Base + apiv0.PathWhoami},
		{"GET", apiv0.Base + apiv0.PathStatus}, {"DELETE", apiv0.Base + apiv0.PathSession}, {"GET", "/"},
		{"GET", "/js/app.js"}, {"GET", "/api/inconnu"}, {"PUT", "/inconnu"}, {"OPTIONS", apiv0.Base + apiv0.PathSession}}
	for _, c := range []struct {
		hdr  [][2]string
		bad  []string
		what string
	}{
		{[][2]string{{"CloisonOS-Inconnu", secret}}, []string{"Cloisonos-Inconnu"}, "inconnu"},
		{[][2]string{{"cloisonos-api-test", secret}}, []string{"Cloisonos-Api-Test"}, "API inconnu, minuscules"},
		{[][2]string{{"CloisonOS-ALLOY-Test", secret}}, []string{"Cloisonos-Alloy-Test"}, "ALLOY réservé"},
		{[][2]string{{"CloisonOS-HTTP-Test", secret}}, []string{"Cloisonos-Http-Test"}, "HTTP réservé"},
		{[][2]string{{"CloisonOS_API_Force_Create", "true"}}, []string{"Cloisonos_api_force_create"}, "soulignés"},
		{[][2]string{{VersionHeader, "2026-12"}}, []string{"Cloisonos-Api-Version"}, "version (cloisonos#72)"},
		{[][2]string{{ForceCreateHeader, "true"}, {"cloisonos-api-force-create", "false"}},
			[]string{"Cloisonos-Api-Force-Create"}, "admis, répété"},
		{[][2]string{{CSRFHeader, secret}, {"CloisonOS-ALLOY-B", secret}, {"CloisonOS-A", secret}},
			[]string{"Cloisonos-A", "Cloisonos-Alloy-B"}, "plusieurs, triés"},
		{[][2]string{{"CloisonOS-" + strings.Repeat("A", 300), secret}},
			[]string{"Cloisonos-A" + strings.Repeat("a", maxHeaderName-len("Cloisonos-A"))}, "nom tronqué"},
	} {
		for _, rq := range paths {
			body := ""
			if rq[0] == "POST" {
				body = login("alice", "bonne", "123456")
			}
			hdr := append([][2]string{{"Authorization", "Bearer " + lr.Token}}, c.hdr...)
			w := hz.doHeaders(rq[0], rq[1], body, hdr)
			p := problemOf(t, w, http.StatusBadRequest, apiv0.CodeInvalidHeader)
			if len(p.Errors) != len(c.bad) {
				t.Errorf("%s, %s %s : errors %+v", c.what, rq[0], rq[1], p.Errors)
				continue
			}
			for i, e := range p.Errors {
				if e.Parameter != c.bad[i] || e.Pointer != "" || e.Detail == "" {
					t.Errorf("%s, %s %s : %+v", c.what, rq[0], rq[1], e)
				}
			}
			if strings.Contains(w.Body.String(), secret) {
				t.Errorf("%s : valeur de l'en-tête rendue : %s", c.what, w.Body)
			}
		}
	}
	// Beaucoup d'en-têtes fautifs : errors[] borné.
	var many [][2]string
	for i := range maxHeaderReport + 10 {
		many = append(many, [2]string{"CloisonOS-N" + strings.Repeat("x", i), "1"})
	}
	if p := problemOf(t, hz.doHeaders("GET", "/", "", many), http.StatusBadRequest, apiv0.CodeInvalidHeader); len(p.Errors) != maxHeaderReport {
		t.Errorf("%d erreurs rendues", len(p.Errors))
	}
	// Aucune route atteinte : ni cloison-authd, ni la session (DELETE refusé).
	if hz.auth.calls != calls {
		t.Fatal("cloison-authd interrogé malgré un en-tête refusé")
	}
	if w := hz.do("GET", apiv0.Base+apiv0.PathWhoami, "", lr.Token); w.Code != http.StatusOK {
		t.Fatalf("session fermée malgré un en-tête refusé : %d", w.Code)
	}
	// Avant l'appliance non initialisée ; après la taille des corps.
	hz.srv.Ready = func() bool { return false }
	hz.h = observe(hz.srv.Handler())
	hdr := [][2]string{{"CloisonOS-Inconnu", "1"}}
	problemOf(t, hz.doHeaders("GET", apiv0.Base+apiv0.PathStatus, "", hdr), http.StatusBadRequest, apiv0.CodeInvalidHeader)
	r := httptest.NewRequest("POST", apiv0.Base+apiv0.PathSession, strings.NewReader("{}"))
	r.Header.Set("CloisonOS-Inconnu", "1")
	r.ContentLength = MaxObjectBody + 1
	w = httptest.NewRecorder()
	hz.h.ServeHTTP(w, r)
	problemOf(t, w, http.StatusRequestEntityTooLarge, apiv0.CodePayloadTooLarge)
}

// Les en-têtes admis passent ; les anciens noms (X-Force-*, X-CSRF-Token) restent
// des en-têtes ordinaires, sans aucun effet, jamais refusés.
func TestAllowedAndOldHeaders(t *testing.T) {
	hz := newHarness(t)
	w := hz.doHeaders("POST", apiv0.Base+apiv0.PathSession, login("alice", "bonne", "123456"),
		[][2]string{{"cloisonos-api-force-create", "true"}, {"X-Force-Delete", "true"}, {"X-CSRF-Token", "x"},
			{"X-Cloisonos-Test", "1"}, {"Cloison-API-Test", "1"}})
	if w.Code != http.StatusCreated {
		t.Fatalf("en-têtes admis ou ordinaires : %d %s", w.Code, w.Body)
	}
	for _, path := range []string{"/", apiv0.Base + apiv0.PathStatus} {
		if w := hz.doHeaders("GET", path, "", [][2]string{{"X-Force-Create", "true"}}); w.Code == http.StatusBadRequest {
			t.Fatalf("%s : ancien nom refusé : %s", path, w.Body)
		}
	}
	// Session par cookie : le jeton anti-CSRF sous l'ancien nom n'est pas lu (403),
	// sous le nouveau nom, casse indifférente, il l'est.
	w = hz.doWeb("POST", apiv0.Base+apiv0.PathSession, webLogin("alice", "bonne", "123456"), nil, "")
	var lr loginResponse
	_ = json.Unmarshal(w.Body.Bytes(), &lr)
	c := sessionCookie(w)
	r := httptest.NewRequest("DELETE", apiv0.Base+apiv0.PathSession, nil)
	r.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value})
	r.Header.Set("X-CSRF-Token", lr.CSRFToken)
	w = httptest.NewRecorder()
	hz.h.ServeHTTP(w, r)
	problemOf(t, w, http.StatusForbidden, apiv0.CodeCSRFFailed)
	r = httptest.NewRequest("DELETE", apiv0.Base+apiv0.PathSession, nil)
	r.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value})
	r.Header["Cloisonos-Api-Csrf-Token"] = []string{lr.CSRFToken}
	w = httptest.NewRecorder()
	hz.h.ServeHTTP(w, r)
	if w.Code != http.StatusNoContent {
		t.Fatalf("nouveau nom : %d %s", w.Code, w.Body)
	}
}

// Durcissement lié (A43, § 2 bis point 5) : le CORS n'est jamais ouvert (aucun
// en-tête Access-Control-*, préflight sans autorisation), Vary ne porte jamais
// Origin, et aucune réponse n'est compressée, en particulier celles qui portent
// un secret (jeton de session, csrf_token : BREACH).
func TestNoCORSNoVaryOriginNoCompression(t *testing.T) {
	hz := newHarness(t)
	w := hz.do("POST", apiv0.Base+apiv0.PathSession, login("alice", "bonne", "123456"), "")
	var lr loginResponse
	_ = json.Unmarshal(w.Body.Bytes(), &lr)
	w = hz.doWeb("POST", apiv0.Base+apiv0.PathSession, webLogin("alice", "bonne", "123456"), nil, "")
	cookie := sessionCookie(w)
	check := func(what string, w *httptest.ResponseRecorder) {
		t.Helper()
		for k, v := range w.Header() {
			if strings.HasPrefix(strings.ToLower(k), "access-control-") {
				t.Errorf("%s : %s: %v", what, k, v)
			}
		}
		for _, v := range w.Header().Values("Vary") {
			if strings.Contains(strings.ToLower(v), "origin") {
				t.Errorf("%s : Vary: %s", what, v)
			}
		}
		if ce := w.Header().Get("Content-Encoding"); ce != "" {
			t.Errorf("%s : Content-Encoding: %s", what, ce)
		}
		if strings.HasPrefix(w.Body.String(), "\x1f\x8b") {
			t.Errorf("%s : corps compressé", what)
		}
	}
	browser := [][2]string{{"Origin", "https://attaquant.example"}, {"Accept-Encoding", "gzip, deflate, br, zstd"}}
	bearer := append([][2]string{{"Authorization", "Bearer " + lr.Token}}, browser...)
	// Toutes les routes de la table, avec et sans session, et l'interface web.
	// DELETE /session en dernier : il ferme la session.
	for _, rt := range append(slices.DeleteFunc(slices.Clone(routes), func(rt route) bool { return rt.method == "DELETE" }),
		slices.DeleteFunc(slices.Clone(routes), func(rt route) bool { return rt.method != "DELETE" })...) {
		path := apiv0.Base + strings.NewReplacer("{enclave}", "edge", "{tunnel}", "paris").Replace(rt.path)
		body := ""
		if rt.request != nil {
			body = login("alice", "bonne", "123456")
		}
		for _, hdr := range [][][2]string{browser, bearer} {
			check(rt.method+" "+path, hz.doHeaders(rt.method, path, body, hdr))
		}
	}
	for _, path := range []string{"/", "/js/api.js", "/css/cloison.css", "/inconnu", "/api/inconnu"} {
		check("GET "+path, hz.doHeaders("GET", path, "", browser))
	}
	// Préflight CORS : jamais d'autorisation, sur l'API comme sur l'interface.
	preflight := append([][2]string{{"Access-Control-Request-Method", "POST"},
		{"Access-Control-Request-Headers", "content-type, cloisonos-api-csrf-token"}}, browser...)
	for _, path := range []string{apiv0.Base + apiv0.PathSession, apiv0.Base + apiv0.PathWhoami, "/", "/api/inconnu"} {
		w := hz.doHeaders("OPTIONS", path, "", preflight)
		check("OPTIONS "+path, w)
		if w.Code < 400 {
			t.Errorf("OPTIONS %s : %d", path, w.Code)
		}
	}
	// Réponses qui portent un secret, demandées avec compression : jamais
	// compressées (ouverture par jeton et par cookie, whoami par cookie).
	w = hz.doHeaders("POST", apiv0.Base+apiv0.PathSession, login("alice", "bonne", "123456"), browser)
	check("POST /session (bearer)", w)
	if !strings.Contains(w.Body.String(), `"token"`) {
		t.Fatalf("ouverture : %d %s", w.Code, w.Body)
	}
	w = hz.doHeaders("POST", apiv0.Base+apiv0.PathSession, webLogin("alice", "bonne", "123456"), browser)
	check("POST /session (cookie)", w)
	r := httptest.NewRequest("GET", apiv0.Base+apiv0.PathWhoami, nil)
	r.AddCookie(&http.Cookie{Name: cookie.Name, Value: cookie.Value})
	r.Header.Set("Accept-Encoding", "gzip")
	r.Header.Set("Origin", "https://attaquant.example")
	w = httptest.NewRecorder()
	hz.h.ServeHTTP(w, r)
	check("GET /whoami (cookie)", w)
	if !strings.Contains(w.Body.String(), `"csrf_token"`) {
		t.Fatalf("whoami : %d %s", w.Code, w.Body)
	}
}
