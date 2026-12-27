// SPDX-License-Identifier: BSD-2-Clause

package webui

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"path"
	"regexp"
	"strings"
	"testing"
)

func get(t *testing.T, h http.Handler, method, target string, hdr ...string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, target, nil)
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// sources rend les fichiers texte embarqués (HTML, CSS, JS), par chemin servi.
func sources(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := fs.WalkDir(static, "static", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		switch path.Ext(p) {
		case ".html", ".css", ".js":
			b, err := static.ReadFile(p)
			if err != nil {
				return err
			}
			out[strings.TrimPrefix(p, "static")] = string(b)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestServe(t *testing.T) {
	h := Handler()
	w := get(t, h, "GET", "/")
	if w.Code != 200 || w.Header().Get("Content-Type") != "text/html; charset=utf-8" ||
		!strings.Contains(w.Body.String(), `<html lang="fr">`) {
		t.Fatalf("/ : %d %s", w.Code, w.Header().Get("Content-Type"))
	}
	etag := w.Header().Get("ETag")
	if etag == "" || w.Header().Get("Cache-Control") != "no-cache" {
		t.Fatalf("cache : ETag %q, Cache-Control %q", etag, w.Header().Get("Cache-Control"))
	}
	if w := get(t, h, "GET", "/", "If-None-Match", etag); w.Code != http.StatusNotModified || w.Body.Len() != 0 {
		t.Fatalf("revalidation : %d, %d octets", w.Code, w.Body.Len())
	}
	if w := get(t, h, "HEAD", "/"); w.Code != 200 || w.Body.Len() != 0 {
		t.Fatalf("HEAD : %d, %d octets", w.Code, w.Body.Len())
	}
	for target, ctype := range map[string]string{
		"/css/cloison.css":          "text/css; charset=utf-8",
		"/js/app.js":                "text/javascript; charset=utf-8",
		"/img/icone-simplifiee.svg": "image/svg+xml",
		"/img/icone-32.png":         "image/png",
	} {
		if w := get(t, h, "GET", target); w.Code != 200 || w.Header().Get("Content-Type") != ctype {
			t.Errorf("%s : %d %q", target, w.Code, w.Header().Get("Content-Type"))
		}
	}
	// Ni liste de répertoire, ni second chemin pour l'index, ni sortie de static/.
	for _, target := range []string{"/index.html", "/js/", "/js", "/img/", "/inconnu", "/webui.go",
		"/../webui.go", "/js/../../webui.go", "/static/index.html", "//"} {
		if w := get(t, h, "GET", target); w.Code != http.StatusNotFound {
			t.Errorf("%s : %d, 404 attendu", target, w.Code)
		}
	}
	for _, method := range []string{"POST", "PUT", "DELETE", "PATCH"} {
		if w := get(t, h, method, "/"); w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != "GET, HEAD" {
			t.Errorf("%s / : %d, Allow %q", method, w.Code, w.Header().Get("Allow"))
		}
	}
}

// La CSP interdit tout code ou style en ligne et toute ressource externe : les
// sources ne doivent pas en contenir, sans quoi la page casserait en silence.
func TestSourcesObeyCSP(t *testing.T) {
	h := Handler()
	src := sources(t)
	index := src["/index.html"]
	if index == "" {
		t.Fatal("index.html absent")
	}
	for _, re := range []string{`(?i)<style`, `(?i)\sstyle\s*=`, `(?i)\son[a-z]+\s*=`, `(?i)javascript:`,
		`(?i)<script(?:[^>]*)>[^<]`, `(?i)<(?:iframe|object|embed|base)\b`} {
		if m := regexp.MustCompile(re).FindString(index); m != "" {
			t.Errorf("index.html : %q interdit par la CSP", m)
		}
	}
	// Toute ressource citée est locale, absolue, et servie.
	refs := regexp.MustCompile(`(?:src|href)="([^"]*)"`).FindAllStringSubmatch(index, -1)
	if len(refs) < 4 {
		t.Fatalf("ressources citées : %d", len(refs))
	}
	for _, m := range refs {
		ref := m[1]
		if strings.HasPrefix(ref, "#") {
			continue
		}
		if !strings.HasPrefix(ref, "/") || strings.HasPrefix(ref, "//") {
			t.Errorf("ressource non locale : %q", ref)
			continue
		}
		if w := get(t, h, "GET", ref); w.Code != 200 {
			t.Errorf("ressource citée mais non servie : %q (%d)", ref, w.Code)
		}
	}
	external := regexp.MustCompile(`(?i)(?:https?:)?//[a-z0-9.-]+\.[a-z]{2,}|@import|url\(`)
	dynamic := regexp.MustCompile(`\beval\s*\(|new\s+Function|innerHTML|outerHTML|insertAdjacentHTML|document\.write|\.style\b|setAttribute\(\s*'style'`)
	imports := regexp.MustCompile(`(?m)^import .* from '([^']+)';$`)
	for name, text := range src {
		if m := external.FindString(text); m != "" {
			t.Errorf("%s : ressource externe ou importée %q", name, m)
		}
		if path.Ext(name) != ".js" {
			continue
		}
		if m := dynamic.FindString(text); m != "" {
			t.Errorf("%s : %q interdit (CSP, DOM en texte seulement)", name, m)
		}
		for _, m := range imports.FindAllStringSubmatch(text, -1) {
			if w := get(t, h, "GET", path.Join(path.Dir(name), m[1])); w.Code != 200 {
				t.Errorf("%s : module importé non servi : %q", name, m[1])
			}
		}
	}
}

// Accessibilité de base : langue, titre, champs étiquetés, zone de message.
func TestAccessibilityBasics(t *testing.T) {
	index := sources(t)["/index.html"]
	for _, want := range []string{`<html lang="fr">`, `<title>CloisonOS</title>`, `<main id="contenu"`,
		`role="alert"`, `role="status"`, `<noscript>`, `aria-controls="lateral"`, `aria-expanded="false"`,
		`aria-pressed=`, `id="vue-non-initialisee"`, `autocomplete="username"`, `autocomplete="current-password"`,
		`autocomplete="one-time-code"`} {
		if !strings.Contains(index, want) {
			t.Errorf("index.html sans %s", want)
		}
	}
	inputs := regexp.MustCompile(`<input id="([^"]+)"`).FindAllStringSubmatch(index, -1)
	if len(inputs) != 3 || strings.Count(index, "<input") != len(inputs) {
		t.Fatalf("champs : %d avec id, %d en tout", len(inputs), strings.Count(index, "<input"))
	}
	for _, m := range inputs {
		if !strings.Contains(index, `<label for="`+m[1]+`"`) {
			t.Errorf("champ %q sans étiquette", m[1])
		}
	}
	if n := strings.Count(index, "<img"); n != strings.Count(index, ` alt="`) {
		t.Errorf("images sans attribut alt : %d images", n)
	}
}

// Les chemins de l'API ne sont écrits que dans js/api.js, avec le chemin de base
// /api/v0 en un seul endroit (A32.6, cloisonos#46).
func TestAPIPathsInOneModule(t *testing.T) {
	src := sources(t)
	re := regexp.MustCompile(`/(?:api/)?v0\b|fetch\s*\(`)
	for name, text := range src {
		if name != "/js/api.js" && re.MatchString(text) {
			t.Errorf("%s : appel ou chemin de l'API hors de js/api.js", name)
		}
	}
	api := src["/js/api.js"]
	if strings.Count(api, "/v0") != 1 || !strings.Contains(api, "const BASE = '/api/v0';") ||
		strings.Count(api, "fetch(") != 1 || strings.Count(api, "fetch(BASE + ") != 1 {
		t.Errorf("js/api.js : chemin de base attendu une seule fois (constante BASE), un seul fetch")
	}
	// Erreurs lues au format RFC 9457 seulement : code stable et explication.
	for _, want := range []string{`'application/problem+json'`, `body.code`, `body.detail`, `body.title`} {
		if !strings.Contains(api, want) {
			t.Errorf("js/api.js : lecture RFC 9457 sans %s", want)
		}
	}
	for _, old := range []string{`body.error`, `body.message`} {
		if strings.Contains(api, old) {
			t.Errorf("js/api.js : ancienne forme d'erreur lue (%s)", old)
		}
	}
}

// Défauts relevés sur mobile (ADR-0039) : aucune prise de focus ne fait défiler
// la page, et la navigation devient un tiroir sur petite largeur.
func TestMobileGuards(t *testing.T) {
	src := sources(t)
	bare := regexp.MustCompile(`\.focus\(\s*\)`)
	for name, text := range src {
		if path.Ext(name) == ".js" && bare.MatchString(text) {
			t.Errorf("%s : focus() sans preventScroll", name)
		}
	}
	css := src["/css/cloison.css"]
	for _, want := range []string{`@media (max-width: 48rem)`, `.tiroir-ouvert .lateral`, `:root[data-densite="compacte"]`,
		`@media (prefers-color-scheme: dark)`} {
		if !strings.Contains(css, want) {
			t.Errorf("cloison.css sans %s", want)
		}
	}
	// Le code not_initialized est traité à part de l'API indisponible.
	if !strings.Contains(src["/js/app.js"], "'not_initialized'") || !strings.Contains(src["/js/login.js"], "'not_initialized'") {
		t.Error("code not_initialized non distingué dans app.js ou login.js")
	}
}
