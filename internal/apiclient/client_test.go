// SPDX-License-Identifier: BSD-2-Clause

package apiclient

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/pki"
	"github.com/Cloison-OS/cloisonos/internal/seal"
)

// authority crée une autorité d'appliance de test, scellée par un facteur
// opérateur (admis dans les deux flavors).
func authority(t *testing.T, names ...string) *pki.Authority {
	t.Helper()
	dir := t.TempDir()
	f, err := seal.NewOperatorFactor([]byte("banc"), seal.Argon2Params{Time: 2, Memory: 19 * 1024, Threads: 1})
	if err != nil {
		t.Fatal(err)
	}
	sd, err := seal.OpenDir(filepath.Join(dir, "seal"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sd.Close() })
	s, err := seal.Create(sd, "essai", f)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	a, err := pki.Init(s, names, pki.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// server décrit un serveur de test : chaîne servie et racine.
type server struct {
	addr string
	root *x509.Certificate
	pin  [sha256.Size]byte
}

// serve lance un serveur TLS au certificat émis par la mini-PKI pour 127.0.0.1 et
// localhost. withRoot : la chaîne servie se termine par la racine, comme celle de
// cloison-apid.
func serve(t *testing.T, h http.Handler, maxVersion uint16, withRoot bool) server {
	t.Helper()
	a := authority(t, "127.0.0.1", "localhost")
	cert, err := a.GenerateServer([]string{"127.0.0.1", "localhost"})
	if err != nil {
		t.Fatal(err)
	}
	if withRoot {
		cert.Certificate = append(cert.Certificate, a.Root().Raw)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert},
		MinVersion: tls.VersionTLS12, MaxVersion: maxVersion})
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return server{addr: ln.Addr().String(), root: a.Root(), pin: sha256.Sum256(a.Root().Raw)}
}

func pinOnly(s server) Trust { return Trust{Pin: &s.pin} }

func TestParseFingerprint(t *testing.T) {
	want := sha256.Sum256([]byte("x"))
	text := FormatFingerprint(want)
	for _, s := range []string{text, strings.ToLower(text), strings.ReplaceAll(text, ":", ""), "  " + text + "\n"} {
		got, err := ParseFingerprint(s)
		if err != nil || got != want {
			t.Errorf("%q : %v", s, err)
		}
	}
	for _, s := range []string{"", "AA:BB", text + ":00", strings.Replace(text, text[:2], "ZZ", 1)} {
		if _, err := ParseFingerprint(s); err == nil {
			t.Errorf("%q acceptée", s)
		}
	}
}

func TestNewAddress(t *testing.T) {
	pin := Trust{Pin: &[sha256.Size]byte{}}
	for addr, want := range map[string][2]string{
		"10.0.3.15":      {"https://10.0.3.15:443", "10.0.3.15"},
		"10.0.3.15:8443": {"https://10.0.3.15:8443", "10.0.3.15"},
		"fd00::1":        {"https://[fd00::1]:443", "fd00::1"},
		"[fd00::1]:8443": {"https://[fd00::1]:8443", "fd00::1"},
		"routeur.lan":    {"https://routeur.lan:443", "routeur.lan"},
	} {
		c, err := New(addr, pin, time.Second)
		if err != nil || c.base != want[0] || c.server != want[1] {
			t.Errorf("%s : %+v, %v", addr, c, err)
		}
	}
	for _, addr := range []string{"", "https://10.0.3.15", "admin@10.0.3.15", "10.0.3.15/v0"} {
		if _, err := New(addr, pin, time.Second); err == nil {
			t.Errorf("%q acceptée", addr)
		}
	}
	if c, err := New("10.0.3.15", Trust{Pin: pin.Pin, Server: "api.cloison.internal"}, time.Second); err != nil || c.server != "api.cloison.internal" {
		t.Errorf("nom imposé : %+v, %v", c, err)
	}
	if _, err := New("10.0.3.15", Trust{Pin: pin.Pin, Server: "a/b"}, time.Second); err == nil {
		t.Error("nom invalide accepté")
	}
	if _, err := New("10.0.3.15", Trust{}, time.Second); err == nil {
		t.Error("client sans ancre accepté")
	}
}

func TestTrustRoot(t *testing.T) {
	a := authority(t, "127.0.0.1")
	root, err := ParseRoot(a.RootPEM())
	if err != nil || !root.Equal(a.Root()) {
		t.Fatalf("ParseRoot : %v", err)
	}
	fp := RootFingerprint(root)
	if fp != sha256.Sum256(a.Root().Raw) || FormatFingerprint(fp) != a.RootFingerprint() {
		t.Fatal("empreinte de la racine différente de celle de la console")
	}
	if _, err := New("127.0.0.1", Trust{Root: root, Pin: &fp}, time.Second); err != nil {
		t.Fatal(err)
	}
	other := fp
	other[3] ^= 1
	var pe *PinError
	if _, err := New("127.0.0.1", Trust{Root: root, Pin: &other}, time.Second); !errors.As(err, &pe) || pe.Got != fp {
		t.Fatalf("racine et empreinte discordantes acceptées : %v", err)
	}
	// Un intermédiaire ou une feuille ne sont pas des racines.
	inter := a.Intermediate("services")
	if _, err := New("127.0.0.1", Trust{Root: inter}, time.Second); err == nil {
		t.Fatal("intermédiaire accepté comme racine")
	}
	for _, bad := range []string{"", "pas du PEM", string(a.RootPEM()) + string(a.RootPEM())} {
		if _, err := ParseRoot([]byte(bad)); err == nil {
			t.Errorf("%.20q accepté", bad)
		}
	}
}

func exchangeMux(t *testing.T) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v0/session", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("Content-Type %q", r.Header.Get("Content-Type"))
		}
		if !strings.Contains(r.Header.Get("Accept"), "application/problem+json") {
			t.Errorf("Accept %q", r.Header.Get("Accept"))
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"token":"jeton","expires_at":"2026-12-24T10:15:00Z","second_factor":"totp"}`))
	})
	mux.HandleFunc("GET /api/v0/whoami", func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("Authorization") {
		case "Bearer jeton":
		case "Bearer init":
			w.Header().Set("Content-Type", "application/problem+json")
			w.Header().Set("Retry-After", "30")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"type":"https://cloison-os.fr/api/problemes/not_initialized","title":"Service Unavailable","status":503,` +
				`"detail":"Appliance non initialisée.","code":"not_initialized"}`))
			return
		case "Bearer champ":
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"type":"https://cloison-os.fr/api/problemes/invalid_reference","title":"Bad Request","status":400,"code":"invalid_reference",` +
				`"errors":[{"parameter":"tunnel","detail":"nom invalide"}]}`))
			return
		case "Bearer ancien":
			// Ancienne forme ({error, message}) ou type autre : ni code ni message repris.
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid_token","message":"ancienne forme","code":"invalid_token"}`))
			return
		default:
			w.Header().Set("Content-Type", "application/problem+json")
			w.Header().Set("Retry-After", "42")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"type":"https://cloison-os.fr/api/problemes/too_many_attempts","title":"Too Many Requests","status":429,` +
				`"detail":"Trop d'essais.","code":"too_many_attempts"}`))
			return
		}
		_, _ = w.Write([]byte(`{"user":"alice","second_factor":"totp","expires_at":"2026-12-24T10:15:00Z"}`))
	})
	mux.HandleFunc("GET /api/v0/status", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://198.51.100.1/api/v0/status", http.StatusTemporaryRedirect)
	})
	return mux
}

// Empreinte seule (racine tirée de la chaîne) ou racine fournie : même échange.
func TestVerifiedExchange(t *testing.T) {
	srv := serve(t, exchangeMux(t), 0, true)
	for name, trust := range map[string]Trust{
		"empreinte":      pinOnly(srv),
		"racine fournie": {Root: srv.root},
		"nom imposé":     {Pin: &srv.pin, Server: "localhost"},
	} {
		c, err := New(srv.addr, trust, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		s, err := c.Login(ctx, "alice", "bonne", "123456")
		if err != nil || s.Token != "jeton" || s.SecondFactor != "totp" || s.ExpiresAt.IsZero() {
			t.Fatalf("%s : %+v %v", name, s, err)
		}
		if !c.root.Equal(srv.root) {
			t.Fatalf("%s : racine retenue différente", name)
		}
		w, raw, err := c.Whoami(ctx, s.Token)
		if err != nil || w.User != "alice" || len(raw) == 0 {
			t.Fatalf("%s : %+v %v", name, w, err)
		}
		var ae *Error
		if _, _, err := c.Whoami(ctx, "autre"); !errors.As(err, &ae) || ae.Status != 429 ||
			ae.Kind != "too_many_attempts" || ae.RetryAfter != 42*time.Second || ae.Error() != "Trop d'essais." || ae.NotInitialized() {
			t.Fatalf("%s : %v", name, err)
		}
		// Erreurs RFC 9457 : not_initialized distinct par son code, champs fautifs,
		// titre à défaut d'explication ; une autre forme n'est pas lue.
		if _, _, err := c.Whoami(ctx, "init"); !errors.As(err, &ae) || ae.Status != 503 || !ae.NotInitialized() ||
			ae.RetryAfter != 30*time.Second || ae.Message != "Appliance non initialisée." {
			t.Fatalf("%s : %v", name, err)
		}
		if _, _, err := c.Whoami(ctx, "champ"); !errors.As(err, &ae) || ae.Kind != "invalid_reference" || ae.Message != "Bad Request" ||
			len(ae.Fields) != 1 || ae.Fields[0].Parameter != "tunnel" || ae.Fields[0].Detail != "nom invalide" {
			t.Fatalf("%s : %+v", name, ae)
		}
		if _, _, err := c.Whoami(ctx, "ancien"); !errors.As(err, &ae) || ae.Status != 401 || ae.Kind != "" ||
			ae.Error() != "réponse 401 de l'API" {
			t.Fatalf("%s : %+v", name, ae)
		}
		// Aucune redirection suivie : le jeton ne part que vers l'API vérifiée.
		if _, _, err := c.Status(ctx, s.Token); !errors.As(err, &ae) || ae.Status != http.StatusTemporaryRedirect {
			t.Fatalf("%s : %v", name, err)
		}
	}
}

func counting(hits *atomic.Int32) http.Handler {
	return http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) })
}

func TestPinMismatch(t *testing.T) {
	var hits atomic.Int32
	srv := serve(t, counting(&hits), 0, true)
	other := srv.pin
	other[0] ^= 1
	c, _ := New(srv.addr, Trust{Pin: &other}, 5*time.Second)
	if _, err := c.Login(context.Background(), "alice", "bonn\xe9", "123456"); err == nil || !strings.Contains(err.Error(), "UTF-8") ||
		strings.Contains(err.Error(), "bonn") {
		t.Errorf("phrase hors UTF-8 : %v", err)
	}
	_, err := c.Login(context.Background(), "alice", "bonne", "123456")
	var pe *PinError
	if !errors.Is(err, ErrPin) || !errors.As(err, &pe) || !pe.Presented || pe.Got != srv.pin {
		t.Fatalf("%v", err)
	}
	if hits.Load() != 0 {
		t.Fatal("requête envoyée malgré l'empreinte inattendue")
	}
}

// Serveur qui ne présente pas sa racine : l'empreinte seule ne suffit pas, la
// racine fournie, si.
func TestRootNotPresented(t *testing.T) {
	var hits atomic.Int32
	srv := serve(t, counting(&hits), 0, false)
	c, _ := New(srv.addr, pinOnly(srv), 5*time.Second)
	_, _, err := c.Status(context.Background(), "jeton")
	var pe *PinError
	if !errors.As(err, &pe) || pe.Presented || hits.Load() != 0 {
		t.Fatalf("%v", err)
	}
	c, _ = New(srv.addr, Trust{Root: srv.root}, 5*time.Second)
	if _, _, err := c.Status(context.Background(), "jeton"); err == nil || hits.Load() != 1 {
		t.Fatalf("racine fournie : %v, %d requêtes", err, hits.Load())
	}
}

// Une autre autorité, même présentée entière, n'est pas celle épinglée ; la racine
// fournie ne valide pas non plus le certificat d'une autre autorité.
func TestOtherAuthority(t *testing.T) {
	var hits atomic.Int32
	srv := serve(t, counting(&hits), 0, true)
	mine := authority(t, "127.0.0.1")
	fp := RootFingerprint(mine.Root())
	for _, trust := range []Trust{{Pin: &fp}, {Root: mine.Root()}} {
		c, _ := New(srv.addr, trust, 5*time.Second)
		if _, err := c.Login(context.Background(), "alice", "bonne", "123456"); err == nil {
			t.Fatal("certificat d'une autre autorité accepté")
		}
	}
	if hits.Load() != 0 {
		t.Fatal("requête envoyée à une autre autorité")
	}
}

// Le nom vérifié doit figurer dans le certificat : bonne racine, mauvais nom, refus.
func TestHostnameChecked(t *testing.T) {
	var hits atomic.Int32
	srv := serve(t, counting(&hits), 0, true)
	for _, trust := range []Trust{
		{Pin: &srv.pin, Server: "autre.example"},
		{Root: srv.root, Server: "192.0.2.1"},
	} {
		c, _ := New(srv.addr, trust, 5*time.Second)
		_, _, err := c.Status(context.Background(), "jeton")
		var he x509.HostnameError
		if !errors.As(err, &he) {
			t.Fatalf("%s : %v", trust.Server, err)
		}
	}
	if hits.Load() != 0 {
		t.Fatal("requête envoyée malgré un nom absent du certificat")
	}
}

func TestTLS12Refused(t *testing.T) {
	var hits atomic.Int32
	srv := serve(t, counting(&hits), tls.VersionTLS12, true)
	for _, trust := range []Trust{pinOnly(srv), {Root: srv.root}} {
		c, _ := New(srv.addr, trust, 5*time.Second)
		if _, _, err := c.Status(context.Background(), "jeton"); err == nil {
			t.Fatal("serveur limité à TLS 1.2 accepté")
		}
	}
	if hits.Load() != 0 {
		t.Fatal("requête envoyée en TLS 1.2")
	}
}

func TestPlainTextRefused(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.NotFoundHandler(), ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()
	c, _ := New(ln.Addr().String(), Trust{Pin: &[sha256.Size]byte{}}, 5*time.Second)
	if _, _, err := c.Status(context.Background(), "jeton"); err == nil {
		t.Fatal("serveur en clair accepté")
	}
}

// status : un état unhealthy (503, application/json) est une réponse ; les autres
// 503 sont des erreurs ; 204 sans session : état minimal désactivé.
func TestStatusAnswers(t *testing.T) {
	const state = `{"status":"unhealthy","name":"gw1","components":{"dns":"unhealthy","ntp":"healthy"}}`
	for _, c := range []struct {
		name, token, ctype, body string
		code                     int
		check                    func(Status, error) bool
	}{
		{"unhealthy", "", "application/json; charset=utf-8", state, 503, func(s Status, err error) bool {
			return err == nil && s.Status == "unhealthy" && s.Name == "gw1" && s.Components["dns"] == "unhealthy"
		}},
		{"non initialisée", "", "application/problem+json", `{"status":503,"code":"not_initialized","detail":"x"}`, 503,
			func(_ Status, err error) bool { var ae *Error; return errors.As(err, &ae) && ae.NotInitialized() }},
		{"passerelle", "", "text/html", "<h1>503</h1>", 503,
			func(_ Status, err error) bool {
				var ae *Error
				return errors.As(err, &ae) && ae.Status == 503 && ae.Kind == ""
			}},
		{"désactivé", "", "", "", 204, func(_ Status, err error) bool { return errors.Is(err, ErrStatusDisabled) }},
		{"204 avec jeton", "jeton", "", "", 204, func(_ Status, err error) bool { var ae *Error; return errors.As(err, &ae) }},
		{"200 vide", "", "application/json", "", 200,
			func(_ Status, err error) bool { return err != nil && !errors.Is(err, ErrStatusDisabled) }},
	} {
		srv := serve(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if (r.Header.Get("Authorization") != "") != (c.token != "") {
				t.Errorf("%s : Authorization %q", c.name, r.Header.Get("Authorization"))
			}
			if c.ctype != "" {
				w.Header().Set("Content-Type", c.ctype)
			}
			w.WriteHeader(c.code)
			_, _ = w.Write([]byte(c.body))
		}), 0, true)
		cl, _ := New(srv.addr, pinOnly(srv), 5*time.Second)
		if s, _, err := cl.Status(context.Background(), c.token); !c.check(s, err) {
			t.Errorf("%s : %+v %v", c.name, s, err)
		}
	}
}

// Collections : toutes les pages sont suivies ; une API qui n'en finit pas, ou une
// erreur en cours de route, rend une erreur, jamais une liste partielle.
func TestListPages(t *testing.T) {
	var endless, broken bool
	srv := serve(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cur := r.URL.Query().Get("cursor")
		switch {
		case broken && cur != "":
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"status":503,"code":"enclaves_unavailable","detail":"x"}`))
		case cur == "" || endless:
			_, _ = w.Write([]byte(`{"items":[{"id":0,"name":"system","status":{"state":"up"}}],"next_cursor":"a_-"}`))
		default:
			_, _ = w.Write([]byte(`{"items":[{"id":1,"name":"mgmt","status":{"state":"up"}}]}`))
		}
	}), 0, true)
	c, _ := New(srv.addr, pinOnly(srv), 5*time.Second)
	all, raw, err := c.Enclaves(context.Background(), "jeton")
	if err != nil || len(all) != 2 || all[1].Name != "mgmt" || all[1].ID != 1 ||
		string(raw) != `{"items":[{"id":0,"name":"system","status":{"state":"up"}},{"id":1,"name":"mgmt","status":{"state":"up"}}]}` {
		t.Fatalf("%+v %s %v", all, raw, err)
	}
	broken = true
	var ae *Error
	if all, _, err = c.Enclaves(context.Background(), "jeton"); !errors.As(err, &ae) || ae.Kind != "enclaves_unavailable" || all != nil {
		t.Fatalf("%+v %v", all, err)
	}
	broken, endless = false, true
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if all, _, err = c.Enclaves(ctx, "jeton"); err == nil || all != nil {
		t.Fatalf("%d éléments, %v", len(all), err)
	}
}
