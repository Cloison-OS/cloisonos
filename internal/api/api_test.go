// SPDX-License-Identifier: BSD-2-Clause

package api

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/apiv0"
	"github.com/Cloison-OS/cloisonos/internal/audit"
	"github.com/Cloison-OS/cloisonos/internal/authd"
	"github.com/Cloison-OS/cloisonos/internal/naming"
	"github.com/Cloison-OS/cloisonos/internal/ratelimit"
	"github.com/Cloison-OS/cloisonos/internal/session"
	"github.com/Cloison-OS/cloisonos/internal/status"
	"github.com/Cloison-OS/cloisonos/internal/tunnelapply"
	"github.com/Cloison-OS/cloisonos/internal/webui"
)

// Faux cloison-authd : accepte alice/bonne/123456 et alice/bonne/<code de secours>.
type fakeAuth struct {
	mu    sync.Mutex
	calls int
	next  *authd.Result
}

func (f *fakeAuth) Check(_ context.Context, user, pass, code, origin string) authd.Result {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.next != nil {
		return *f.next
	}
	switch {
	case user == "alice" && pass == "bonne" && code == "123456":
		return authd.Result{Outcome: authd.Accepted}
	case user == "alice" && pass == "bonne" && code == "bcde fghj knpr stuv":
		return authd.Result{Outcome: authd.Accepted, Recovery: true, RecoveryLeft: 4}
	case user == "verrou":
		return authd.Result{Outcome: authd.Locked}
	}
	return authd.Result{Outcome: authd.Refused}
}

type harness struct {
	srv   *Server
	h     http.Handler
	auth  *fakeAuth
	audit *audit.Memory
	slept []time.Duration
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	store, _ := session.New(session.DefaultTTL)
	hz := &harness{auth: &fakeAuth{}, audit: &audit.Memory{}}
	hz.srv = &Server{
		Auth: hz.auth, Sessions: store,
		PerOrigin: ratelimit.New(10, 5*time.Minute), PerUser: ratelimit.New(10, 5*time.Minute),
		Status: &status.Source{OSRelease: "/nonexistent", DNSProbe: "fdn.fr",
			ProbeFunc: func(context.Context, string, string) status.DNSResult {
				return status.DNSResult{State: "validated", Probe: "fdn.fr"}
			},
			SyncFunc: func() (bool, bool) { return true, true }},
		Audit: hz.audit, Floor: 1500 * time.Millisecond,
		Web: webui.Handler(),
	}
	hz.srv.sleep = func(_ context.Context, d time.Duration) { hz.slept = append(hz.slept, d) }
	hz.h = observe(hz.srv.Handler())
	return hz
}

func (hz *harness) do(method, path, body, token string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.RemoteAddr = "192.0.2.50:41000"
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	hz.h.ServeHTTP(w, r)
	return w
}

// doHeader : requête avec un en-tête quelconque, même vide.
func (hz *harness) doHeader(method, path, name, value string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, nil)
	r.RemoteAddr = "192.0.2.50:41000"
	r.Header[http.CanonicalHeaderKey(name)] = []string{value}
	w := httptest.NewRecorder()
	hz.h.ServeHTTP(w, r)
	return w
}

// doWeb : requête d'un navigateur, avec le cookie de session et, s'il est donné,
// le jeton anti-CSRF.
func (hz *harness) doWeb(method, path, body string, cookie *http.Cookie, csrf string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.RemoteAddr = "192.0.2.50:41000"
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	if cookie != nil {
		r.AddCookie(&http.Cookie{Name: cookie.Name, Value: cookie.Value})
	}
	if csrf != "" {
		r.Header.Set(CSRFHeader, csrf)
	}
	w := httptest.NewRecorder()
	hz.h.ServeHTTP(w, r)
	return w
}

func webLogin(user, pass, code string) string {
	b, _ := json.Marshal(map[string]string{"user": user, "password": pass, "code": code, "transport": "cookie"})
	return string(b)
}

// sessionCookie rend le cookie de session posé par la réponse, ou nil.
func sessionCookie(w *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == SessionCookie {
			return c
		}
	}
	return nil
}

func login(user, pass, code string) string {
	b, _ := json.Marshal(map[string]string{"user": user, "password": pass, "code": code})
	return string(b)
}

func TestLoginWhoamiStatusLogout(t *testing.T) {
	hz := newHarness(t)
	w := hz.do("POST", "/api/v0/session", login("alice", "bonne", "123456"), "")
	if w.Code != http.StatusCreated {
		t.Fatalf("connexion : %d %s", w.Code, w.Body)
	}
	var lr loginResponse
	_ = json.Unmarshal(w.Body.Bytes(), &lr)
	if len(lr.Token) != 43 || lr.SecondFactor != "totp" || lr.RecoveryCodesLeft != nil {
		t.Fatalf("%+v", lr)
	}
	if d := time.Until(lr.ExpiresAt); d < 14*time.Minute || d > 15*time.Minute {
		t.Fatalf("expiration dans %v", d)
	}
	if len(hz.slept) != 1 || hz.slept[0] <= 0 {
		t.Fatalf("délai plancher non appliqué : %v", hz.slept)
	}

	w = hz.do("GET", "/api/v0/whoami", "", lr.Token)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"user":"alice"`) {
		t.Fatalf("whoami : %d %s", w.Code, w.Body)
	}
	w = hz.do("GET", "/api/v0/status", "", lr.Token)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"time_sync":"synchronized"`) ||
		!strings.Contains(w.Body.String(), `"state":"validated"`) {
		t.Fatalf("status : %d %s", w.Code, w.Body)
	}
	if w := hz.do("DELETE", "/api/v0/session", "", lr.Token); w.Code != http.StatusNoContent {
		t.Fatalf("déconnexion : %d", w.Code)
	}
	if w := hz.do("GET", "/api/v0/whoami", "", lr.Token); w.Code != http.StatusUnauthorized {
		t.Fatalf("jeton accepté après déconnexion : %d", w.Code)
	}
	ev := strings.Join(hz.audit.Snapshot(), "\n")
	for _, want := range []string{"event=session.opened user=alice origin=192.0.2.50 factor=totp", "event=session.closed user=alice"} {
		if !strings.Contains(ev, want) {
			t.Errorf("audit sans %q :\n%s", want, ev)
		}
	}
	if strings.Contains(ev, "bonne") || strings.Contains(ev, "123456") || strings.Contains(ev, lr.Token) {
		t.Fatalf("secret dans l'audit :\n%s", ev)
	}
}

func TestRecoveryCode(t *testing.T) {
	hz := newHarness(t)
	w := hz.do("POST", "/api/v0/session", login("alice", "bonne", "bcde fghj knpr stuv"), "")
	var lr loginResponse
	_ = json.Unmarshal(w.Body.Bytes(), &lr)
	if w.Code != 201 || lr.SecondFactor != "recovery" || lr.RecoveryCodesLeft == nil || *lr.RecoveryCodesLeft != 4 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if !strings.Contains(strings.Join(hz.audit.Snapshot(), "\n"), "event=recovery_code.used user=alice origin=192.0.2.50 left=4") {
		t.Fatal("usage du code de secours non audité")
	}
}

func TestFailuresLookAlike(t *testing.T) {
	hz := newHarness(t)
	var bodies []string
	for _, b := range []string{
		login("alice", "fausse", "123456"), // phrase fausse
		login("inconnu", "x", "123456"),    // compte inconnu ou hors groupe
		login("verrou", "x", "123456"),     // second facteur verrouillé
	} {
		w := hz.do("POST", "/api/v0/session", b, "")
		problemOf(t, w, http.StatusUnauthorized, apiv0.CodeAuthenticationFailed)
		bodies = append(bodies, w.Body.String())
	}
	if bodies[0] != bodies[1] || bodies[1] != bodies[2] {
		t.Fatalf("réponses différentes : %q", bodies)
	}
	if len(hz.slept) != 3 {
		t.Fatalf("délai plancher : %v", hz.slept)
	}
	if !strings.Contains(strings.Join(hz.audit.Snapshot(), "\n"), "reason=locked") {
		t.Fatal("motif réel absent de l'audit")
	}
}

func TestAuthdDown(t *testing.T) {
	hz := newHarness(t)
	hz.auth.next = &authd.Result{Outcome: authd.Failed}
	// Distinct de not_initialized par son code (§ 7 du référentiel des routes).
	problemOf(t, hz.do("POST", "/api/v0/session", login("alice", "bonne", "123456"), ""),
		http.StatusServiceUnavailable, apiv0.CodeAuthUnavailable)
}

func TestRateLimit(t *testing.T) {
	hz := newHarness(t)
	for i := 0; i < 10; i++ {
		hz.do("POST", "/api/v0/session", login("alice", "fausse", "000000"), "")
	}
	calls := hz.auth.calls
	w := hz.do("POST", "/api/v0/session", login("alice", "bonne", "123456"), "")
	problemOf(t, w, http.StatusTooManyRequests, apiv0.CodeTooManyAttempts)
	if ra, err := strconv.Atoi(w.Header().Get("Retry-After")); err != nil || ra < 1 || ra > 301 {
		t.Fatalf("après 10 échecs : Retry-After %q", w.Header().Get("Retry-After"))
	}
	if hz.auth.calls != calls {
		t.Fatal("cloison-authd interrogé malgré le blocage")
	}
}

// gatedAuth : faux cloison-authd qui compte les vérifications et les retient
// jusqu'à l'ouverture de gate ; refuse tout, sauf alice/bonne/123456.
type gatedAuth struct {
	calls atomic.Int32
	gate  chan struct{}
}

func (g *gatedAuth) Check(ctx context.Context, user, pass, code, _ string) authd.Result {
	g.calls.Add(1)
	select {
	case <-g.gate:
	case <-ctx.Done():
		return authd.Result{Outcome: authd.Failed}
	}
	if user == "alice" && pass == "bonne" && code == "123456" {
		return authd.Result{Outcome: authd.Accepted}
	}
	return authd.Result{Outcome: authd.Refused}
}

// doFrom : POST /api/v0/session depuis l'origine remote (« adresse:port »).
func (hz *harness) doFrom(remote, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "/api/v0/session", strings.NewReader(body))
	r.RemoteAddr = remote
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	hz.h.ServeHTTP(w, r)
	return w
}

// burst envoie bodies[i] depuis remotes[i], tous en même temps, pendant que la
// vérification est retenue ; elle n'est relâchée qu'une fois rendues toutes les
// réponses qui ne l'attendent pas (len(bodies) - verified). Rend les réponses.
func burst(t *testing.T, hz *harness, g *gatedAuth, remotes, bodies []string, verified int) []*httptest.ResponseRecorder {
	t.Helper()
	g.gate = make(chan struct{})
	out := make([]*httptest.ResponseRecorder, len(bodies))
	done := make(chan int, len(bodies))
	start := make(chan struct{})
	for i := range bodies {
		go func() {
			<-start
			out[i] = hz.doFrom(remotes[i], bodies[i])
			done <- i
		}()
	}
	close(start)
	deadline := time.After(10 * time.Second)
	for n := 0; n < len(bodies)-verified; n++ {
		select {
		case <-done:
		case <-deadline:
			close(g.gate)
			t.Fatalf("%d réponses sur %d avant la vérification : %d vérifications en cours", n,
				len(bodies)-verified, g.calls.Load())
		}
	}
	close(g.gate)
	for n := 0; n < verified; n++ {
		<-done
	}
	return out
}

// Limite sous la concurrence (cloisonos#70, ADR-0018) : à 9 échecs sur 10, une
// rafale simultanée n'obtient qu'une vérification ; les autres essais reçoivent
// 429 avec Retry-After, sans atteindre cloison-authd. Par origine et par compte.
func TestRateLimitConcurrent(t *testing.T) {
	const n = 20
	for _, key := range []string{"origin", "user"} {
		t.Run(key, func(t *testing.T) {
			hz := newHarness(t)
			g := &gatedAuth{gate: make(chan struct{})}
			close(g.gate)
			hz.srv.Auth = g
			hz.srv.sleep = func(context.Context, time.Duration) {}
			// Par origine : comptes tous différents, une seule origine. Par compte :
			// un seul compte, des origines toutes différentes.
			remote := func(i int) string {
				if key == "origin" {
					return "192.0.2.50:41000"
				}
				return "192.0.2." + strconv.Itoa(100+i) + ":41000"
			}
			user := func(i int) string {
				if key == "origin" {
					return "inconnu" + strconv.Itoa(i)
				}
				return "alice"
			}
			for i := 0; i < 9; i++ {
				problemOf(t, hz.doFrom(remote(i), login(user(i), "fausse", "000000")), http.StatusUnauthorized,
					apiv0.CodeAuthenticationFailed)
			}
			g.calls.Store(0)
			var remotes, bodies []string
			for i := 0; i < n; i++ {
				remotes = append(remotes, remote(20+i))
				bodies = append(bodies, login(user(20+i), "fausse", "000000"))
			}
			out := burst(t, hz, g, remotes, bodies, 1)
			if c := g.calls.Load(); c != 1 {
				t.Fatalf("%d vérifications, 1 attendue", c)
			}
			var n401, n429 int
			for _, w := range out {
				switch w.Code {
				case http.StatusUnauthorized:
					n401++
				case http.StatusTooManyRequests:
					n429++
					problemOf(t, w, http.StatusTooManyRequests, apiv0.CodeTooManyAttempts)
					if ra, err := strconv.Atoi(w.Header().Get("Retry-After")); err != nil || ra < 1 || ra > 301 {
						t.Errorf("Retry-After %q", w.Header().Get("Retry-After"))
					}
				}
			}
			if n401 != 1 || n429 != n-1 {
				t.Fatalf("%d × 401, %d × 429", n401, n429)
			}
			if !strings.Contains(strings.Join(hz.audit.Snapshot(), "\n"), "event=session.limited") ||
				!strings.Contains(strings.Join(hz.audit.Snapshot(), "\n"), "key="+key) {
				t.Fatalf("refus non audité par %s", key)
			}
		})
	}
}

// Une réservation rendue après un succès libère sa place : à 9 échecs, une
// connexion réussie laisse encore un essai vérifié, puis 429. Pendant la
// vérification du succès, la place est prise : un essai simultané reçoit 429.
func TestRateLimitSuccessReleases(t *testing.T) {
	hz := newHarness(t)
	g := &gatedAuth{gate: make(chan struct{})}
	close(g.gate)
	hz.srv.Auth = g
	hz.srv.sleep = func(context.Context, time.Duration) {}
	const org = "192.0.2.50:41000"
	for i := 0; i < 9; i++ {
		hz.doFrom(org, login("inconnu"+strconv.Itoa(i), "fausse", "000000"))
	}
	g.gate = make(chan struct{})
	g.calls.Store(0)
	ok := make(chan int, 1)
	go func() { ok <- hz.doFrom(org, login("alice", "bonne", "123456")).Code }()
	for g.calls.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	if w := hz.doFrom(org, login("autre", "fausse", "000000")); w.Code != http.StatusTooManyRequests {
		t.Fatalf("essai pendant la vérification d'un succès : %d", w.Code)
	}
	close(g.gate)
	if c := <-ok; c != http.StatusCreated {
		t.Fatalf("succès : %d", c)
	}
	problemOf(t, hz.doFrom(org, login("autre", "fausse", "000000")), http.StatusUnauthorized, apiv0.CodeAuthenticationFailed)
	problemOf(t, hz.doFrom(org, login("autre2", "fausse", "000000")), http.StatusTooManyRequests, apiv0.CodeTooManyAttempts)
	// cloison-authd indisponible : rien n'est compté.
	hz2 := newHarness(t)
	hz2.auth.next = &authd.Result{Outcome: authd.Failed}
	for i := 0; i < 15; i++ {
		problemOf(t, hz2.do("POST", "/api/v0/session", login("alice", "bonne", "123456"), ""),
			http.StatusServiceUnavailable, apiv0.CodeAuthUnavailable)
	}
}

// Levée du blocage à l'échéance de Retry-After.
func TestRateLimitLifted(t *testing.T) {
	hz := newHarness(t)
	hz.srv.PerOrigin = ratelimit.New(3, time.Second)
	for i := 0; i < 3; i++ {
		hz.do("POST", "/api/v0/session", login("inconnu"+strconv.Itoa(i), "fausse", "000000"), "")
	}
	w := hz.do("POST", "/api/v0/session", login("alice", "bonne", "123456"), "")
	problemOf(t, w, http.StatusTooManyRequests, apiv0.CodeTooManyAttempts)
	ra, err := strconv.Atoi(w.Header().Get("Retry-After"))
	if err != nil || ra < 1 || ra > 2 {
		t.Fatalf("Retry-After %q", w.Header().Get("Retry-After"))
	}
	time.Sleep(time.Duration(ra) * time.Second)
	if w := hz.do("POST", "/api/v0/session", login("alice", "bonne", "123456"), ""); w.Code != http.StatusCreated {
		t.Fatalf("après Retry-After : %d %s", w.Code, w.Body)
	}
}

func TestBadRequests(t *testing.T) {
	hz := newHarness(t)
	for name, c := range map[string]struct {
		body, ctype string
		status      int
		code        string
		pointer     string
	}{
		"pas JSON":           {"user=alice", "application/x-www-form-urlencoded", 415, apiv0.CodeUnsupportedMediaType, ""},
		"sans type":          {`{"user":"a","password":"b","code":"c"}`, "", 415, apiv0.CodeUnsupportedMediaType, ""},
		"type douteux":       {`{"user":"a","password":"b","code":"c"}`, "application/json; =", 415, apiv0.CodeUnsupportedMediaType, ""},
		"illisible":          {`{"user":`, "application/json", 400, apiv0.CodeInvalidBody, ""},
		"vide":               {"", "application/json", 400, apiv0.CodeInvalidBody, ""},
		"tableau":            {`[{"user":"a"}]`, "application/json", 400, apiv0.CodeInvalidBody, ""},
		"champ inconnu":      {`{"user":"a","password":"b","code":"c","admin":true}`, "application/json", 400, apiv0.CodeInvalidBody, "#/admin"},
		"deux objets":        {`{"user":"a","password":"b","code":"c"}{}`, "application/json", 400, apiv0.CodeInvalidBody, ""},
		"transport inconnu":  {`{"user":"a","password":"b","code":"c","transport":"x"}`, "application/json", 400, apiv0.CodeInvalidField, "#/transport"},
		"trop long":          {`{"user":"` + strings.Repeat("a", MaxSessionBody) + `"}`, "application/json", 413, apiv0.CodePayloadTooLarge, ""},
		"trop long, espaces": {login("a", "b", "c") + strings.Repeat(" ", MaxSessionBody), "application/json; charset=utf-8", 413, apiv0.CodePayloadTooLarge, ""},
	} {
		r := httptest.NewRequest("POST", "/api/v0/session", strings.NewReader(c.body))
		if c.ctype != "" {
			r.Header.Set("Content-Type", c.ctype)
		}
		w := httptest.NewRecorder()
		hz.h.ServeHTTP(w, r)
		p := problemOf(t, w, c.status, c.code)
		if c.pointer != "" && (len(p.Errors) != 1 || p.Errors[0].Pointer != c.pointer || p.Errors[0].Detail == "") {
			t.Errorf("%s : champs fautifs %+v", name, p.Errors)
		}
	}
	if hz.auth.calls != 0 {
		t.Fatal("cloison-authd interrogé pour une requête invalide")
	}
}

// problemOf vérifie une réponse d'erreur RFC 9457 : statut, type de contenu,
// membres obligatoires et code stable ; elle est rendue décodée.
func problemOf(t *testing.T, w *httptest.ResponseRecorder, status int, code string) apiv0.Problem {
	t.Helper()
	var p apiv0.Problem
	if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil || w.Code != status || p.Status != status || p.Code != code ||
		p.Type != apiv0.TypeOf(code) || p.Title != http.StatusText(status) || p.Detail == "" ||
		w.Header().Get("Content-Type") != "application/problem+json" {
		t.Errorf("attendu %d %s : %d %s %s", status, code, w.Code, w.Header().Get("Content-Type"), w.Body)
	}
	return p
}

// Tailles des corps (A32.20) : 4 Kio pour la session, à l'octet près ; 64 Kio
// pour un objet et pour toute requête sans en-tête de groupe ; 2 Mio, plafond
// absolu, pour une opération groupée ; refus dès la longueur annoncée.
func TestBodySizes(t *testing.T) {
	hz := newHarness(t)
	if MaxSessionBody != 4096 || MaxObjectBody != 65536 || MaxBulkBody != 2097152 || MaxRequestBody != MaxBulkBody {
		t.Fatalf("tailles : %d %d %d %d", MaxSessionBody, MaxObjectBody, MaxBulkBody, MaxRequestBody)
	}
	// Session : un corps de 4096 octets exactement passe, 4097 non (avec ou sans
	// Content-Length).
	pad := func(n int) string {
		b := login("alice", "bonne", "123456")
		return b + strings.Repeat(" ", n-len(b))
	}
	for _, chunked := range []bool{false, true} {
		for n, want := range map[int]int{MaxSessionBody: http.StatusCreated, MaxSessionBody + 1: http.StatusRequestEntityTooLarge} {
			r := httptest.NewRequest("POST", "/api/v0/session", strings.NewReader(pad(n)))
			r.Header.Set("Content-Type", "application/json")
			if chunked {
				r.ContentLength = -1
			}
			r.RemoteAddr = "192.0.2.50:41000"
			w := httptest.NewRecorder()
			hz.h.ServeHTTP(w, r)
			if w.Code != want {
				t.Errorf("session, %d octets (sans longueur : %v) : %d %s", n, chunked, w.Code, w.Body)
			}
		}
	}
	// Objet et opération groupée : réception du corps, à la taille de chaque route.
	for _, limit := range []int64{MaxObjectBody, MaxBulkBody} {
		for n, want := range map[int64]int{limit: 0, limit + 1: http.StatusRequestEntityTooLarge} {
			body := `{"name":"` + strings.Repeat("a", int(n)-len(`{"name":""}`)) + `"}`
			r := httptest.NewRequest("POST", "/", strings.NewReader(body))
			r.Header.Set("Content-Type", "application/json")
			_, p := newBodyReader(route{request: blobBody{}, maxBody: limit}).read(httptest.NewRecorder(), r)
			if (p == nil) != (want == 0) || (p != nil && (apiv0.StatusOf(p.code) != want || p.code != apiv0.CodePayloadTooLarge)) {
				t.Errorf("limite %d, %d octets : %+v", limit, n, p)
			}
		}
	}
	// Sans en-tête de groupe : 64 Kio au plus, sur tout chemin (API, interface web,
	// chemins inconnus), avant le routage et l'authentification ; avec
	// CloisonOS-API-Force-Create ou CloisonOS-API-Force-Delete à « true » (noms
	// insensibles à la casse) : plafond absolu de 2 Mio. Les anciens noms
	// X-Force-Create et X-Force-Delete n'ouvrent plus rien (A43, sans alias).
	limited := func(method, path string, length int64, hdr ...string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader("{}"))
		r.Header.Set("Content-Type", "application/json")
		for i := 0; i+1 < len(hdr); i += 2 {
			r.Header.Set(hdr[i], hdr[i+1])
		}
		r.ContentLength = length
		w := httptest.NewRecorder()
		hz.h.ServeHTTP(w, r)
		return w
	}
	for _, rq := range [][2]string{{"POST", "/api/v0/session"}, {"GET", "/api/v0/status"}, {"GET", "/"},
		{"POST", "/js/app.js"}, {"PUT", "/inconnu"}, {"POST", "/api/inconnu"}} {
		for _, c := range []struct {
			length int64
			hdr    []string
			limit  int64
		}{
			{MaxObjectBody + 1, nil, MaxObjectBody},
			{MaxObjectBody + 1, []string{ForceCreateHeader, "false"}, MaxObjectBody},
			{MaxObjectBody + 1, []string{"X-Force", "true"}, MaxObjectBody},
			{MaxObjectBody + 1, []string{"X-Force-Create", "true"}, MaxObjectBody},
			{MaxObjectBody + 1, []string{"X-Force-Delete", "true"}, MaxObjectBody},
			{MaxRequestBody + 1, []string{"X-Force-Create", "true"}, MaxObjectBody},
			{MaxRequestBody + 1, nil, MaxObjectBody},
			{MaxRequestBody + 1, []string{ForceCreateHeader, "true"}, MaxRequestBody},
			{MaxRequestBody + 1, []string{ForceDeleteHeader, "TRUE"}, MaxRequestBody},
			{MaxRequestBody + 1, []string{"cloisonos-api-force-create", "True"}, MaxRequestBody},
		} {
			w := limited(rq[0], rq[1], c.length, c.hdr...)
			p := problemOf(t, w, http.StatusRequestEntityTooLarge, apiv0.CodePayloadTooLarge)
			if p.MaxBytes != c.limit || w.Header().Get("Connection") != "close" {
				t.Errorf("%s %s, %d octets, %v : max_bytes %d, Connection %q", rq[0], rq[1], c.length, c.hdr,
					p.MaxBytes, w.Header().Get("Connection"))
			}
		}
	}
	// En-tête de groupe sur une route qui n'en admet pas : la limite de la route
	// s'applique (session : 4 Kio).
	w := limited("POST", "/api/v0/session", MaxSessionBody+1, ForceCreateHeader, "true")
	if p := problemOf(t, w, http.StatusRequestEntityTooLarge, apiv0.CodePayloadTooLarge); p.MaxBytes != MaxSessionBody {
		t.Errorf("session avec en-tête de groupe : max_bytes %d", p.MaxBytes)
	}
	if hz.auth.calls != 2 {
		t.Fatalf("cloison-authd : %d appels, 2 attendus", hz.auth.calls)
	}
	// Longueur absente ou fausse : la lecture s'arrête à la limite, jamais au-delà.
	for _, hdr := range []string{"", ForceCreateHeader, ForceDeleteHeader} {
		limit := int64(MaxObjectBody)
		if hdr != "" {
			limit = MaxRequestBody
		}
		for _, cl := range []int64{-1, 10, MaxObjectBody} {
			var read int64
			var rerr error
			h := limitBody(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				read, rerr = io.Copy(io.Discard, r.Body)
			}))
			r := httptest.NewRequest("POST", "/api/v0/session", strings.NewReader(strings.Repeat(" ", MaxRequestBody+4096)))
			if hdr != "" {
				r.Header.Set(hdr, "true")
			}
			r.ContentLength = cl
			h.ServeHTTP(httptest.NewRecorder(), r)
			var mbe *http.MaxBytesError
			if read != limit || !errors.As(rerr, &mbe) || mbe.Limit != limit {
				t.Errorf("%q, longueur annoncée %d : %d octets lus, %v", hdr, cl, read, rerr)
			}
		}
	}
	bulkReader := newBodyReader(route{request: blobBody{}, maxBody: MaxBulkBody})
	// Corps de la route limité par limitBody plus bas qu'elle : la limite rendue
	// est la plus basse.
	r := httptest.NewRequest("POST", "/", strings.NewReader(`{"name":"`+strings.Repeat("a", MaxObjectBody)+`"}`))
	r.Header.Set("Content-Type", "application/json")
	r.ContentLength = -1
	limitBody(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, p := bulkReader.read(w, r); p == nil || p.maxBytes != MaxObjectBody {
			t.Errorf("sans en-tête de groupe, route à 2 Mio : %+v", p)
		}
	})).ServeHTTP(httptest.NewRecorder(), r)
	// Opération groupée de 2 Mio exactement, avec son en-tête : admise.
	body := `{"name":"` + strings.Repeat("a", MaxRequestBody-len(`{"name":""}`)) + `"}`
	r = httptest.NewRequest("POST", "/", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set(ForceCreateHeader, "true")
	limitBody(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v, p := bulkReader.read(w, r)
		if p != nil || len(v.(*blobBody).Name) != MaxRequestBody-len(`{"name":""}`) {
			t.Errorf("2 Mio : %+v", p)
		}
	})).ServeHTTP(httptest.NewRecorder(), r)
}

func TestAuthRequiredAndHeaders(t *testing.T) {
	hz := newHarness(t)
	for _, p := range []string{"/api/v0/whoami", "/api/v0/openapi.json"} {
		w := hz.do("GET", p, "", "")
		problemOf(t, w, http.StatusUnauthorized, apiv0.CodeUnauthenticated)
		if w.Header().Get("WWW-Authenticate") != `Bearer realm="cloisonos"` {
			t.Fatalf("%s sans jeton : %v", p, w.Header())
		}
		w = hz.do("GET", p, "", strings.Repeat("A", 43))
		problemOf(t, w, http.StatusUnauthorized, apiv0.CodeInvalidToken)
		if !strings.Contains(w.Header().Get("WWW-Authenticate"), `error="invalid_token"`) {
			t.Fatalf("%s jeton inventé : %v", p, w.Header())
		}
	}
	w := hz.do("GET", "/api/v0/inconnu", "", "")
	problemOf(t, w, http.StatusNotFound, apiv0.CodeNotFound)
	for h, want := range map[string]string{
		"Strict-Transport-Security": "max-age=31536000",
		"Content-Security-Policy":   "default-src 'none'; frame-ancestors 'none'",
		"X-Content-Type-Options":    "nosniff",
		"Cache-Control":             "no-store",
		"Referrer-Policy":           "no-referrer",
	} {
		if got := w.Header().Get(h); got != want {
			t.Errorf("%s : %q", h, got)
		}
	}
	// Route connue, autre méthode : 405 et Allow ; avant toute session.
	for path, allow := range map[string]string{"/api/v0/session": "DELETE, POST", "/api/v0/whoami": "GET, HEAD",
		"/api/v0/status": "GET, HEAD", "/api/v0/enclaves/automatic": "GET, HEAD"} {
		for _, m := range []string{"GET", "PUT", "PATCH", "POST", "DELETE"} {
			if strings.Contains(allow, m) {
				continue
			}
			w := hz.do(m, path, "", "")
			problemOf(t, w, http.StatusMethodNotAllowed, apiv0.CodeMethodNotAllowed)
			if w.Header().Get("Allow") != allow {
				t.Errorf("%s %s : Allow %q", m, path, w.Header().Get("Allow"))
			}
		}
	}
	// Tout /api/… relève de l'API, même hors de v0 : 404 en RFC 9457, CSP fermée.
	for _, path := range []string{"/api/", "/api/v1/status", "/api/v0", "/api/docs", "/api/v0/session/x"} {
		w := hz.do("GET", path, "", "")
		problemOf(t, w, http.StatusNotFound, apiv0.CodeNotFound)
		if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Security-Policy") != "default-src 'none'; frame-ancestors 'none'" {
			t.Errorf("%s : en-têtes %v", path, w.Header())
		}
	}
}

// Les anciennes routes /v0/… sont retirées sans alias (v0 instable jusqu'au MVP,
// ADR-0038) : elles relèvent de l'interface web et n'atteignent aucune route.
func TestOldRoutesGone(t *testing.T) {
	hz := newHarness(t)
	w := hz.do("POST", "/api/v0/session", login("alice", "bonne", "123456"), "")
	var lr loginResponse
	_ = json.Unmarshal(w.Body.Bytes(), &lr)
	calls := hz.auth.calls
	for _, rq := range [][2]string{{"POST", "/v0/session"}, {"DELETE", "/v0/session"}, {"GET", "/v0/whoami"},
		{"GET", "/v0/status"}, {"GET", "/v0/automatic"}, {"GET", "/v0/enclaves/2/automatic"},
		{"GET", "/v0/enclaves/2/tunnels/41/automatic"}} {
		body := ""
		if rq[0] == "POST" {
			body = login("alice", "bonne", "123456")
		}
		w := hz.do(rq[0], rq[1], body, lr.Token)
		if w.Code != http.StatusNotFound && w.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s %s : %d %s", rq[0], rq[1], w.Code, w.Body)
		}
		if w.Header().Get("Content-Security-Policy") != WebCSP {
			t.Errorf("%s %s : hors de l'interface web", rq[0], rq[1])
		}
	}
	if hz.auth.calls != calls {
		t.Fatal("cloison-authd interrogé par une ancienne route")
	}
	if w := hz.do("GET", "/api/v0/whoami", "", lr.Token); w.Code != 200 {
		t.Fatalf("session fermée par une ancienne route : %d", w.Code)
	}
}

// Sans interface web : toute réponse est celle de l'API (RFC 9457, CSP fermée).
func TestWithoutWebInterface(t *testing.T) {
	hz := newHarness(t)
	hz.srv.Web = nil
	hz.h = observe(hz.srv.Handler())
	for _, path := range []string{"/", "/js/app.js", "/v0/status"} {
		w := hz.do("GET", path, "", "")
		problemOf(t, w, http.StatusNotFound, apiv0.CodeNotFound)
		if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Security-Policy") != "default-src 'none'; frame-ancestors 'none'" {
			t.Errorf("%s : en-têtes %v", path, w.Header())
		}
	}
}

// fakeAutomatic : une Enclave (2, UUID encU, nom edge) et ses parents. Elle
// garde les désignations reçues, pour vérifier leur lecture par l'API.
type fakeAutomatic struct {
	parents []tunnelapply.Parent
	got     *[][2]naming.Ref
}

const encU = "5d0c7a1e-9b2f-4c3d-8e4a-6f1b2c3d4e5f"

func (f fakeAutomatic) Automatic(enclave, tunnel naming.Ref) ([]tunnelapply.Parent, bool) {
	*f.got = append(*f.got, [2]naming.Ref{enclave, tunnel})
	out := []tunnelapply.Parent{}
	if !enclave.Matches(2, encU, "edge") {
		return out, false
	}
	for _, p := range f.parents {
		if tunnel.Matches(p.ID, p.UUID, p.Name) {
			out = append(out, p)
		}
	}
	return out, tunnel.IsZero() || len(out) > 0
}

func TestAutomatic(t *testing.T) {
	const u1, u2 = "019b59e8-2c41-7e82-8a19-3c7b5d0f2a41", "019b59e8-2c42-7109-b4d2-6e9a1f8c3b75"
	hz := newHarness(t)
	w := hz.do("POST", "/api/v0/session", login("alice", "bonne", "123456"), "")
	var lr loginResponse
	_ = json.Unmarshal(w.Body.Bytes(), &lr)

	// Sans session : refusé, sur les trois routes.
	for _, path := range []string{"/api/v0/enclaves/automatic", "/api/v0/enclaves/2/automatic", "/api/v0/enclaves/2/tunnels/41/automatic"} {
		problemOf(t, hz.do("GET", path, "", ""), http.StatusUnauthorized, apiv0.CodeUnauthenticated)
	}
	// Aucune source : liste vide, jamais null.
	if w := hz.do("GET", "/api/v0/enclaves/automatic", "", lr.Token); w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"parents":[]}` {
		t.Fatalf("sans source : %d %s", w.Code, w.Body)
	}
	if w := hz.do("GET", "/api/v0/enclaves/2/automatic", "", lr.Token); w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"parents":[]}` {
		t.Fatalf("sans source : %d %s", w.Code, w.Body)
	}

	enc := tunnelapply.EnclaveRef{ID: 2, UUID: encU, Name: "edge"}
	var got [][2]naming.Ref
	hz.srv.Automatic = fakeAutomatic{got: &got, parents: []tunnelapply.Parent{
		{ID: 41, UUID: u1, Kind: "tunnel", Name: "paris-lyon", Enclave: enc, Objects: []tunnelapply.Object{
			{Kind: "alias", Name: "tun_paris_lyon", Anchor: "cloison/enclaves/2/tunnels/41", ManagedBy: u1, ManagedByID: 41,
				ReadOnly: true, Entries: []string{"192.0.2.0/28"}},
			{Kind: "rule", Name: "pass in quick inet proto esp from <tun_paris_lyon> to 198.51.100.1 keep state tag ENCLAVE",
				Description: "ESP entrant", Anchor: "cloison/enclaves/2/tunnels/41", ManagedBy: u1, ManagedByID: 41, ReadOnly: true}}},
		{ID: 43, UUID: u2, Kind: "tunnel", Name: "nomades", Enclave: enc, Any: true, Objects: []tunnelapply.Object{}},
	}}
	var resp automaticResponse
	w = hz.do("GET", "/api/v0/enclaves/automatic", "", lr.Token)
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || w.Code != http.StatusOK || len(resp.Parents) != 2 {
		t.Fatalf("tous : %d %s", w.Code, w.Body)
	}
	if len(got) != 1 || !got[0][0].IsZero() || !got[0][1].IsZero() {
		t.Fatalf("désignations transmises : %+v", got)
	}
	for _, want := range []string{`"id":41,"uuid":"` + u1 + `"`, `"enclave":{"id":2,"uuid":"` + encU + `","name":"edge"}`,
		`"managed_by":"` + u1 + `","managed_by_id":41`, `"read_only":true`, `"any":true`, `"entries":["192.0.2.0/28"]`} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("champ absent : %s dans %s", want, w.Body)
		}
	}
	// Les trois formes (nom, UUID long ou court, identifiant numérique) désignent
	// la même ressource, pour l'Enclave comme pour le tunnel.
	short := func(u string) string { return strings.ReplaceAll(u, "-", "") }
	enclaves := []string{"2", encU, short(encU), strings.ToUpper(short(encU)), "edge"}
	for _, e := range enclaves {
		resp = automaticResponse{}
		w = hz.do("GET", "/api/v0/enclaves/"+e+"/automatic", "", lr.Token)
		if _ = json.Unmarshal(w.Body.Bytes(), &resp); w.Code != http.StatusOK || len(resp.Parents) != 2 {
			t.Errorf("Enclave %s : %d %s", e, w.Code, w.Body)
		}
		for _, tun := range []string{"43", u2, short(u2), strings.ToUpper(u2), "nomades"} {
			resp = automaticResponse{}
			w = hz.do("GET", "/api/v0/enclaves/"+e+"/tunnels/"+tun+"/automatic", "", lr.Token)
			if _ = json.Unmarshal(w.Body.Bytes(), &resp); w.Code != http.StatusOK || len(resp.Parents) != 1 ||
				resp.Parents[0].UUID != u2 || resp.Parents[0].ID != 43 {
				t.Errorf("%s/%s : %d %s", e, tun, w.Code, w.Body)
			}
		}
	}
	// Réponse : UUID toujours en forme longue minuscule, quelle que soit la forme reçue.
	got = nil
	hz.do("GET", "/api/v0/enclaves/"+strings.ToUpper(short(encU))+"/tunnels/"+short(u2)+"/automatic", "", lr.Token)
	if len(got) != 1 || got[0][0] != (naming.Ref{Kind: naming.ByUUID, UUID: encU}) || got[0][1] != (naming.Ref{Kind: naming.ByUUID, UUID: u2}) {
		t.Errorf("désignations transmises : %+v", got)
	}
	// Désignation bien formée, objet inconnu : 404.
	for _, path := range []string{"/api/v0/enclaves/3/automatic",
		"/api/v0/enclaves/2/tunnels/99/automatic", "/api/v0/enclaves/2/tunnels/7a1d9e3f-2b4c-4d6e-8f0a-1b2c3d4e5f60/automatic",
		"/api/v0/enclaves/3/tunnels/43/automatic", "/api/v0/enclaves/edge/tunnels/paris/automatic"} {
		problemOf(t, hz.do("GET", path, "", lr.Token), http.StatusNotFound, apiv0.CodeNotFound)
	}
	// Enclave par défaut sans objet ; UUID que l'état des Enclaves ne permet pas d'exclure.
	if w := hz.do("GET", "/api/v0/enclaves/mgmt/automatic", "", lr.Token); w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"parents":[]}` {
		t.Errorf("mgmt : %d %s", w.Code, w.Body)
	}
	problemOf(t, hz.do("GET", "/api/v0/enclaves/"+u1+"/automatic", "", lr.Token), http.StatusServiceUnavailable, apiv0.CodeEnclavesUnavailable)
	// Désignation illisible : 400 invalid_reference, avec le paramètre fautif.
	for path, param := range map[string]string{
		"/api/v0/enclaves/02/automatic":                              "enclave",
		"/api/v0/enclaves/Edge/automatic":                            "enclave",
		"/api/v0/enclaves/65536/automatic":                           "enclave",
		"/api/v0/enclaves/1edge/automatic":                           "enclave",
		"/api/v0/enclaves/" + strings.Repeat("x", 32) + "/automatic": "enclave",
		"/api/v0/enclaves/2/tunnels/-1/automatic":                    "tunnel",
		"/api/v0/enclaves/2/tunnels/paris%20lyon/automatic":          "tunnel",
		"/api/v0/enclaves/2/tunnels/paris%2Flyon/automatic":          "tunnel",
		"/api/v0/enclaves/2/tunnels/" + u2 + "x/automatic":           "tunnel",
		"/api/v0/enclaves/2/tunnels/%C3%A9t%C3%A9/automatic":         "tunnel",
		"/api/v0/enclaves/2/tunnels/4294967296/automatic":            "tunnel",
	} {
		p := problemOf(t, hz.do("GET", path, "", lr.Token), http.StatusBadRequest, apiv0.CodeInvalidReference)
		if len(p.Errors) != 1 || p.Errors[0].Parameter != param || p.Errors[0].Detail == "" {
			t.Errorf("%s : %+v", path, p.Errors)
		}
	}
	// Mot réservé employé comme désignation : 400 reserved_name.
	for path, param := range map[string]string{
		"/api/v0/enclaves/automatic/automatic":            "enclave",
		"/api/v0/enclaves/status/automatic":               "enclave",
		"/api/v0/enclaves/tunnels/tunnels/43/automatic":   "enclave",
		"/api/v0/enclaves/2/tunnels/automatic/automatic":  "tunnel",
		"/api/v0/enclaves/edge/tunnels/clients/automatic": "tunnel",
	} {
		p := problemOf(t, hz.do("GET", path, "", lr.Token), http.StatusBadRequest, apiv0.CodeReservedName)
		if len(p.Errors) != 1 || p.Errors[0].Parameter != param {
			t.Errorf("%s : %+v", path, p.Errors)
		}
	}
	// Paramètres de requête : aucun n'est admis.
	for path, params := range map[string]string{"/api/v0/enclaves/automatic?parent=" + u1: "parent",
		"/api/v0/enclaves/2/automatic?x=1&b=2": "b x", "/api/v0/enclaves/2/tunnels/43/automatic?limit=1": "limit"} {
		p := problemOf(t, hz.do("GET", path, "", lr.Token), http.StatusBadRequest, apiv0.CodeInvalidParameter)
		var names []string
		for _, f := range p.Errors {
			names = append(names, f.Parameter)
		}
		if strings.Join(names, " ") != params {
			t.Errorf("%s : %+v", path, p.Errors)
		}
	}
	// Lecture seule : aucune autre méthode, 405 avant même la session.
	for _, path := range []string{"/api/v0/enclaves/automatic", "/api/v0/enclaves/2/automatic", "/api/v0/enclaves/2/tunnels/43/automatic"} {
		for _, m := range []string{"POST", "PUT", "PATCH", "DELETE"} {
			for _, tok := range []string{lr.Token, ""} {
				w := hz.do(m, path, "", tok)
				problemOf(t, w, http.StatusMethodNotAllowed, apiv0.CodeMethodNotAllowed)
				if w.Header().Get("Allow") != "GET, HEAD" {
					t.Errorf("%s %s : Allow %q", m, path, w.Header().Get("Allow"))
				}
			}
		}
		if w := hz.do("HEAD", path, "", lr.Token); w.Code != http.StatusOK {
			t.Errorf("HEAD %s : %d", path, w.Code)
		}
	}
}

// Appliance non initialisée (B29, cloisonos#17) : toute route répond 503
// not_initialized, sans interroger cloison-authd ; ouverte, l'API sert.
func TestNotInitialized(t *testing.T) {
	hz := newHarness(t)
	ready := false
	hz.srv.Ready = func() bool { return ready }
	hz.h = observe(hz.srv.Handler())
	for _, rq := range [][2]string{{"POST", "/api/v0/session"}, {"GET", "/api/v0/status"}, {"GET", "/api/v0/whoami"},
		{"GET", "/api/v0/enclaves/automatic"}, {"GET", "/api/v0/enclaves/edge/tunnels/43/automatic"},
		{"DELETE", "/api/v0/session"}, {"PUT", "/api/v0/status"}, {"GET", "/api/v0/inconnu"}, {"GET", "/api/v0/"},
		{"GET", "/api/v0/enclaves/automatic/automatic"}, {"GET", "/api/"}, {"GET", "/api"}} {
		body := ""
		if rq[0] == "POST" {
			body = login("alice", "bonne", "123456")
		}
		w := hz.do(rq[0], rq[1], body, "")
		problemOf(t, w, http.StatusServiceUnavailable, apiv0.CodeNotInitialized)
		if w.Header().Get("Retry-After") != "30" {
			t.Errorf("%s %s : Retry-After %q", rq[0], rq[1], w.Header().Get("Retry-After"))
		}
		if w.Header().Get("Strict-Transport-Security") == "" || w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s %s : en-têtes de sécurité absents", rq[0], rq[1])
		}
	}
	// Les fichiers statiques de l'interface web restent servis, pour qu'elle
	// affiche l'état « non initialisée » (A37) ; une écriture à la racine n'ouvre rien.
	for path, code := range map[string]int{"/": 200, "/js/app.js": 200, "/css/cloison.css": 200, "/inconnu": 404} {
		if w := hz.do("GET", path, "", ""); w.Code != code || w.Header().Get("Content-Security-Policy") != WebCSP {
			t.Errorf("GET %s avant l'initialisation : %d", path, w.Code)
		}
	}
	if w := hz.do("POST", "/", login("alice", "bonne", "123456"), ""); w.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST / avant l'initialisation : %d", w.Code)
	}
	// Sans interface web branchée, rien n'échappe au 503.
	bare := *hz.srv
	bare.Web = nil
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "192.0.2.50:41000"
	rec := httptest.NewRecorder()
	bare.Handler().ServeHTTP(rec, r)
	problemOf(t, rec, http.StatusServiceUnavailable, apiv0.CodeNotInitialized)
	// Corps annoncé au-delà de la limite : 413 avant tout, initialisation comprise
	// (la validation de sécurité passe avant le reste).
	r = httptest.NewRequest("POST", "/api/v0/session", strings.NewReader("{}"))
	r.Header.Set("Content-Type", "application/json")
	r.ContentLength = MaxObjectBody + 1
	rec = httptest.NewRecorder()
	hz.h.ServeHTTP(rec, r)
	problemOf(t, rec, http.StatusRequestEntityTooLarge, apiv0.CodePayloadTooLarge)
	if hz.auth.calls != 0 {
		t.Fatalf("cloison-authd interrogé %d fois avant l'initialisation", hz.auth.calls)
	}
	ready = true
	if w := hz.do("POST", "/api/v0/session", login("alice", "bonne", "123456"), ""); w.Code != http.StatusCreated {
		t.Fatalf("après l'initialisation : %d %s", w.Code, w.Body)
	}
}

// Session de l'interface web (cloisonos#22) : cookie Secure, HttpOnly,
// SameSite=Strict, à durée bornée ; jeton anti-CSRF pour toute écriture.
func TestWebSessionCookie(t *testing.T) {
	hz := newHarness(t)
	w := hz.doWeb("POST", "/api/v0/session", webLogin("alice", "bonne", "123456"), nil, "")
	if w.Code != http.StatusCreated {
		t.Fatalf("connexion : %d %s", w.Code, w.Body)
	}
	var lr loginResponse
	_ = json.Unmarshal(w.Body.Bytes(), &lr)
	c := sessionCookie(w)
	if c == nil {
		t.Fatalf("aucun cookie de session : %v", w.Header())
	}
	if !strings.HasPrefix(c.Name, "__Host-") || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode ||
		c.Path != "/" || c.Domain != "" || c.MaxAge <= 0 || c.MaxAge > int(session.DefaultTTL.Seconds()) {
		t.Fatalf("attributs du cookie : %+v", c)
	}
	// Le jeton de session n'est jamais lisible par un script : absent du corps.
	if lr.Token != "" || strings.Contains(w.Body.String(), c.Value) || len(c.Value) != 43 {
		t.Fatalf("jeton de session dans le corps : %s", w.Body)
	}
	if len(lr.CSRFToken) != 43 || lr.CSRFToken == c.Value || lr.SecondFactor != "totp" {
		t.Fatalf("%+v", lr)
	}

	// Lectures : le cookie suffit. whoami rend le jeton anti-CSRF (page rechargée).
	w = hz.doWeb("GET", "/api/v0/whoami", "", c, "")
	var who whoamiResponse
	_ = json.Unmarshal(w.Body.Bytes(), &who)
	if w.Code != 200 || who.User != "alice" || who.CSRFToken != lr.CSRFToken {
		t.Fatalf("whoami : %d %s", w.Code, w.Body)
	}
	if w := hz.doWeb("GET", "/api/v0/status", "", c, ""); w.Code != 200 {
		t.Fatalf("status : %d %s", w.Code, w.Body)
	}

	// Écriture sans jeton anti-CSRF, ou avec un faux : refusée, session intacte.
	for _, csrf := range []string{"", "faux", c.Value, strings.Repeat("A", 43)} {
		w := hz.doWeb("DELETE", "/api/v0/session", "", c, csrf)
		if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `"csrf_failed"`) {
			t.Fatalf("CSRF %q : %d %s", csrf, w.Code, w.Body)
		}
	}
	if w := hz.doWeb("GET", "/api/v0/whoami", "", c, ""); w.Code != 200 {
		t.Fatalf("session fermée par une requête sans jeton anti-CSRF : %d", w.Code)
	}

	// Déconnexion : le cookie est effacé, la session détruite.
	w = hz.doWeb("DELETE", "/api/v0/session", "", c, lr.CSRFToken)
	gone := sessionCookie(w)
	if w.Code != http.StatusNoContent || gone == nil || gone.MaxAge >= 0 || gone.Value != "" {
		t.Fatalf("déconnexion : %d, cookie %+v", w.Code, gone)
	}
	w = hz.doWeb("GET", "/api/v0/whoami", "", c, "")
	if gone := sessionCookie(w); w.Code != http.StatusUnauthorized || gone == nil || gone.MaxAge >= 0 {
		t.Fatalf("cookie accepté après déconnexion, ou non effacé : %d %+v", w.Code, gone)
	}

	ev := strings.Join(hz.audit.Snapshot(), "\n")
	for _, want := range []string{"event=session.opened user=alice", "transport=cookie",
		"event=session.csrf_refused user=alice origin=192.0.2.50 method=DELETE path=/api/v0/session",
		"event=session.closed user=alice"} {
		if !strings.Contains(ev, want) {
			t.Errorf("audit sans %q :\n%s", want, ev)
		}
	}
	if strings.Contains(ev, c.Value) || strings.Contains(ev, lr.CSRFToken) || strings.Contains(ev, "bonne") {
		t.Fatalf("secret dans l'audit :\n%s", ev)
	}
}

// Le transport par défaut reste le jeton Bearer (CLI) : ni cookie ni jeton
// anti-CSRF, et l'en-tête Authorization l'emporte sur un cookie.
func TestBearerUnchangedByCookie(t *testing.T) {
	hz := newHarness(t)
	for _, body := range []string{login("alice", "bonne", "123456"),
		`{"user":"alice","password":"bonne","code":"123456","transport":"bearer"}`} {
		w := hz.do("POST", "/api/v0/session", body, "")
		var lr loginResponse
		_ = json.Unmarshal(w.Body.Bytes(), &lr)
		if w.Code != http.StatusCreated || len(lr.Token) != 43 || lr.CSRFToken != "" ||
			len(w.Header().Values("Set-Cookie")) != 0 {
			t.Fatalf("connexion Bearer : %d %s %v", w.Code, w.Body, w.Header().Values("Set-Cookie"))
		}
		w = hz.do("GET", "/api/v0/whoami", "", lr.Token)
		if w.Code != 200 || strings.Contains(w.Body.String(), "csrf_token") {
			t.Fatalf("whoami Bearer : %d %s", w.Code, w.Body)
		}
		// Bearer : aucun jeton anti-CSRF exigé, le navigateur ne le joint pas de lui-même.
		if w := hz.do("DELETE", "/api/v0/session", "", lr.Token); w.Code != http.StatusNoContent {
			t.Fatalf("déconnexion Bearer : %d", w.Code)
		}
	}
	if w := hz.do("POST", "/api/v0/session",
		`{"user":"alice","password":"bonne","code":"123456","transport":"autre"}`, ""); w.Code != http.StatusBadRequest {
		t.Fatalf("transport inconnu : %d", w.Code)
	}
	if hz.auth.calls != 2 {
		t.Fatalf("cloison-authd interrogé pour un transport inconnu : %d appels", hz.auth.calls)
	}

	// Authorization présent : le cookie est ignoré, même valide.
	w := hz.doWeb("POST", "/api/v0/session", webLogin("alice", "bonne", "123456"), nil, "")
	c := sessionCookie(w)
	r := httptest.NewRequest("GET", "/api/v0/whoami", nil)
	r.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value})
	r.Header.Set("Authorization", "Bearer "+strings.Repeat("A", 43))
	rec := httptest.NewRecorder()
	hz.h.ServeHTTP(rec, r)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("cookie pris malgré un en-tête Authorization : %d", rec.Code)
	}
	// Seul le cookie de session, par son nom exact, est lu.
	if w := hz.doWeb("GET", "/api/v0/whoami", "", &http.Cookie{Name: "session", Value: c.Value}, ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("cookie d'un autre nom accepté : %d", w.Code)
	}
}

// Le compte initial ne se connecte pas au web (console seulement, A13, B27) :
// cloison-authd le refuse comme tout compte hors de cloison-admin, avant PAM, et
// l'API répond comme à n'importe quel refus, sans poser de cookie. Le parcours
// réel (vrai cloison-authd, compte hors du groupe) est dans test/e2e.
func TestInitialAccountRefusedOnWeb(t *testing.T) {
	hz := newHarness(t)
	ref := hz.doWeb("POST", "/api/v0/session", webLogin("alice", "mauvaise", "123456"), nil, "")
	w := hz.doWeb("POST", "/api/v0/session", webLogin("initial", "bonne", "123456"), nil, "")
	if w.Code != http.StatusUnauthorized || w.Body.String() != ref.Body.String() {
		t.Fatalf("compte initial : %d %s", w.Code, w.Body)
	}
	if len(w.Header().Values("Set-Cookie")) != 0 || hz.srv.Sessions.Len() != 0 {
		t.Fatalf("cookie ou session pour le compte initial : %v", w.Header().Values("Set-Cookie"))
	}
	if ev := strings.Join(hz.audit.Snapshot(), "\n"); !strings.Contains(ev, "event=session.refused user=initial") {
		t.Fatalf("refus non audité :\n%s", ev)
	}
}

// Interface web servie à la racine, sous CSP stricte et en-têtes de sécurité ;
// l'API garde sa CSP fermée.
func TestWebInterfaceHeaders(t *testing.T) {
	hz := newHarness(t)
	for _, path := range []string{"/", "/js/app.js", "/css/cloison.css", "/img/icone.svg", "/inconnu"} {
		w := hz.do("GET", path, "", "")
		if (path == "/inconnu") != (w.Code == http.StatusNotFound) || (path != "/inconnu" && w.Code != 200) {
			t.Fatalf("%s : %d", path, w.Code)
		}
		for k, want := range map[string]string{
			"Content-Security-Policy":      WebCSP,
			"X-Frame-Options":              "DENY",
			"X-Content-Type-Options":       "nosniff",
			"Referrer-Policy":              "no-referrer",
			"Strict-Transport-Security":    "max-age=31536000",
			"Cross-Origin-Opener-Policy":   "same-origin",
			"Cross-Origin-Resource-Policy": "same-origin",
		} {
			if got := w.Header().Get(k); got != want {
				t.Errorf("%s : %s = %q, attendu %q", path, k, got, want)
			}
		}
		if w.Header().Get("Permissions-Policy") == "" {
			t.Errorf("%s : Permissions-Policy absent", path)
		}
	}
	for _, banned := range []string{"unsafe-inline", "unsafe-eval", "http:", "https:", "data:", "blob:", "*"} {
		if strings.Contains(WebCSP, banned) {
			t.Errorf("CSP de l'interface web : %q", banned)
		}
	}
	for _, want := range []string{"default-src 'none'", "script-src 'self'", "style-src 'self'",
		"frame-ancestors 'none'", "form-action 'none'", "base-uri 'none'"} {
		if !strings.Contains(WebCSP, want) {
			t.Errorf("CSP de l'interface web sans %q", want)
		}
	}
	// Une écriture à la racine n'atteint pas les fichiers ; l'API garde ses réponses.
	if w := hz.do("POST", "/", `{}`, ""); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST / : %d", w.Code)
	}
	w := hz.do("GET", "/api/v0/inconnu", "", "")
	problemOf(t, w, http.StatusNotFound, apiv0.CodeNotFound)
	if w.Header().Get("Content-Security-Policy") != "default-src 'none'; frame-ancestors 'none'" {
		t.Fatalf("/api/v0/inconnu : %v", w.Header())
	}
}

// Type RFC 9457 : URI propre à chaque code qui porte une information ;
// « about:blank » pour les erreurs génériques seulement.
func TestProblemTypes(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range apiv0.Codes() {
		if seen[c] {
			t.Errorf("code %s en double", c)
		}
		seen[c] = true
		want := apiv0.ProblemBase + c
		if c == apiv0.CodeNotFound || c == apiv0.CodeMethodNotAllowed {
			want = "about:blank"
		}
		if got := apiv0.TypeOf(c); got != want {
			t.Errorf("%s : %s", c, got)
		}
	}
	if apiv0.ProblemBase != "https://cloison-os.fr/api/problemes/" || len(seen) != 26 {
		t.Errorf("base %s, %d codes", apiv0.ProblemBase, len(seen))
	}
}

// 413 sur une vraie connexion HTTP/1.1 (cloisonos#45) : la réponse complète part
// avec Connection: close, le reste du corps est lu et jeté, puis la connexion se
// ferme ; le client finit son envoi sans « broken pipe » et lit la réponse.
func TestTooLargeClosesGently(t *testing.T) {
	hz := newHarness(t)
	srv := httptest.NewServer(hz.h)
	defer srv.Close()
	for _, c := range []struct {
		name, path, extra string
		size              int
		limit             int64
	}{
		{"longueur annoncée, chemin inconnu", "/inconnu", "", MaxObjectBody + 1, MaxObjectBody},
		{"longueur annoncée, session", "/api/v0/session", "", MaxRequestBody, MaxObjectBody},
		{"route, session", "/api/v0/session", "", MaxSessionBody + 1, MaxSessionBody},
		{"morceaux, session", "/api/v0/session", "chunked", 200 << 10, MaxSessionBody},
	} {
		t.Run(c.name, func(t *testing.T) {
			conn, err := net.Dial("tcp", srv.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			body := `{"user":"` + strings.Repeat("a", c.size-len(`{"user":""}`)) + `"}`
			var req string
			if c.extra == "chunked" {
				req = "POST " + c.path + " HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n" +
					"Transfer-Encoding: chunked\r\n\r\n" + strconv.FormatInt(int64(len(body)), 16) + "\r\n" + body + "\r\n0\r\n\r\n"
			} else {
				req = "PUT " + c.path + " HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n" +
					"Content-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body
				if c.path == "/api/v0/session" {
					req = "POST" + strings.TrimPrefix(req, "PUT")
				}
			}
			werr := make(chan error, 1)
			go func() { _, err := io.WriteString(conn, req); werr <- err }()
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatalf("réponse illisible : %v", err)
			}
			b, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("corps de la réponse : %v", err)
			}
			var p apiv0.Problem
			if resp.StatusCode != http.StatusRequestEntityTooLarge || json.Unmarshal(b, &p) != nil ||
				p.Code != apiv0.CodePayloadTooLarge || p.MaxBytes != c.limit || !resp.Close {
				t.Fatalf("%d, Connection %q, %s", resp.StatusCode, resp.Header.Get("Connection"), b)
			}
			if err := <-werr; err != nil {
				t.Fatalf("envoi interrompu : %v", err)
			}
			if n, err := conn.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
				t.Fatalf("après la réponse : %d %v (fermeture attendue)", n, err)
			}
		})
	}
	if hz.auth.calls != 0 {
		t.Fatalf("cloison-authd interrogé : %d", hz.auth.calls)
	}
}

// closeGently ne lit jamais plus que le plafond absolu, octets déjà lus compris,
// et rien pour un client qui attend 100 Continue sans avoir rien envoyé.
func TestCloseGentlyBounded(t *testing.T) {
	src := strings.NewReader(strings.Repeat(" ", 3*MaxRequestBody))
	body := &countedBody{ReadCloser: io.NopCloser(src)}
	_, _ = io.CopyN(io.Discard, body, MaxObjectBody+1)
	r := httptest.NewRequest("PUT", "/inconnu", nil)
	closeGently(httptest.NewRecorder(), r, body)
	if body.n != MaxRequestBody {
		t.Fatalf("%d octets lus, plafond %d", body.n, MaxRequestBody)
	}
	body = &countedBody{ReadCloser: io.NopCloser(strings.NewReader("corps"))}
	r.Header.Set("Expect", "100-continue")
	closeGently(httptest.NewRecorder(), r, body)
	if body.n != 0 {
		t.Fatalf("100-continue : %d octets lus", body.n)
	}
}
