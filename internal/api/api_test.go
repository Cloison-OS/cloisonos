// SPDX-License-Identifier: BSD-2-Clause

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/audit"
	"github.com/Cloison-OS/cloisonos/internal/authd"
	"github.com/Cloison-OS/cloisonos/internal/ratelimit"
	"github.com/Cloison-OS/cloisonos/internal/session"
	"github.com/Cloison-OS/cloisonos/internal/status"
	"github.com/Cloison-OS/cloisonos/internal/tunnelapply"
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
	}
	hz.srv.sleep = func(_ context.Context, d time.Duration) { hz.slept = append(hz.slept, d) }
	hz.h = hz.srv.Handler()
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

func login(user, pass, code string) string {
	b, _ := json.Marshal(map[string]string{"user": user, "password": pass, "code": code})
	return string(b)
}

func TestLoginWhoamiStatusLogout(t *testing.T) {
	hz := newHarness(t)
	w := hz.do("POST", "/v0/session", login("alice", "bonne", "123456"), "")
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

	w = hz.do("GET", "/v0/whoami", "", lr.Token)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"user":"alice"`) {
		t.Fatalf("whoami : %d %s", w.Code, w.Body)
	}
	w = hz.do("GET", "/v0/status", "", lr.Token)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"time_sync":"synchronized"`) ||
		!strings.Contains(w.Body.String(), `"state":"validated"`) {
		t.Fatalf("status : %d %s", w.Code, w.Body)
	}
	if w := hz.do("DELETE", "/v0/session", "", lr.Token); w.Code != http.StatusNoContent {
		t.Fatalf("déconnexion : %d", w.Code)
	}
	if w := hz.do("GET", "/v0/whoami", "", lr.Token); w.Code != http.StatusUnauthorized {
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
	w := hz.do("POST", "/v0/session", login("alice", "bonne", "bcde fghj knpr stuv"), "")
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
		w := hz.do("POST", "/v0/session", b, "")
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("%s : %d", b, w.Code)
		}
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
	if w := hz.do("POST", "/v0/session", login("alice", "bonne", "123456"), ""); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("%d", w.Code)
	}
}

func TestRateLimit(t *testing.T) {
	hz := newHarness(t)
	for i := 0; i < 10; i++ {
		hz.do("POST", "/v0/session", login("alice", "fausse", "000000"), "")
	}
	calls := hz.auth.calls
	w := hz.do("POST", "/v0/session", login("alice", "bonne", "123456"), "")
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
		t.Fatalf("après 10 échecs : %d", w.Code)
	}
	if hz.auth.calls != calls {
		t.Fatal("cloison-authd interrogé malgré le blocage")
	}
}

func TestBadRequests(t *testing.T) {
	hz := newHarness(t)
	for name, c := range map[string]struct{ body, ctype string }{
		"pas JSON":      {"user=alice", "application/x-www-form-urlencoded"},
		"champ inconnu": {`{"user":"a","password":"b","code":"c","admin":true}`, "application/json"},
		"deux objets":   {`{"user":"a","password":"b","code":"c"}{}`, "application/json"},
		"trop long":     {`{"user":"` + strings.Repeat("a", MaxBody) + `"}`, "application/json"},
	} {
		r := httptest.NewRequest("POST", "/v0/session", strings.NewReader(c.body))
		r.Header.Set("Content-Type", c.ctype)
		w := httptest.NewRecorder()
		hz.h.ServeHTTP(w, r)
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s : %d", name, w.Code)
		}
	}
	if hz.auth.calls != 0 {
		t.Fatal("cloison-authd interrogé pour une requête invalide")
	}
}

func TestAuthRequiredAndHeaders(t *testing.T) {
	hz := newHarness(t)
	for _, p := range []string{"/v0/whoami", "/v0/status"} {
		w := hz.do("GET", p, "", "")
		if w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") == "" {
			t.Fatalf("%s sans jeton : %d", p, w.Code)
		}
		if w := hz.do("GET", p, "", strings.Repeat("A", 43)); w.Code != http.StatusUnauthorized {
			t.Fatalf("%s jeton inventé : %d", p, w.Code)
		}
	}
	w := hz.do("GET", "/v0/inconnu", "", "")
	if w.Code != 404 {
		t.Fatalf("route inconnue : %d", w.Code)
	}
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
	if w := hz.do("GET", "/v0/session", "", ""); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /v0/session : %d", w.Code)
	}
}

// fakeAutomatic : une Enclave (2, UUID encU) et ses parents.
type fakeAutomatic []tunnelapply.Parent

const encU = "5d0c7a1e-9b2f-4c3d-8e4a-6f1b2c3d4e5f"

func (f fakeAutomatic) Automatic(enclave, tunnel string) ([]tunnelapply.Parent, bool) {
	out := []tunnelapply.Parent{}
	if enclave != "" && enclave != "2" && enclave != encU {
		return out, false
	}
	for _, p := range f {
		if tunnel == "" || tunnel == p.UUID || tunnel == strconv.FormatUint(uint64(p.ID), 10) {
			out = append(out, p)
		}
	}
	return out, tunnel == "" || len(out) > 0
}

func TestAutomatic(t *testing.T) {
	const u1, u2 = "0b6f2c1e-4d3a-4f5b-9c2d-1e0f3a4b5c6d", "c3e5a7b9-1d2f-4a6b-8c0d-2e4f6a8b0c1d"
	hz := newHarness(t)
	w := hz.do("POST", "/v0/session", login("alice", "bonne", "123456"), "")
	var lr loginResponse
	_ = json.Unmarshal(w.Body.Bytes(), &lr)

	// Sans session : refusé, sur les trois routes.
	for _, path := range []string{"/v0/automatic", "/v0/enclaves/2/automatic", "/v0/enclaves/2/tunnels/41/automatic"} {
		if w := hz.do("GET", path, "", ""); w.Code != http.StatusUnauthorized {
			t.Fatalf("%s sans session : %d", path, w.Code)
		}
	}
	// Aucune source : liste vide, jamais null ; aucune Enclave n'est connue.
	if w := hz.do("GET", "/v0/automatic", "", lr.Token); w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"parents":[]}` {
		t.Fatalf("sans source : %d %s", w.Code, w.Body)
	}
	if w := hz.do("GET", "/v0/enclaves/2/automatic", "", lr.Token); w.Code != http.StatusNotFound {
		t.Fatalf("Enclave sans source : %d", w.Code)
	}

	enc := tunnelapply.EnclaveRef{ID: 2, UUID: encU, Name: "edge"}
	hz.srv.Automatic = fakeAutomatic{
		{ID: 41, UUID: u1, Kind: "tunnel", Name: "Paris ↔ Lyon", Enclave: enc, Objects: []tunnelapply.Object{
			{Kind: "alias", Name: "tun_paris_lyon", Anchor: "cloison/enclaves/2/tunnels/41", ManagedBy: u1, ManagedByID: 41,
				ReadOnly: true, Entries: []string{"192.0.2.0/28"}},
			{Kind: "rule", Name: "pass in quick inet proto esp from <tun_paris_lyon> to 198.51.100.1 keep state",
				Description: "ESP entrant", Anchor: "cloison/enclaves/2/tunnels/41", ManagedBy: u1, ManagedByID: 41, ReadOnly: true}}},
		{ID: 43, UUID: u2, Kind: "tunnel", Name: "nomades", Enclave: enc, Any: true, Objects: []tunnelapply.Object{}},
	}
	var got automaticResponse
	w = hz.do("GET", "/v0/automatic", "", lr.Token)
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != http.StatusOK || len(got.Parents) != 2 {
		t.Fatalf("tous : %d %s", w.Code, w.Body)
	}
	for _, want := range []string{`"id":41,"uuid":"` + u1 + `"`, `"enclave":{"id":2,"uuid":"` + encU + `","name":"edge"}`,
		`"managed_by":"` + u1 + `","managed_by_id":41`, `"read_only":true`, `"any":true`, `"entries":["192.0.2.0/28"]`} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("champ absent : %s dans %s", want, w.Body)
		}
	}
	// Les deux notations désignent la même ressource, pour l'Enclave comme pour le tunnel.
	for _, path := range []string{"/v0/enclaves/2/automatic", "/v0/enclaves/" + encU + "/automatic"} {
		got = automaticResponse{}
		w = hz.do("GET", path, "", lr.Token)
		if _ = json.Unmarshal(w.Body.Bytes(), &got); w.Code != http.StatusOK || len(got.Parents) != 2 {
			t.Errorf("%s : %d %s", path, w.Code, w.Body)
		}
	}
	for _, path := range []string{"/v0/enclaves/2/tunnels/43/automatic", "/v0/enclaves/2/tunnels/" + u2 + "/automatic",
		"/v0/enclaves/" + encU + "/tunnels/43/automatic", "/v0/enclaves/" + encU + "/tunnels/" + u2 + "/automatic"} {
		got = automaticResponse{}
		w = hz.do("GET", path, "", lr.Token)
		if _ = json.Unmarshal(w.Body.Bytes(), &got); w.Code != http.StatusOK || len(got.Parents) != 1 || got.Parents[0].UUID != u2 || got.Parents[0].ID != 43 {
			t.Errorf("%s : %d %s", path, w.Code, w.Body)
		}
	}
	for _, path := range []string{"/v0/enclaves/3/automatic", "/v0/enclaves/" + u1 + "/automatic", "/v0/enclaves/2/tunnels/99/automatic",
		"/v0/enclaves/2/tunnels/7a1d9e3f-2b4c-4d6e-8f0a-1b2c3d4e5f60/automatic", "/v0/enclaves/3/tunnels/43/automatic"} {
		if w := hz.do("GET", path, "", lr.Token); w.Code != http.StatusNotFound {
			t.Errorf("%s : %d", path, w.Code)
		}
	}
	for _, path := range []string{"/v0/enclaves/edge/automatic", "/v0/enclaves/02/automatic", "/v0/enclaves/2/tunnels/x/automatic",
		"/v0/enclaves/2/tunnels/" + strings.ToUpper(u2) + "/automatic", "/v0/enclaves/2/tunnels/-1/automatic",
		"/v0/automatic?parent=" + u1, "/v0/enclaves/2/automatic?x=1"} {
		if w := hz.do("GET", path, "", lr.Token); w.Code != http.StatusBadRequest {
			t.Errorf("%s : %d", path, w.Code)
		}
	}
	// Lecture seule : aucune autre méthode.
	for _, path := range []string{"/v0/automatic", "/v0/enclaves/2/automatic", "/v0/enclaves/2/tunnels/43/automatic"} {
		for _, m := range []string{"POST", "PUT", "PATCH", "DELETE"} {
			if w := hz.do(m, path, "", lr.Token); w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != "GET" {
				t.Errorf("%s %s : %d", m, path, w.Code)
			}
		}
	}
}

// Appliance non initialisée (B29, cloisonos#17) : toute route répond 503
// not_initialized, sans interroger cloison-authd ; ouverte, l'API sert.
func TestNotInitialized(t *testing.T) {
	hz := newHarness(t)
	ready := false
	hz.srv.Ready = func() bool { return ready }
	hz.h = hz.srv.Handler()
	for _, rq := range [][2]string{{"POST", "/v0/session"}, {"GET", "/v0/status"}, {"GET", "/v0/whoami"},
		{"GET", "/v0/automatic"}, {"DELETE", "/v0/session"}, {"GET", "/v0/inconnu"}, {"GET", "/"}} {
		body := ""
		if rq[0] == "POST" {
			body = login("alice", "bonne", "123456")
		}
		w := hz.do(rq[0], rq[1], body, "")
		var e apiError
		_ = json.Unmarshal(w.Body.Bytes(), &e)
		if w.Code != http.StatusServiceUnavailable || e.Error != "not_initialized" || w.Header().Get("Retry-After") == "" {
			t.Errorf("%s %s : %d %s", rq[0], rq[1], w.Code, w.Body)
		}
		if w.Header().Get("Strict-Transport-Security") == "" || w.Header().Get("Cache-Control") != "no-store" && rq[1] != "/" {
			t.Errorf("%s %s : en-têtes de sécurité absents", rq[0], rq[1])
		}
	}
	if hz.auth.calls != 0 {
		t.Fatalf("cloison-authd interrogé %d fois avant l'initialisation", hz.auth.calls)
	}
	ready = true
	if w := hz.do("POST", "/v0/session", login("alice", "bonne", "123456"), ""); w.Code != http.StatusCreated {
		t.Fatalf("après l'initialisation : %d %s", w.Code, w.Body)
	}
}
