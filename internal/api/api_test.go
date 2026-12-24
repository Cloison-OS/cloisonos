// SPDX-License-Identifier: BSD-2-Clause

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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

type fakeAutomatic []tunnelapply.Parent

func (f fakeAutomatic) Automatic(parent string) []tunnelapply.Parent {
	out := []tunnelapply.Parent{}
	for _, p := range f {
		if parent == "" || p.ManagedBy == parent {
			out = append(out, p)
		}
	}
	return out
}

func TestAutomatic(t *testing.T) {
	const u1, u2 = "0b6f2c1e-4d3a-4f5b-9c2d-1e0f3a4b5c6d", "c3e5a7b9-1d2f-4a6b-8c0d-2e4f6a8b0c1d"
	hz := newHarness(t)
	w := hz.do("POST", "/v0/session", login("alice", "bonne", "123456"), "")
	var lr loginResponse
	_ = json.Unmarshal(w.Body.Bytes(), &lr)

	// Sans session : refusé.
	if w := hz.do("GET", "/v0/automatic", "", ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("sans session : %d", w.Code)
	}
	// Aucune source : liste vide, jamais null.
	if w := hz.do("GET", "/v0/automatic", "", lr.Token); w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"parents":[]}` {
		t.Fatalf("sans source : %d %s", w.Code, w.Body)
	}

	hz.srv.Automatic = fakeAutomatic{
		{ManagedBy: u1, Kind: "tunnel", Name: "Paris ↔ Lyon", Enclave: "edge", Objects: []tunnelapply.Object{
			{Kind: "alias", Name: "tun_paris_lyon", Anchor: "cloison/edge/tunnel/" + u1, ManagedBy: u1, ReadOnly: true,
				Entries: []string{"192.0.2.0/28"}},
			{Kind: "rule", Name: "pass in quick inet proto esp from <tun_paris_lyon> to 198.51.100.1 keep state",
				Description: "ESP entrant", Anchor: "cloison/edge/tunnel/" + u1, ManagedBy: u1, ReadOnly: true}}},
		{ManagedBy: u2, Kind: "tunnel", Name: "nomades", Enclave: "edge", Any: true, Objects: []tunnelapply.Object{}},
	}
	var got automaticResponse
	w = hz.do("GET", "/v0/automatic", "", lr.Token)
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != http.StatusOK || len(got.Parents) != 2 {
		t.Fatalf("tous : %d %s", w.Code, w.Body)
	}
	if !strings.Contains(w.Body.String(), `"managed_by":"`+u1+`"`) || !strings.Contains(w.Body.String(), `"read_only":true`) ||
		!strings.Contains(w.Body.String(), `"any":true`) || !strings.Contains(w.Body.String(), `"entries":["192.0.2.0/28"]`) {
		t.Errorf("champs : %s", w.Body)
	}
	got = automaticResponse{}
	w = hz.do("GET", "/v0/automatic?parent="+u2, "", lr.Token)
	if _ = json.Unmarshal(w.Body.Bytes(), &got); w.Code != http.StatusOK || len(got.Parents) != 1 || got.Parents[0].ManagedBy != u2 {
		t.Errorf("par parent : %d %s", w.Code, w.Body)
	}
	if w := hz.do("GET", "/v0/automatic?parent=7a1d9e3f-2b4c-4d6e-8f0a-1b2c3d4e5f60", "", lr.Token); w.Code != http.StatusNotFound {
		t.Errorf("parent inconnu : %d", w.Code)
	}
	for _, q := range []string{"?parent=", "?parent=x", "?parent=" + strings.ToUpper(u1), "?autre=1", "?parent=" + u1 + "&x=1"} {
		if w := hz.do("GET", "/v0/automatic"+q, "", lr.Token); w.Code != http.StatusBadRequest {
			t.Errorf("%s : %d", q, w.Code)
		}
	}
	// Lecture seule : aucune autre méthode.
	for _, m := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		if w := hz.do(m, "/v0/automatic", "", lr.Token); w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != "GET" {
			t.Errorf("%s : %d", m, w.Code)
		}
	}
}
