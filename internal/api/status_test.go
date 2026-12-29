// SPDX-License-Identifier: BSD-2-Clause

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/apiv0"
	"github.com/Cloison-OS/cloisonos/internal/status"
)

const statusPath = apiv0.Base + apiv0.PathStatus

// Identifiants et détails : rien de tout cela ne sort sans session.
const (
	testMachineID = "ceafdc21773f4ff0bc00639d93bbd9b1"
	testVMUUID    = "1b4e28ba-2fa1-41d2-883f-0016d3cca427"
)

// setState donne au banc un état : dns (paquet status) ; unhealthy se produit en
// faisant durer le défaut au-delà de FaultDelay. probes compte les sondes.
func (hz *harness) setState(t *testing.T, dns string, lasting bool, enclaves ...string) (probes *atomic.Int32) {
	t.Helper()
	mid := filepath.Join(t.TempDir(), "machine-id")
	if err := os.WriteFile(mid, []byte(testMachineID+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	probes = &atomic.Int32{}
	var ahead atomic.Int64
	src := &status.Source{OSRelease: "/nonexistent", Flavor: "Flex", DNSProbe: "fdn.fr", MachineIDFile: mid, VMUUID: testVMUUID,
		ProbeFunc: func(context.Context, string, string) status.DNSResult {
			probes.Add(1)
			return status.DNSResult{State: dns, Probe: "fdn.fr"}
		},
		SyncFunc: func() (bool, bool) { return true, true },
		NowFunc:  func() time.Time { return time.Now().Add(time.Duration(ahead.Load())) },
		HostFunc: func() (string, error) { return "gw1.exemple.internal", nil }}
	if len(enclaves) > 0 {
		src.EnclavesFile = enclaves[0]
	}
	src.Refresh(context.Background())
	if lasting {
		ahead.Store(int64(status.FaultDelay))
		src.Refresh(context.Background())
		ahead.Store(0)
	}
	hz.srv.Status = src
	return probes
}

func (hz *harness) token(t *testing.T) string {
	t.Helper()
	var lr loginResponse
	_ = json.Unmarshal(hz.do("POST", apiv0.Base+apiv0.PathSession, login("alice", "bonne", "123456"), "").Body.Bytes(), &lr)
	if lr.Token == "" {
		t.Fatal("session refusée")
	}
	return lr.Token
}

// Chaque combinaison des réglages, de l'état et de la session : statut, en-têtes,
// corps.
func TestStatusSettings(t *testing.T) {
	for _, state := range []struct {
		dns     string
		lasting bool
		want    string
	}{{"validated", false, "healthy"}, {"failing", false, "degraded"}, {"failing", true, "degraded"},
		{"unreachable", false, "degraded"}, {"unreachable", true, "unhealthy"}} {
		for _, code := range []int{0, 503, 200} {
			for _, private := range []bool{false, true} {
				hz := newHarness(t)
				hz.setState(t, state.dns, state.lasting)
				hz.srv.StatusUnhealthyCode, hz.srv.StatusPrivate = code, private
				tok := hz.token(t)
				for _, session := range []string{"", tok} {
					want := http.StatusOK
					switch {
					case session == "" && private:
						want = http.StatusNoContent
					case state.want == "unhealthy" && code != 200:
						want = http.StatusServiceUnavailable
					}
					w := hz.do("GET", statusPath, "", session)
					h := w.Header()
					name := state.want + "/" + http.StatusText(code)
					if w.Code != want || h.Get("Cache-Control") != "no-store" {
						t.Fatalf("%s privé=%v session=%v : %d, attendu %d, %v", name, private, session != "", w.Code, want, h)
					}
					if (h.Get("Retry-After") == "30") != (want == 503) {
						t.Errorf("%s : Retry-After %q avec %d", name, h.Get("Retry-After"), want)
					}
					if want == http.StatusNoContent {
						if w.Body.Len() != 0 || h.Get("Content-Type") != "" {
							t.Errorf("204 avec un corps ou un type : %q %q", w.Body, h.Get("Content-Type"))
						}
						continue
					}
					var st map[string]any
					if json.Unmarshal(w.Body.Bytes(), &st) != nil || st["status"] != state.want || st["name"] != "gw1" ||
						st["code"] != nil || !strings.HasPrefix(h.Get("Content-Type"), "application/json") {
						t.Fatalf("%s : %s %s", name, h.Get("Content-Type"), w.Body)
					}
					if session == "" && len(st) != 3 {
						t.Errorf("état minimal : %s", w.Body)
					}
					if session != "" && (st["vm_uuid"] != testVMUUID || st["machine_id"] != testMachineID || st["dns"] == nil || st["flavor"] != "Flex") {
						t.Errorf("détail : %s", w.Body)
					}
				}
			}
		}
	}
}

// Sans session, ni identifiant, ni version, ni nom complet, ni erreur interne.
func TestStatusPublicLeaksNothing(t *testing.T) {
	hz := newHarness(t)
	hz.setState(t, "unreachable", true)
	w := hz.do("GET", statusPath, "", "")
	if got := strings.TrimSpace(w.Body.String()); got !=
		`{"status":"unhealthy","name":"gw1","components":{"dns":"unhealthy","ntp":"healthy"}}` {
		t.Fatalf("%s", got)
	}
	if w = hz.do("HEAD", statusPath, "", ""); w.Code != 503 || w.Header().Get("Retry-After") != "30" {
		t.Fatalf("HEAD : %d", w.Code)
	}
}

// Une session présentée doit être valable : jamais de repli sur l'état minimal,
// même désactivé ou en défaut.
func TestStatusInvalidSession(t *testing.T) {
	hz := newHarness(t)
	hz.setState(t, "unreachable", true)
	for _, private := range []bool{false, true} {
		hz.srv.StatusPrivate = private
		for auth, code := range map[string]string{"Bearer inconnu": apiv0.CodeInvalidToken, "Bearer ": apiv0.CodeInvalidToken,
			"Bearer": apiv0.CodeUnauthenticated, "Basic eDp5": apiv0.CodeUnauthenticated, "": apiv0.CodeUnauthenticated} {
			w := hz.doHeader("GET", statusPath, "Authorization", auth)
			problemOf(t, w, 401, code)
			if w.Header().Get("WWW-Authenticate") == "" {
				t.Errorf("%q : sans WWW-Authenticate", auth)
			}
		}
		w := hz.doWeb("GET", statusPath, "", &http.Cookie{Name: SessionCookie, Value: "inconnu"}, "")
		problemOf(t, w, 401, apiv0.CodeInvalidToken)
		if c := sessionCookie(w); c == nil || c.MaxAge >= 0 {
			t.Error("cookie inconnu non effacé")
		}
	}
	// Session fermée : même refus.
	tok := hz.token(t)
	hz.do("DELETE", apiv0.Base+apiv0.PathSession, "", tok)
	problemOf(t, hz.do("GET", statusPath, "", tok), 401, apiv0.CodeInvalidToken)
}

// Les deux 503 se distinguent par le type du corps, par code et par components.
func TestStatusBeforeInitialization(t *testing.T) {
	hz := newHarness(t)
	hz.setState(t, "unreachable", true)
	hz.srv.Ready = func() bool { return false }
	for _, private := range []bool{false, true} {
		hz.srv.StatusPrivate = private
		w := hz.do("GET", statusPath, "", "")
		problemOf(t, w, 503, apiv0.CodeNotInitialized)
		if strings.Contains(w.Body.String(), "components") || strings.Contains(w.Body.String(), "gw1") {
			t.Fatalf("état rendu avant l'initialisation : %s", w.Body)
		}
	}
}

// Rafale publique : aucune sonde de plus, cloison-authd jamais interrogé, limite des
// connexions ni consommée ni révélée, rien à l'audit.
func TestStatusPublicBurst(t *testing.T) {
	hz := newHarness(t)
	probes := hz.setState(t, "validated", false)
	events := len(hz.audit.Snapshot())
	var wg sync.WaitGroup
	for range 200 {
		wg.Go(func() {
			if w := hz.do("GET", statusPath, "", ""); w.Code != 200 {
				t.Errorf("%d", w.Code)
			}
		})
	}
	wg.Wait()
	if probes.Load() != 1 || hz.auth.calls != 0 || len(hz.audit.Snapshot()) != events {
		t.Fatalf("%d sondes, %d appels à cloison-authd, audit %v", probes.Load(), hz.auth.calls, hz.audit.Snapshot())
	}
	// Origine bloquée par ses échecs de connexion : status répond à l'identique.
	before := hz.do("GET", statusPath, "", "")
	for range 11 {
		hz.do("POST", apiv0.Base+apiv0.PathSession, login("x", "y", "0"), "")
	}
	if w := hz.do("POST", apiv0.Base+apiv0.PathSession, login("x", "y", "0"), ""); w.Code != 429 {
		t.Fatalf("limite non atteinte : %d", w.Code)
	}
	if w := hz.do("GET", statusPath, "", ""); w.Code != 200 || w.Body.String() != before.Body.String() || w.Header().Get("Retry-After") != "" {
		t.Fatalf("limite révélée par status : %d %s", w.Code, w.Body)
	}
}

// Corps sur une lecture (ADR-0041) : la route n'en déclare aucun, il n'est ni lu ni
// analysé, avec ou sans session ; aucun code de validation n'est rendu ni déclaré.
func TestStatusIgnoresBody(t *testing.T) {
	hz := newHarness(t)
	hz.setState(t, "validated", false)
	tok := hz.token(t)
	events := len(hz.audit.Snapshot())
	for _, session := range []string{"", tok} {
		want := len(hz.do("GET", statusPath, "", session).Body.String())
		for _, body := range []string{`{"a":1,"a":2}`, `{"__proto__":{}}`, "\x00", `[`} {
			if w := hz.do("GET", statusPath, body, session); w.Code != 200 || w.Body.Len() != want {
				t.Errorf("%q : %d %s", body, w.Code, w.Body)
			}
		}
	}
	if len(hz.audit.Snapshot()) != events {
		t.Errorf("audit : %v", hz.audit.Snapshot()[events:])
	}
	for _, rt := range routes {
		if rt.path == apiv0.PathStatus {
			for _, code := range rt.codes() {
				if code == apiv0.CodeInvalidBody || code == apiv0.CodeInvalidField {
					t.Errorf("code %s déclaré par une route sans corps", code)
				}
			}
		}
	}
}
