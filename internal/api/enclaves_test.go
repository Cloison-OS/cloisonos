// SPDX-License-Identifier: BSD-2-Clause

package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/apiv0"
	"github.com/Cloison-OS/cloisonos/internal/enclavestate"
)

var enclaveRoutes = []string{"/api/v0/enclaves", "/api/v0/enclaves/mgmt", "/api/v0/interfaces", "/api/v0/interfaces/vtnet1"}

// setEnclaves donne au banc un fichier d'état des Enclaves.
func (hz *harness) setEnclaves(t *testing.T, enc ...enclavestate.Enclave) {
	t.Helper()
	hz.srv.EnclavesFile = filepath.Join(t.TempDir(), "state.json")
	if err := enclavestate.Write(hz.srv.EnclavesFile, &enclavestate.File{Version: enclavestate.Version,
		UpdatedAt: time.Date(2026, 12, 28, 15, 0, 0, 0, time.UTC), Enclaves: enc}); err != nil {
		t.Fatal(err)
	}
}

func defaultEnclaves() []enclavestate.Enclave {
	return []enclavestate.Enclave{
		{ID: 0, Name: enclavestate.System, Status: enclavestate.Up},
		{ID: 1, Name: enclavestate.Mgmt, Status: enclavestate.Up, Interfaces: []enclavestate.Interface{{Name: "vtnet1",
			MAC: "52:54:00:12:34:57", Up: true, Addresses: []netip.Prefix{netip.MustParsePrefix("10.0.3.15/24")}}}},
		{ID: 2, Name: enclavestate.Edge, Status: enclavestate.Failed, Error: "interface introuvable"},
	}
}

func TestEnclaves(t *testing.T) {
	hz := newHarness(t)
	hz.setEnclaves(t, defaultEnclaves()...)
	tok := hz.token(t)
	const at = `"observed_at":"2026-12-28T15:00:00Z"`
	const mgmt = `{"id":1,"name":"mgmt","status":{"state":"up","interfaces":["vtnet1"],` + at + `}}`
	const vtnet1 = `{"name":"vtnet1","enclave":{"id":1,"name":"mgmt"},"status":{"up":true,"link":false,"mac":"52:54:00:12:34:57",` +
		`"addresses":["10.0.3.15/24"],` + at + `}}`
	for path, want := range map[string]string{
		"/enclaves": `{"items":[{"id":0,"name":"system","status":{"state":"up","interfaces":[],` + at + `}},` + mgmt +
			`,{"id":2,"name":"edge","status":{"state":"failed","error":"interface introuvable","interfaces":[],` + at + `}}]}`,
		"/enclaves/mgmt": mgmt, "/enclaves/1": mgmt,
		"/interfaces": `{"items":[` + vtnet1 + `]}`, "/interfaces/vtnet1": vtnet1,
	} {
		w := hz.do("GET", apiv0.Base+path, "", tok)
		if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != want {
			t.Errorf("%s : %d %s", path, w.Code, w.Body)
		}
		if w.Header().Get("Cache-Control") != "no-store" || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
			t.Errorf("%s : %v", path, w.Header())
		}
	}
	// Une vue réservée n'est pas une Enclave ; la route automatic garde la sienne.
	if w := hz.do("GET", "/api/v0/enclaves/automatic", "", tok); !strings.Contains(w.Body.String(), `"parents"`) {
		t.Errorf("automatic : %d %s", w.Code, w.Body)
	}
	const uuid = "019b59e8-2c41-7e82-8a19-3c7b5d0f2a41"
	for _, c := range []struct {
		path, code string
		status     int
		param      string
	}{
		{"/enclaves/3", apiv0.CodeNotFound, 404, ""}, {"/enclaves/client", apiv0.CodeNotFound, 404, ""}, {"/enclaves/" + uuid, apiv0.CodeNotFound, 404, ""},
		{"/interfaces/vtnet9", apiv0.CodeNotFound, 404, ""}, {"/interfaces/0", apiv0.CodeNotFound, 404, ""}, {"/interfaces/" + uuid, apiv0.CodeNotFound, 404, ""},
		{"/interfaces/4294967295", apiv0.CodeNotFound, 404, ""}, {"/interfaces/", apiv0.CodeNotFound, 404, ""},
		{"/enclaves/65536", apiv0.CodeInvalidReference, 400, "enclave"}, {"/enclaves/Mgmt", apiv0.CodeInvalidReference, 400, "enclave"},
		{"/interfaces/4294967296", apiv0.CodeInvalidReference, 400, "interface"}, {"/interfaces/vtnet0.100", apiv0.CodeInvalidReference, 400, "interface"},
		{"/interfaces/..%2Fetc", apiv0.CodeInvalidReference, 400, "interface"}, {"/interfaces/%00", apiv0.CodeInvalidReference, 400, "interface"},
		{"/enclaves/status", apiv0.CodeReservedName, 400, "enclave"}, {"/interfaces/automatic", apiv0.CodeReservedName, 400, "interface"},
		{"/enclaves/mgmt?x=1", apiv0.CodeInvalidParameter, 400, "x"}, {"/interfaces/vtnet1?limit=1", apiv0.CodeInvalidParameter, 400, "limit"},
		{"/enclaves?name=mgmt", apiv0.CodeInvalidParameter, 400, "name"}, {"/interfaces?limit=1&limit=2", apiv0.CodeInvalidParameter, 400, "limit"},
		{"/interfaces?limit=0", apiv0.CodeInvalidParameter, 400, "limit"}, {"/interfaces?limit=1001", apiv0.CodeInvalidParameter, 400, "limit"},
		{"/interfaces?limit=%2B5", apiv0.CodeInvalidParameter, 400, "limit"}, {"/interfaces?limit=", apiv0.CodeInvalidParameter, 400, "limit"},
		{"/interfaces?cursor=", apiv0.CodeInvalidParameter, 400, "cursor"}, {"/interfaces?cursor=ZTowMDAwMQ", apiv0.CodeInvalidParameter, 400, "cursor"},
		{"/enclaves?cursor=***", apiv0.CodeInvalidParameter, 400, "cursor"}, {"/enclaves?a=%zz", apiv0.CodeInvalidParameter, 400, ""},
	} {
		p := problemOf(t, hz.do("GET", apiv0.Base+c.path, "", tok), c.status, c.code)
		if (c.param == "") != (len(p.Errors) == 0) || c.param != "" && p.Errors[0].Parameter != c.param {
			t.Errorf("%s : %+v", c.path, p.Errors)
		}
	}
}

// Session exigée ; lecture seule : 405 avec Allow pour toute autre méthode, avant
// même la session, donc aucune suppression d'une Enclave par défaut.
func TestEnclavesReadOnly(t *testing.T) {
	hz := newHarness(t)
	hz.setEnclaves(t, defaultEnclaves()...)
	tok := hz.token(t)
	for _, path := range enclaveRoutes {
		problemOf(t, hz.do("GET", path, "", ""), 401, apiv0.CodeUnauthenticated)
		problemOf(t, hz.do("GET", path, "", strings.Repeat("A", 43)), 401, apiv0.CodeInvalidToken)
		if w := hz.do("HEAD", path, "", tok); w.Code != 200 {
			t.Errorf("HEAD %s : %d", path, w.Code)
		}
		for _, m := range []string{"POST", "PUT", "PATCH", "DELETE"} {
			for _, s := range []string{"", tok} {
				w := hz.do(m, path, "", s)
				problemOf(t, w, 405, apiv0.CodeMethodNotAllowed)
				if w.Header().Get("Allow") != "GET, HEAD" {
					t.Errorf("%s %s : Allow %q", m, path, w.Header().Get("Allow"))
				}
			}
		}
	}
}

// Fichier absent : Enclaves par défaut à l'état inconnu, interfaces non connues.
// Fichier invalide ou illisible : 503 partout, sans rien du contenu.
func TestEnclavesWithoutState(t *testing.T) {
	hz := newHarness(t)
	tok := hz.token(t)
	missing := filepath.Join(t.TempDir(), "state.json")
	for _, file := range []string{"", missing} {
		hz.srv.EnclavesFile = file
		w := hz.do("GET", "/api/v0/enclaves", "", tok)
		if w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"items":[{"id":0,"name":"system","status":{"state":"unknown"}},`+
			`{"id":1,"name":"mgmt","status":{"state":"unknown"}},{"id":2,"name":"edge","status":{"state":"unknown"}}]}` {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		if w = hz.do("GET", "/api/v0/enclaves/edge", "", tok); w.Code != 200 {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		for _, p := range enclaveRoutes[2:] {
			problemOf(t, hz.do("GET", p, "", tok), 503, apiv0.CodeEnclavesUnavailable)
		}
	}
	for name, content := range map[string]string{"vide": "", "tronqué": `{"version":1,"enclaves":[{"id":0,"name":"SECRET`,
		"autre version": `{"version":2,"updated_at":"2026-12-28T15:00:00Z"}`,
		"nom hostile": `{"version":1,"updated_at":"2026-12-28T15:00:00Z","enclaves":[{"id":1,"name":"mgmt","status":"up",` +
			`"interfaces":[{"name":"SECRET\u001b[2J","up":true,"addresses":[]}]}]}`} {
		if err := os.WriteFile(missing, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, p := range enclaveRoutes {
			w := hz.do("GET", p, "", tok)
			problemOf(t, w, 503, apiv0.CodeEnclavesUnavailable)
			if strings.Contains(w.Body.String(), "SECRET") || strings.Contains(w.Body.String(), missing) {
				t.Errorf("%s, %s : contenu ou chemin rendu : %s", name, p, w.Body)
			}
		}
	}
	hz.srv.EnclavesFile = t.TempDir() // illisible : un répertoire
	problemOf(t, hz.do("GET", "/api/v0/enclaves", "", tok), 503, apiv0.CodeEnclavesUnavailable)
}

// Parcours par pages : tout est rendu, une fois, dans l'ordre, même si un élément
// déjà rendu disparaît entre deux pages.
func TestPagination(t *testing.T) {
	hz := newHarness(t)
	enc := defaultEnclaves()
	for i := range 150 {
		enc[1].Interfaces = append(enc[1].Interfaces, enclavestate.Interface{Name: fmt.Sprintf("vlan%d", i)})
	}
	for i := range 20 {
		enc = append(enc, enclavestate.Enclave{ID: uint32(9 + i), Name: fmt.Sprintf("client%d", i), Status: enclavestate.Up})
	}
	hz.setEnclaves(t, enc...)
	tok := hz.token(t)
	walk := func(path, sep string) (keys []string, pages int) {
		cursor := ""
		for pages < 200 {
			var l struct {
				Items []struct {
					ID   *int
					Name string
				}
				NextCursor string `json:"next_cursor"`
			}
			w := hz.do("GET", path+cursor, "", tok)
			if err := json.Unmarshal(w.Body.Bytes(), &l); w.Code != 200 || err != nil {
				t.Fatalf("%s : %d %s", path+cursor, w.Code, w.Body)
			}
			for _, i := range l.Items {
				keys = append(keys, i.Name)
			}
			pages++
			if l.NextCursor == "" {
				return
			}
			cursor = sep + "cursor=" + l.NextCursor
		}
		t.Fatal("parcours sans fin")
		return
	}
	if keys, pages := walk("/api/v0/interfaces", "?"); len(keys) != 151 || pages != 2 {
		t.Errorf("par défaut : %d interfaces en %d pages", len(keys), pages)
	}
	keys, pages := walk("/api/v0/interfaces?limit=7", "&")
	seen := map[string]bool{}
	for i, k := range keys {
		if seen[k] || i > 0 && keys[i-1] >= k {
			t.Fatalf("ordre ou doublon : %v", keys)
		}
		seen[k] = true
	}
	if len(keys) != 151 || pages != 22 {
		t.Errorf("%d interfaces en %d pages", len(keys), pages)
	}
	// Ordre numérique des identifiants : 9 avant 10.
	if keys, pages := walk("/api/v0/enclaves?limit=1", "&"); len(keys) != 23 || pages != 23 || keys[3] != "client0" || keys[22] != "client19" {
		t.Errorf("%d pages : %v", pages, keys)
	}
	var first enclaveList
	_ = json.Unmarshal(hz.do("GET", "/api/v0/enclaves?limit=4", "", tok).Body.Bytes(), &first)
	hz.setEnclaves(t, append(enc[:3:3], enc[4:]...)...) // client0, dernier rendu, a disparu
	var second enclaveList
	_ = json.Unmarshal(hz.do("GET", "/api/v0/enclaves?limit=4&cursor="+first.NextCursor, "", tok).Body.Bytes(), &second)
	if len(second.Items) != 4 || second.Items[0].Name != "client1" {
		t.Errorf("après disparition : %+v", second.Items)
	}
}

// Une Enclave en échec est un défaut du nœud : 503 avec le détail pour une session ;
// sans session, l'état global seul, sans nommer les Enclaves.
func TestStatusFailedEnclave(t *testing.T) {
	hz := newHarness(t)
	hz.setEnclaves(t, defaultEnclaves()...)
	hz.setState(t, "validated", true, hz.srv.EnclavesFile)
	w := hz.do("GET", statusPath, "", "")
	if w.Code != 503 || strings.TrimSpace(w.Body.String()) != `{"status":"unhealthy","name":"gw1","components":{"dns":"healthy","ntp":"healthy"}}` {
		t.Fatalf("sans session : %d %s", w.Code, w.Body)
	}
	w = hz.do("GET", statusPath, "", hz.token(t))
	if w.Code != 503 || !strings.Contains(w.Body.String(), `"components":{"dns":"healthy","ntp":"healthy","enclaves":"unhealthy"}`) ||
		strings.Contains(w.Body.String(), "failed: edge") {
		t.Fatalf("avec session : %d %s", w.Code, w.Body)
	}
}
