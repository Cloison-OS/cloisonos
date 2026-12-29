// SPDX-License-Identifier: BSD-2-Clause

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/Cloison-OS/cloisonos/internal/apiv0"
	"github.com/Cloison-OS/cloisonos/internal/enclaves"
	"github.com/Cloison-OS/cloisonos/internal/enclavestate"
	"github.com/Cloison-OS/cloisonos/internal/netapply"
	"github.com/Cloison-OS/cloisonos/internal/netclass"
	"github.com/Cloison-OS/cloisonos/internal/pfd"
)

type fakePF struct {
	mu  sync.Mutex
	err error
	n   int
}

func (f *fakePF) SetClass(context.Context, uint32, string, pfd.Class, []pfd.ClassEntry) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n++
	return f.err
}

func (f *fakePF) set(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

// setNetwork branche la configuration réseau : vtnet1 à mgmt, vtnet0 et vtnet2 à edge.
func (hz *harness) setNetwork(t *testing.T) *fakePF {
	t.Helper()
	enc := defaultEnclaves()
	enc[2] = enclavestate.Enclave{ID: 2, Name: "edge", Status: enclavestate.Up, Interfaces: []enclavestate.Interface{
		{Name: "vtnet0", Up: true, Addresses: []netip.Prefix{netip.MustParsePrefix("8.8.4.4/24")}}, {Name: "vtnet2", Up: true},
		{Name: "epair0b", EnclaveLink: true, Up: true}}}
	hz.setEnclaves(t, enc...)
	dir, pf := t.TempDir(), &fakePF{}
	hz.srv.Network = &netapply.Manager{Path: filepath.Join(dir, "network.json"), Published: filepath.Join(dir, "published.json"), PF: pf, Audit: hz.audit}
	yes := true
	if err := enclavestate.WriteNetwork(hz.srv.Network.Published, &enclavestate.Network{Version: enclavestate.Version,
		Applied: netclass.Config{Version: 1}, Interfaces: []enclavestate.NetworkInterface{{Name: "vtnet1", Enclave: 1},
			{Name: "vtnet0", Enclave: 2, Declared: netclass.Blocks{Public: &yes}}, {Name: "vtnet2", Enclave: 2}},
		Rules: []enclavestate.Rule{{Enclave: 1, Section: "ether", Origin: "system", Reason: "refus", Text: "ether block all"},
			{Enclave: 2, Section: "ether", Origin: "system", Reason: "refus", Text: "ether block all"},
			{Enclave: 2, Section: "filter", Origin: "interface", Reason: "classe", Interface: "vtnet0", Text: "block drop in on vtnet0"}},
	}); err != nil {
		t.Fatal(err)
	}
	go hz.srv.Network.Run(t.Context())
	return pf
}

// patch envoie une modification ; tag vide : sans If-Match.
func (hz *harness) patch(path, body, token, tag string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("PATCH", apiv0.Base+path, strings.NewReader(body))
	r.RemoteAddr = "192.0.2.50:41000"
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer "+token)
	if tag != "" {
		r.Header.Set("If-Match", tag)
	}
	w := httptest.NewRecorder()
	hz.h.ServeHTTP(w, r)
	return w
}

func (hz *harness) read(t *testing.T, path, tok string, out any) (tag string) {
	t.Helper()
	w := hz.do("GET", apiv0.Base+path, "", tok)
	if err := json.Unmarshal(w.Body.Bytes(), out); err != nil || w.Code != http.StatusOK {
		t.Fatalf("%s : %d %s", path, w.Code, w.Body)
	}
	return w.Header().Get("ETag")
}

const bogon = "/enclaves/system/aliases/NET_BOGON"

func TestAliases(t *testing.T) {
	hz := newHarness(t)
	pf := hz.setNetwork(t)
	tok := hz.token(t)

	var all aliasList
	hz.read(t, "/enclaves/system/aliases", tok, &all)
	n := len(all.Items)
	editable := 0
	for _, a := range all.Items {
		if !a.ReadOnly {
			editable++
		}
		if strings.HasPrefix(a.Name, "RFC_") != (a.ReadOnly && a.Name != "NET_PUBLIC") {
			t.Errorf("%s : read_only %v", a.Name, a.ReadOnly)
		}
	}
	if n != len(netclass.Origin().List()) || editable != 9 {
		t.Errorf("%d alias, %d modifiables", n, editable)
	}
	hz.read(t, "/enclaves/edge/aliases", tok, &all)
	for _, a := range all.Items {
		if !a.ReadOnly || !a.Shared {
			t.Errorf("edge : %s modifiable", a.Name)
		}
	}
	// Pagination : tout, une fois chacun.
	got, next := []string{}, ""
	for {
		var p aliasList
		hz.read(t, "/enclaves/0/aliases?limit=7"+next, tok, &p)
		for _, a := range p.Items {
			got = append(got, a.Name)
		}
		if p.NextCursor == "" {
			break
		}
		next = "&cursor=" + p.NextCursor
	}
	if len(got) != n {
		t.Errorf("pages : %v", got)
	}

	var a alias
	tag := hz.read(t, bogon, tok, &a)
	if tag == "" || a.Status.Modified || len(a.Spec.Members) != 12 {
		t.Fatalf("%q %+v", tag, a)
	}
	const body = `{"spec":{"members":["RFC_1122","198.18.7.0/24"]}}`
	// Essai : contrôlé, rien d'écrit.
	if w := hz.patch(bogon+"?dry_run=true", body, tok, tag); w.Code != 200 || !strings.Contains(w.Body.String(), "198.18.7.0/24") || strings.Contains(w.Body.String(), "application") {
		t.Errorf("essai : %d %s", w.Code, w.Body)
	}
	if hz.read(t, bogon, tok, &a) != tag {
		t.Error("essai écrit")
	}
	problemOf(t, hz.patch(bogon, body, tok, ""), 428, apiv0.CodePreconditionRequired)
	problemOf(t, hz.patch(bogon, body, tok, `W/`+tag), 412, apiv0.CodePreconditionFailed)
	w := hz.patch(bogon, body, tok, tag)
	if err := json.Unmarshal(w.Body.Bytes(), &a); err != nil || w.Code != 200 || !a.Status.Modified || a.Status.Application == nil || a.Status.Application.State != netapply.Applied {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	tag2 := w.Header().Get("ETag")
	if hz.read(t, bogon, tok, &a) != tag2 || tag2 == tag || strings.Join(a.Spec.Members, " ") != "RFC_1122 198.18.7.0/24" {
		t.Errorf("relecture : %+v", a)
	}
	// Celui qui a lu avant : refusé, rien d'écrasé.
	problemOf(t, hz.patch(bogon, `{"reset":true}`, tok, tag), 412, apiv0.CodePreconditionFailed)
	// Échec d'application : enregistré, et dit.
	pf.set(errors.New("cloison-pfd : injoignable"))
	w = hz.patch(bogon, `{"reset":true}`, tok, `"autre", `+tag2)
	if _ = json.Unmarshal(w.Body.Bytes(), &a); w.Code != 200 || a.Status.Modified || a.Status.Application.State != netapply.Failed || !strings.Contains(a.Status.Application.Detail, "injoignable") {
		t.Errorf("échec : %d %s", w.Code, w.Body)
	}
	if hz.read(t, bogon, tok, &a) != tag {
		t.Error("retour à l'origine : étiquette différente")
	}
	ev := strings.Join(hz.audit.Snapshot(), "\n")
	for _, want := range []string{
		`event=network.alias.changed user=alice origin=192.0.2.50 enclave=system alias=NET_BOGON dry_run=true members=2 added=198.18.7.0/24`,
		`event=network.alias.changed user=alice origin=192.0.2.50 enclave=system alias=NET_BOGON members=2 added=198.18.7.0/24 removed=11:RFC_6890,`,
		`event=network.alias.refused user=alice origin=192.0.2.50 enclave=system alias=NET_BOGON code=precondition_failed`,
		`event=network.class.failed level=alert interface=vtnet`,
	} {
		if !strings.Contains(ev, want) {
			t.Errorf("audit sans %q :\n%s", want, ev)
		}
	}
}

// Corps et désignations hostiles : refusés sans rien écrire, ni rendre la valeur reçue.
func TestAliasRefused(t *testing.T) {
	hz := newHarness(t)
	hz.setNetwork(t)
	tok := hz.token(t)
	many := `"10.0.0.0/8"` + strings.Repeat(`,"10.0.0.0/8"`, netclass.MaxMembers)
	for _, c := range []struct {
		path, body string
		status     int
		code, ptr  string
	}{
		{"/enclaves/system/aliases/RFC_1918", `{"spec":{"members":[]}}`, 403, apiv0.CodeReadOnly, ""},
		{"/enclaves/system/aliases/NET_PUBLIC", `{"spec":{"members":[]}}`, 403, apiv0.CodeReadOnly, ""},
		{"/enclaves/edge/aliases/NET_BOGON", `{"spec":{"members":[]}}`, 403, apiv0.CodeReadOnly, ""},
		{"/enclaves/system/aliases/NET_AUTRE", `{"spec":{"members":[]}}`, 404, apiv0.CodeNotFound, ""},
		{"/enclaves/system/aliases/clients", `{"spec":{"members":[]}}`, 400, apiv0.CodeReservedName, ""},
		{"/enclaves/system/aliases/mes-reseaux", `{"spec":{"members":[]}}`, 404, apiv0.CodeNotFound, ""},
		{"/enclaves/system/aliases/net_Bogon", `{"spec":{"members":[]}}`, 400, apiv0.CodeInvalidReference, ""},
		{"/enclaves/system/aliases/..%2F..%2Fetc", `{"spec":{"members":[]}}`, 400, apiv0.CodeInvalidReference, ""},
		{"/enclaves/system/aliases/NET_BOGON%0A", `{"spec":{"members":[]}}`, 400, apiv0.CodeInvalidReference, ""},
		{"/enclaves/client/aliases/NET_BOGON", `{"spec":{"members":[]}}`, 404, apiv0.CodeNotFound, ""},
		{bogon + "?dry_run=1", `{"reset":true}`, 400, apiv0.CodeInvalidParameter, ""},
		{bogon + "?force=true", `{"reset":true}`, 400, apiv0.CodeInvalidParameter, ""},
		{bogon, `{}`, 400, apiv0.CodeInvalidField, "#/reset"},
		{bogon, `{"reset":false}`, 400, apiv0.CodeInvalidField, "#/reset"},
		{bogon, `{"reset":true,"spec":{"members":[]}}`, 400, apiv0.CodeInvalidField, "#/reset"},
		{bogon, `{"spec":{}}`, 400, apiv0.CodeInvalidField, "#/spec/members"},
		{bogon, `{"spec":null}`, 400, apiv0.CodeInvalidField, "#/spec"},
		{bogon, `{"spec":{"members":"secret"}}`, 400, apiv0.CodeInvalidField, "#/spec/members"},
		{bogon, `{"spec":{"members":[],"name":"x"}}`, 400, apiv0.CodeInvalidBody, "#/spec/name"},
		{bogon, `{"spec":{"members":[]},"spec":{"members":[]}}`, 400, apiv0.CodeInvalidBody, ""},
		{bogon, `{"__proto__":{}}`, 400, apiv0.CodeInvalidBody, ""},
		{bogon, `[]`, 400, apiv0.CodeInvalidBody, ""},
		{bogon, `{"spec":{"members":["RFC_1122","secret"]}}`, 400, apiv0.CodeInvalidField, "#/spec/members/1"},
		{bogon, `{"spec":{"members":["10.0.0.1/8"]}}`, 400, apiv0.CodeInvalidField, "#/spec/members/0"},
		{bogon, `{"spec":{"members":["0.0.0.0/0"]}}`, 400, apiv0.CodeInvalidField, "#/spec/members/0"},
		{bogon, `{"spec":{"members":["0.0.0.0/1","128.0.0.0/1"]}}`, 400, apiv0.CodeInvalidField, "#/spec/members"},
		{bogon, `{"spec":{"members":["::/128"]}}`, 400, apiv0.CodeInvalidField, "#/spec/members/0"},
		{bogon, `{"spec":{"members":["10.0.0.0/8\n1.1.1.1/32"]}}`, 400, apiv0.CodeInvalidField, "#/spec/members/0"},
		{bogon, `{"spec":{"members":["NET_BOGON"]}}`, 400, apiv0.CodeInvalidField, "#/spec/members"},
		{bogon, `{"spec":{"members":["NET_PUBLIC"]}}`, 400, apiv0.CodeInvalidField, "#/spec/members"},
		{bogon, `{"spec":{"members":["SYS_BOGON_DENY"]}}`, 400, apiv0.CodeInvalidField, "#/spec/members/0"},
		{bogon, `{"spec":{"members":["` + strings.Repeat("a", 51) + `"]}}`, 400, apiv0.CodeInvalidField, "#/spec/members/0"},
		{bogon, `{"spec":{"members":[` + many + `]}}`, 400, apiv0.CodeInvalidBody, ""},
		{bogon, `{"spec":{"members":["` + strings.Repeat("a", 70000) + `"]}}`, 413, apiv0.CodePayloadTooLarge, ""},
	} {
		w := hz.patch(c.path, c.body, tok, "*")
		name := c.path + " " + c.body[:min(len(c.body), 60)]
		if w.Code != c.status {
			t.Errorf("%s : %d %s", name, w.Code, w.Body)
			continue
		}
		p := problemOf(t, w, c.status, c.code)
		if c.ptr != "" && (len(p.Errors) == 0 || !strings.HasPrefix(p.Errors[0].Pointer, c.ptr)) {
			t.Errorf("%s : %+v", name, p.Errors)
		}
		if strings.Contains(w.Body.String(), "secret") {
			t.Errorf("%s : valeur reçue rendue : %s", name, w.Body)
		}
	}
	// Boucle en deux temps.
	if w := hz.patch("/enclaves/system/aliases/NET_PRIVATE", `{"spec":{"members":["NET_PRIVATE_EXT"]}}`, tok, "*"); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	problemOf(t, hz.patch("/enclaves/system/aliases/NET_PRIVATE_EXT", `{"spec":{"members":["NET_PRIVATE"]}}`, tok, "*"), 400, apiv0.CodeInvalidField)
	if p, err := netclass.Load(hz.srv.Network.Path); err != nil || len(p.Config().Aliases) != 1 {
		t.Errorf("configuration après les refus : %v", err)
	}
	if ev := strings.Join(hz.audit.Snapshot(), "\n"); !strings.Contains(ev, "alias=RFC_1918 code=read_only") {
		t.Errorf("refus absent de l'audit :\n%s", ev)
	}
}

func TestInterfaceBlocks(t *testing.T) {
	hz := newHarness(t)
	pf := hz.setNetwork(t)
	tok := hz.token(t)
	var i enclaves.Interface
	tag := hz.read(t, "/interfaces/vtnet0", tok, &i)
	if i.Spec == nil || !i.Spec.Public || i.Spec.Private || !i.Spec.Bogon || len(i.Status.Warnings) != 1 || i.Status.Warnings[0].Code != enclaves.WarnPrivateSources {
		t.Fatalf("%q %+v", tag, i)
	}
	problemOf(t, hz.patch("/interfaces/vtnet0", `{"spec":{"block_private_networks":true}}`, tok, ""), 428, apiv0.CodePreconditionRequired)
	w := hz.patch("/interfaces/vtnet0", `{"spec":{"block_private_networks":true}}`, tok, tag)
	i = enclaves.Interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &i); err != nil || w.Code != 200 || !i.Spec.Private || !i.Spec.Public || !i.Spec.Bogon ||
		len(i.Status.Warnings) != 1 || i.Status.Warnings[0].Code != enclaves.WarnPublicAndPrivate || i.Status.Application.State != netapply.Applied {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if w.Header().Get("ETag") != hz.read(t, "/interfaces/vtnet0", tok, &i) {
		t.Error("étiquettes différentes")
	}
	problemOf(t, hz.patch("/interfaces/vtnet0", `{"spec":{"block_private_networks":false}}`, tok, tag), 412, apiv0.CodePreconditionFailed)
	problemOf(t, hz.patch("/interfaces/epair0b", `{"spec":{"block_private_networks":true}}`, tok, "*"), 403, apiv0.CodeReadOnly)
	problemOf(t, hz.patch("/interfaces/vtnet9", `{"spec":{"block_private_networks":true}}`, tok, "*"), 404, apiv0.CodeNotFound)
	for _, body := range []string{`{}`, `{"spec":{}}`, `{"spec":{"block_private_networks":null}}`, `{"spec":{"block_private_networks":"true"}}`, `{"spec":{"block_private_networks":1}}`} {
		problemOf(t, hz.patch("/interfaces/vtnet0", body, tok, "*"), 400, apiv0.CodeInvalidField)
	}
	problemOf(t, hz.patch("/interfaces/vtnet0", `{"spec":{"block_lan":true}}`, tok, "*"), 400, apiv0.CodeInvalidBody)
	// mgmt : hors de cloison-pfd.
	w = hz.patch("/interfaces/vtnet1", `{"spec":{"block_bogon_networks":false}}`, tok, "*")
	i = enclaves.Interface{}
	if _ = json.Unmarshal(w.Body.Bytes(), &i); w.Code != 200 || i.Spec.Bogon || i.Status.Application.State != netapply.Periodic {
		t.Errorf("mgmt : %d %s", w.Code, w.Body)
	}
	hz.read(t, "/interfaces/epair0b", tok, &i)
	var list interfaceList
	hz.read(t, "/interfaces", tok, &list)
	if len(list.Items) != 4 || list.Items[0].Spec != nil || list.Items[1].Spec == nil {
		t.Errorf("liste : %+v", list.Items)
	}
	// Rien de publié : l'interface reste lisible, sans cases ; rien ne s'écrit.
	os.Remove(hz.srv.Network.Published)
	pf.set(nil)
	i = enclaves.Interface{}
	if hz.read(t, "/interfaces/vtnet0", tok, &i) != "" || i.Spec != nil {
		t.Errorf("sans publication : %+v", i)
	}
	problemOf(t, hz.patch("/interfaces/vtnet0", `{"spec":{"block_private_networks":false}}`, tok, "*"), 503, apiv0.CodeConfigUnavailable)
	// Fichier corrompu en plus : les alias ne sont plus connus.
	if err := os.WriteFile(hz.srv.Network.Path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	problemOf(t, hz.do("GET", apiv0.Base+bogon, "", tok), 503, apiv0.CodeConfigUnavailable)
	problemOf(t, hz.do("GET", apiv0.Base+"/enclaves/0/aliases", "", tok), 503, apiv0.CodeConfigUnavailable)
	problemOf(t, hz.patch(bogon, `{"reset":true}`, tok, "*"), 503, apiv0.CodeConfigUnavailable)
}

// Même étiquette, écritures simultanées : une seule passe.
func TestConcurrentPatch(t *testing.T) {
	hz := newHarness(t)
	hz.setNetwork(t)
	tok := hz.token(t)
	var a alias
	tag := hz.read(t, bogon, tok, &a)
	var wg sync.WaitGroup
	codes := make([]int, 20)
	for n := range codes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes[n] = hz.patch(bogon, `{"spec":{"members":["10.`+strconv.Itoa(n)+`.0.0/16"]}}`, tok, tag).Code
		}()
	}
	wg.Wait()
	won := 0
	for _, c := range codes {
		if c == 200 {
			won++
		} else if c != 412 {
			t.Errorf("code %d", c)
		}
	}
	if won != 1 {
		t.Errorf("%d écritures acceptées", won)
	}
}

func TestNetworkSession(t *testing.T) {
	hz := newHarness(t)
	hz.setNetwork(t)
	c := sessionCookie(hz.do("POST", "/api/v0/session", webLogin("alice", "bonne", "123456"), ""))
	for _, path := range []string{bogon, "/interfaces/vtnet0"} {
		problemOf(t, hz.do("PATCH", apiv0.Base+path, `{"reset":true}`, ""), 401, apiv0.CodeUnauthenticated)
		problemOf(t, hz.do("PATCH", apiv0.Base+path, `{"reset":true}`, strings.Repeat("A", 43)), 401, apiv0.CodeInvalidToken)
		problemOf(t, hz.doWeb("PATCH", apiv0.Base+path, `{"reset":true}`, c, ""), 403, apiv0.CodeCSRFFailed)
		problemOf(t, hz.doWeb("PATCH", apiv0.Base+path, `{"reset":true}`, c, strings.Repeat("A", 43)), 403, apiv0.CodeCSRFFailed)
	}
	problemOf(t, hz.do("GET", apiv0.Base+bogon, "", ""), 401, apiv0.CodeUnauthenticated)
	if _, err := os.Stat(hz.srv.Network.Path); err == nil {
		t.Error("configuration écrite sans droit")
	}
}

func TestRules(t *testing.T) {
	hz := newHarness(t)
	hz.setNetwork(t)
	tok := hz.token(t)
	var all, edge, sys automaticResponse
	hz.read(t, "/enclaves/automatic", tok, &all)
	hz.read(t, "/enclaves/edge/automatic", tok, &edge)
	hz.read(t, "/enclaves/system/automatic", tok, &sys)
	if len(all.Rules) != 3 || len(edge.Rules) != 2 || sys.Rules == nil || len(sys.Rules) != 0 {
		t.Fatalf("%+v %+v %+v", all.Rules, edge.Rules, sys.Rules)
	}
	want := automaticRule{Enclave: enclaves.EnclaveRef{ID: 2, Name: "edge"}, Order: 2, Section: "filter", Origin: "interface", Reason: "classe",
		Interface: "vtnet0", Text: "block drop in on vtnet0", ReadOnly: true}
	if edge.Rules[1] != want || all.Rules[2] != want {
		t.Errorf("%+v", edge.Rules[1])
	}
	if err := os.WriteFile(hz.srv.Network.Published, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	problemOf(t, hz.do("GET", "/api/v0/enclaves/automatic", "", tok), 503, apiv0.CodeEnclavesUnavailable)
	problemOf(t, hz.do("GET", "/api/v0/enclaves/edge/automatic", "", tok), 503, apiv0.CodeEnclavesUnavailable)
}
