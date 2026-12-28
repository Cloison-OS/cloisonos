// SPDX-License-Identifier: BSD-2-Clause

package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/apiv0"
	"github.com/Cloison-OS/cloisonos/internal/authd"
	"github.com/Cloison-OS/cloisonos/internal/schema"
)

// blobBody : corps d'une seule longue chaîne (tailles).
type blobBody struct {
	Name string `json:"name"`
}

func (blobBody) Schema() schema.Object {
	return schema.Object{Name: "Blob", Fields: map[string]schema.Field{"name": {Binary: true, MaxLength: MaxRequestBody}}}
}

// post envoie un corps à POST /session et rend l'erreur RFC 9457 et la réponse.
func (hz *harness) post(body, ctype string) (*httptest.ResponseRecorder, apiv0.Problem) {
	r := httptest.NewRequest("POST", "/api/v0/session", strings.NewReader(body))
	r.RemoteAddr = "192.0.2.50:41000"
	if ctype != "" {
		r.Header.Set("Content-Type", ctype)
	}
	w := httptest.NewRecorder()
	hz.h.ServeHTTP(w, r)
	var p apiv0.Problem
	_ = json.Unmarshal(w.Body.Bytes(), &p)
	return w, p
}

// Corpus d'attaques à travers toute l'API (ADR-0041) : code stable, champ fautif,
// audit des refus de structure avec leur cause, aucune valeur renvoyée ni
// journalisée ; ni cloison-authd, ni le compteur d'échecs, ni le délai plancher ne
// sont atteints. Le détail des règles est vérifié dans les paquets ijson et schema.
func TestStrictBodies(t *testing.T) {
	const rest = `"password":"SECRETattmq","code":"123456"`
	big := strings.Repeat("a", 200)
	for _, c := range []struct{ name, body, code, pointer, cause string }{
		{"clé en double", `{"user":"alice","password":"bonne",` + rest + `}`, apiv0.CodeInvalidBody, "#/password", "duplicate_key"},
		{"octet nul", `{"user":"ali\u0000ce",` + rest + `}`, apiv0.CodeInvalidBody, "#/user", "nul_byte"},
		{"profondeur", `{"user":` + strings.Repeat("[", 1500) + strings.Repeat("]", 1500) + `,` + rest + `}`, apiv0.CodeInvalidBody,
			"#/user" + strings.Repeat("/0", 15), "too_deep"},
		{"champ inconnu", `{"user":"alice",` + rest + `,"admin":true}`, apiv0.CodeInvalidBody, "#/admin", "unknown_field"},
		{"prototype", `{"user":"alice",` + rest + `,"__proto__":{"admin":true}}`, apiv0.CodeInvalidBody, "#/__proto__", "prototype_key"},
		{"autre casse", `{"User":"alice",` + rest + `}`, apiv0.CodeInvalidBody, "#/User", "invalid_key"},
		{"clé longue, jamais rendue", `{"` + big + `":1,` + rest + `}`, apiv0.CodeInvalidBody, "", "invalid_key"},
		{"1 001 éléments", `{"user":[` + strings.Repeat("0,", 1000) + `0],` + rest + `}`, apiv0.CodeInvalidBody, "#/user", "too_many_items"},
		{"UTF-8 invalide", "{\"user\":\"ali\xffce\"," + rest + `}`, apiv0.CodeInvalidBody, "#/user", ""},
		{"BOM", "\xef\xbb\xbf{\"user\":\"alice\"," + rest + `}`, apiv0.CodeInvalidBody, "", ""},
		{"commentaire", `{/**/"user":"alice",` + rest + `}`, apiv0.CodeInvalidBody, "", ""},
		{"entier non sûr", `{"user":9007199254740993,` + rest + `}`, apiv0.CodeInvalidBody, "#/user", ""},
		{"null", `{"user":null,` + rest + `}`, apiv0.CodeInvalidField, "#/user", ""},
		{"type", `{"user":1,` + rest + `}`, apiv0.CodeInvalidField, "#/user", ""},
		{"objet NoSQL", `{"user":{"$gt":""},` + rest + `}`, apiv0.CodeInvalidBody, "#/user/%24gt", "invalid_key"},
		{"SQL", `{"user":"alice' OR 1=1 --",` + rest + `}`, apiv0.CodeInvalidField, "#/user", ""},
		{"XSS", `{"user":"<script>alert(1)</script>",` + rest + `}`, apiv0.CodeInvalidField, "#/user", ""},
		{"énumération, casse", `{"user":"alice",` + rest + `,"transport":"Cookie"}`, apiv0.CodeInvalidField, "#/transport", ""},
		{"champ absent", `{"user":"alice","password":"SECRETattmq"}`, apiv0.CodeInvalidField, "#/code", ""},
		{"compte de 33 octets", `{"user":"` + big[:33] + `",` + rest + `}`, apiv0.CodeInvalidField, "#/user", ""},
		{"phrase de 257 octets", `{"user":"alice","password":"` + big + big[:57] + `","code":"1"}`, apiv0.CodeInvalidField, "#/password", ""},
		{"phrase de 129 caractères, 258 octets", `{"user":"alice","password":"` + strings.Repeat("é", 129) + `","code":"1"}`,
			apiv0.CodeInvalidField, "#/password", ""},
		{"saut de ligne dans la phrase", `{"user":"alice","password":"SECRETattmq\n","code":"1"}`, apiv0.CodeInvalidField, "#/password", ""},
		{"code de 65 octets", `{"user":"alice","password":"SECRETattmq","code":"` + big[:65] + `"}`, apiv0.CodeInvalidField, "#/code", ""},
	} {
		hz := newHarness(t)
		w, p := hz.post(c.body, "application/json")
		problemOf(t, w, http.StatusBadRequest, c.code)
		got := ""
		if len(p.Errors) > 0 {
			got = p.Errors[0].Pointer
		}
		if p.Code != c.code || got != c.pointer || len(p.Errors) > 1 {
			t.Errorf("%s : %s %+v", c.name, p.Code, p.Errors)
		}
		events := strings.Join(hz.audit.Snapshot(), "\n")
		want := ""
		if c.cause != "" {
			want = "event=request.refused cause=" + c.cause + ` route="POST /session" origin=192.0.2.50`
		}
		if events != want {
			t.Errorf("%s : audit %q, attendu %q", c.name, events, want)
		}
		for _, secret := range []string{"attmq", "alice", big[:64], "script", "OR 1"} {
			if strings.Contains(w.Body.String()+events, secret) {
				t.Errorf("%s : valeur reçue rendue ou journalisée : %s %s", c.name, w.Body, events)
			}
		}
		if hz.auth.calls != 0 || len(hz.slept) != 0 {
			t.Errorf("%s : cloison-authd %d, délai %v", c.name, hz.auth.calls, hz.slept)
		}
	}
}

// Un corps mal formé n'entre jamais au compteur d'échecs ; un corps bien formé aux
// identifiants faux garde le 401 indistinct et le délai plancher. Le verdict de la
// validation ne dépend que de la forme : il est le même pour un compte qui existe et
// pour un compte inconnu, limite atteinte ou non.
func TestMalformedNotCounted(t *testing.T) {
	hz := newHarness(t)
	bad := []string{`{"user":"alice","user":"alice"}`, `{"user":"alice"}`, `{"user":"alice","password":"\n","code":"1"}`, `{`}
	for range 10 {
		for _, b := range bad {
			if w, _ := hz.post(b, "application/json"); w.Code != http.StatusBadRequest {
				t.Fatalf("%s : %d", b, w.Code)
			}
		}
	}
	for i := range 10 {
		w, _ := hz.post(login("alice", "fausse", "000000"), "application/json")
		if w.Code != http.StatusUnauthorized || len(hz.slept) != i+1 {
			t.Fatalf("essai %d : %d, %d délais", i+1, w.Code, len(hz.slept))
		}
	}
	if w, _ := hz.post(login("alice", "fausse", "000000"), "application/json"); w.Code != http.StatusTooManyRequests {
		t.Fatalf("limite : %d", w.Code)
	}
	// Limite atteinte : un corps mal formé garde la même réponse.
	for _, b := range bad {
		if w, _ := hz.post(b, "application/json"); w.Code != http.StatusBadRequest {
			t.Errorf("%s, limite atteinte : %d", b, w.Code)
		}
	}
	// Compte existant ou inconnu, même longueur : même réponse à l'octet près.
	for _, f := range []string{`{"user":"%"}`, `{"user":"%","password":"x","code":"1","admin":1}`, `{"user":"%","password":"","code":"1"}`,
		`{"user":"%","password":"x","code":"-"}`, `{"user":"%","user":"%"}`} {
		a, _ := hz.post(strings.ReplaceAll(f, "%", "alice"), "application/json")
		b, _ := hz.post(strings.ReplaceAll(f, "%", "elica"), "application/json")
		if a.Code != b.Code || a.Body.String() != b.Body.String() {
			t.Errorf("%s : %d %s / %d %s", f, a.Code, a.Body, b.Code, b.Body)
		}
	}
}

// Tout ce que le schéma de POST /session admet passe entier par le protocole de
// cloison-authd : mêmes bornes en octets, mêmes caractères. Rien n'est tronqué.
func TestSessionFitsAuthd(t *testing.T) {
	b := newBodyReader(route{request: loginRequest{}, maxBody: MaxSessionBody})
	read := func(user, pass, code string) (*loginRequest, *problem) {
		r := httptest.NewRequest("POST", "/", strings.NewReader(login(user, pass, code)))
		r.Header.Set("Content-Type", "application/json")
		v, p := b.read(httptest.NewRecorder(), r)
		if p != nil {
			return nil, p
		}
		return v.(*loginRequest), nil
	}
	a := strings.Repeat
	for _, c := range [][3]string{{a("a", 32), a("p", 256), a("1", 64)}, {"a", a("é", 128), "1"}, {"a.b_c-D", a("😀", 64), "bcde fghj knpr stuv"},
		{"a", "\u0085 \"\\<>&", "1"}} {
		v, p := read(c[0], c[1], c[2])
		if p != nil || v.User != c[0] || v.Password != c[1] || v.Code != c[2] {
			t.Fatalf("%q : %+v %+v", c, v, p)
		}
		if _, err := authd.Encode(v.User, v.Password, v.Code, "192.0.2.1"); err != nil {
			t.Errorf("%q admis par le schéma, refusé par le protocole", c)
		}
	}
	// Ce que le protocole refuse, le schéma le refuse aussi.
	for i := range 0x80 {
		s := "a" + string(rune(i))
		if _, err := authd.Encode("a", s, "1", ""); err != nil {
			if _, p := read("a", s, "1"); p == nil {
				t.Errorf("octet %#x : admis par le schéma seulement", i)
			}
		}
	}
	for _, c := range [][3]string{{a("a", 33), "p", "1"}, {"a", a("p", 257), "1"}, {"a", a("é", 128) + "p", "1"}, {"a", "p", a("1", 65)}} {
		if _, p := read(c[0], c[1], c[2]); p == nil || p.code != apiv0.CodeInvalidField {
			t.Errorf("%d, %d, %d octets : %+v", len(c[0]), len(c[1]), len(c[2]), p)
		}
	}
}

func TestContentType(t *testing.T) {
	hz := newHarness(t)
	for ct, ok := range map[string]bool{"application/json": true, "application/json; charset=utf-8": true,
		`Application/JSON;charset="UTF-8"`: true, "application/json; charset=iso-8859-1": false,
		"application/json; charset=utf-16": false, "application/json; att=1": false,
		"application/json; charset=utf-8; att=1": false, "application/json, text/plain": false,
		"application/jsonp": false, "text/json": false,
		"application/problem+json": false, "": false} {
		w, p := hz.post(`{}`, ct)
		if ok != (w.Code == http.StatusBadRequest) || !ok && p.Code != apiv0.CodeUnsupportedMediaType {
			t.Errorf("%q : %d %s", ct, w.Code, p.Code)
		}
	}
	r := httptest.NewRequest("POST", "/api/v0/session", strings.NewReader(`{}`))
	r.Header["Content-Type"] = []string{"application/json", "application/json"}
	w := httptest.NewRecorder()
	hz.h.ServeHTTP(w, r)
	problemOf(t, w, http.StatusUnsupportedMediaType, apiv0.CodeUnsupportedMediaType)
}

// probeBody : corps d'une route d'essai, avec tout ce qu'un schéma sait déclarer.
type probeBody struct {
	Name string    `json:"name"`
	At   time.Time `json:"at,omitzero"`
	Tags []string  `json:"tags"`
	Port uint16    `json:"port"`
}

func (probeBody) Schema() schema.Object {
	return schema.Object{Name: "Probe", Fields: map[string]schema.Field{"name": {Pattern: `^[a-z]*$`},
		"at": {}, "tags": {Optional: true, MaxItems: 5000}, "port": {Optional: true, Min: schema.Int(1)}}}
}

// Une route de session reçoit la valeur validée et jamais le corps ; elle n'analyse
// rien sans session ; l'audit nomme le compte. Opération groupée : le tableau de la
// racine dépasse 1 000 éléments.
func TestReceive(t *testing.T) {
	hz := newHarness(t)
	var got *probeBody
	rt := route{method: "POST", path: "/probe", request: probeBody{}, maxBody: MaxObjectBody,
		session: func(_ *Server, w http.ResponseWriter, r *http.Request, a authed) {
			got = received[probeBody](r)
			if b, err := io.ReadAll(r.Body); len(b) != 0 || err != nil {
				t.Errorf("corps encore lisible : %q %v", b, err)
			}
			w.WriteHeader(http.StatusNoContent)
		}}
	_, p := hz.post(login("alice", "bonne", "123456"), "application/json")
	if p.Code != "" {
		t.Fatal(p)
	}
	w, _ := hz.post(login("alice", "bonne", "123456"), "application/json")
	var s loginResponse
	_ = json.Unmarshal(w.Body.Bytes(), &s)
	call := func(token, body string, limit int64) *httptest.ResponseRecorder {
		rt.maxBody = limit
		r := httptest.NewRequest("POST", "/probe", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		rt.handler(hz.srv)(w, r)
		return w
	}
	if w := call(s.Token, ` {"tags":["b","a"],"name":"\u0061b","at":"2026-12-28T10:00:00Z","port":443}`, MaxObjectBody); w.Code != 204 ||
		got == nil || got.Name != "ab" || got.Port != 443 || !slices.Equal(got.Tags, []string{"b", "a"}) || got.At.Year() != 2026 {
		t.Fatalf("%d %s %+v", w.Code, w.Body, got)
	}
	got = nil
	if w := call("faux", `{"a":1,"a":1}`, MaxObjectBody); w.Code != http.StatusUnauthorized {
		t.Errorf("sans session : %d", w.Code)
	}
	if w := call(s.Token, `{"name":"a","x":1}`, MaxObjectBody); w.Code != http.StatusBadRequest || got != nil {
		t.Errorf("champ inconnu : %d", w.Code)
	}
	if ev := hz.audit.Snapshot(); !strings.HasPrefix(ev[len(ev)-1], "event=request.refused cause=unknown_field") ||
		!strings.HasSuffix(ev[len(ev)-1], "user=alice") {
		t.Errorf("audit : %s", ev[len(ev)-1])
	}
	many := `{"name":"a","tags":["` + strings.Repeat(`a","`, 1000) + `a"]}`
	if w := call(s.Token, many, MaxObjectBody); w.Code != http.StatusBadRequest {
		t.Errorf("objet, 1 001 éléments : %d", w.Code)
	}
	if w := call(s.Token, many, MaxBulkBody); w.Code != 204 {
		t.Errorf("opération groupée, 1 001 éléments : %d %s", w.Code, w.Body)
	}
}

// Lecture par petits morceaux, longueur annoncée absente ou fausse ; lecture
// interrompue : refus, sans plantage.
func TestReadAll(t *testing.T) {
	want := bytes.Repeat([]byte("abc"), 20000)
	for _, announced := range []int64{-1, 0, 10, int64(len(want)), 1 << 20} {
		got, err := readAll(iotest.HalfReader(bytes.NewReader(want)), announced, 1<<20)
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("longueur annoncée %d : %d octets, %v", announced, len(got), err)
		}
	}
	r := httptest.NewRequest("POST", "/", io.MultiReader(strings.NewReader(`{"name":`), iotest.ErrReader(errors.New("coupé"))))
	r.Header.Set("Content-Type", "application/json")
	if _, p := newBodyReader(route{request: probeBody{}, maxBody: 100}).read(httptest.NewRecorder(), r); p == nil ||
		p.code != apiv0.CodeInvalidBody || p.cause != causeRead {
		t.Errorf("lecture interrompue : %+v", p)
	}
}

// Coût de toute la réception (analyse, schéma, décodage) sur 2 Mio.
func BenchmarkReceive(b *testing.B) {
	fill := func(prefix, unit, suffix string) string {
		return prefix + strings.Repeat(unit, (MaxBulkBody-len(prefix)-len(suffix))/len(unit)) + suffix
	}
	rd := newBodyReader(route{request: probeBody{}, maxBody: MaxBulkBody})
	for name, body := range map[string]string{
		"tableau de chaînes, admis en forme": fill(`{"name":"a","tags":["a"`, `,"a"`, `]}`),
		"tableau d'entiers, type refusé":     fill(`{"name":"a","tags":[0`, `,0`, `]}`),
		"chaîne échappée, trop longue":       fill(`{"name":"`, `\n`, `"}`),
		"champ inconnu en dernier":           fill(`{"name":"a","tags":["a"`, `,"a"`, `],"z":1}`),
	} {
		b.Run(name, func(b *testing.B) {
			b.SetBytes(int64(len(body)))
			b.ReportAllocs()
			for b.Loop() {
				r := httptest.NewRequest("POST", "/", strings.NewReader(body))
				r.Header.Set("Content-Type", "application/json")
				_, _ = rd.read(httptest.NewRecorder(), r)
			}
		})
	}
}
