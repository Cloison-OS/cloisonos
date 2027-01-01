// SPDX-License-Identifier: BSD-2-Clause

package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"testing"

	"github.com/Cloison-OS/cloisonos/internal/apiv0"
	"github.com/Cloison-OS/cloisonos/internal/enclaves"
	"github.com/Cloison-OS/cloisonos/internal/enclavestate"
	"github.com/Cloison-OS/cloisonos/internal/netclass"
)

const (
	uuidWAN, uuidLAN1, uuidLAN2 = "019b7000-0000-7000-8000-00000000000a", "019b7000-0000-7000-8000-00000000000b", "019b7000-0000-7000-8000-00000000000c"
	uuidLyon, uuidParis         = "019b7000-0000-7000-8000-0000000000a1", "019b7000-0000-7000-8000-0000000000a2"
	perims                      = "/enclaves/edge/perimeters"
)

// publishPerimeters publie edge avec un WAN, deux réseaux locaux de même plage et deux tunnels,
// puis ce que l'outil root dit des Perimeters.
func (hz *harness) publishPerimeters(t *testing.T, seen ...enclavestate.Perimeter) {
	t.Helper()
	in := func(gw string, addrs ...string) *enclavestate.Addressing {
		return &enclavestate.Addressing{State: "applied", InForce: netclass.Addressing{
			IPv4: netclass.IPv4{Addresses: addrs, Gateway: gw}, IPv6: netclass.IPv6{Addresses: []string{}}}}
	}
	n := &enclavestate.Network{Version: enclavestate.Version, Applied: netclass.Config{Version: 1},
		Interfaces: []enclavestate.NetworkInterface{
			{UUID: uuidWAN, Name: "vtnet0", Enclave: 2, Addressing: in("192.0.2.254", "192.0.2.1/24")},
			{UUID: uuidLAN1, Name: "vtnet2", Enclave: 2, FIB: 2, Addressing: in("", "172.16.50.1/24"), Addresses: []netip.Prefix{netip.MustParsePrefix("172.16.50.1/24")}},
			{UUID: uuidLAN2, Name: "vtnet3", Enclave: 2, FIB: 3, Addressing: in("", "172.16.50.1/24")}},
		Tunnels:    []netclass.Tunnel{{Enclave: 2, ID: 1, UUID: uuidLyon, Name: "lyon", Interface: "ipsec1"}, {Enclave: 2, ID: 7, UUID: uuidParis, Name: "paris", Interface: "ipsec7"}},
		Rules:      []enclavestate.Rule{{Enclave: 2, Section: "filter", Origin: "perimeters", Reason: "garde", Interface: "ipsec", Text: "block"}, {Enclave: 2, Section: "filter", Origin: "base", Reason: "x", Text: "block"}},
		Perimeters: append([]enclavestate.Perimeter{{Enclave: 2, UUID: "019b7000-0000-7000-8000-0000000000d0", State: "applied", Refused: 5}}, seen...)}
	if err := enclavestate.WriteNetwork(hz.srv.Network.Published, n); err != nil {
		t.Fatal(err)
	}
}

func specJSON(tunnel, remote, iface, local, binat string) string {
	return fmt.Sprintf(`{"bindings":[{"tunnel":%q,"remote_prefixes":[%q]}],"exposures":[{"interface":%q,"local":%q,"binat":%q}],`+
		`"policies":[{"from":"remote","to":"exposures","services":[{"protocol":"tcp","ports":["443"]}]}]}`, tunnel, remote, iface, local, binat)
}

func TestPerimeterLife(t *testing.T) {
	hz := newHarness(t)
	hz.setNetwork(t)
	tok, ctx := hz.token(t), t.Context()
	var p perimeter
	var l perimeterList
	get := func(path string) string { t.Helper(); p = perimeter{}; return hz.read(t, path, tok, &p) }
	decode := func(code int, method, path, body, tag string) string {
		t.Helper()
		w := hz.write(method, path, body, tok, tag, ctx)
		p = perimeter{}
		if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil || w.Code != code {
			t.Fatalf("%s %s : %d %s", method, path, w.Code, w.Body)
		}
		if loc := w.Header().Get("Location"); (code == http.StatusCreated) != (loc == apiv0.Base+perims+"/"+p.UUID) {
			t.Errorf("Location %q", loc)
		}
		return w.Header().Get("ETag")
	}
	hz.publishPerimeters(t)
	if tag := get(perims + "/0"); tag != "" || p.Name != "default" || !p.Status.ReadOnly || p.Status.Refused != 5 || p.Meta != nil || len(p.Spec.Bindings) != 0 {
		t.Errorf("default : %q %+v", tag, p)
	}
	for _, e := range []string{"system", "mgmt"} {
		if hz.read(t, "/enclaves/"+e+"/perimeters", tok, &l); len(l.Items) != 1 || !l.Items[0].Status.ReadOnly {
			t.Errorf("%s : %+v", e, l)
		}
		problemOf(t, hz.write("POST", "/enclaves/"+e+"/perimeters", `{"name":"x","spec":`+specJSON("lyon", "10.1.0.0/16", "vtnet2", "172.16.50.0/24", "")+`}`, tok, "", ctx), 403, apiv0.CodeReadOnly)
	}
	for _, m := range []string{"PUT", "PATCH", "DELETE"} {
		body := map[string]string{"PUT": `{"name":"default","spec":` + specJSON("lyon", "10.1.0.0/16", "vtnet2", "172.16.50.0/24", "") + `}`, "PATCH": `{"name":"x"}`}[m]
		for _, d := range []string{"/default", "/0", "/019b7000-0000-7000-8000-0000000000d0"} {
			problemOf(t, hz.write(m, perims+d, body, tok, "*", ctx), 403, apiv0.CodeReadOnly)
		}
		problemOf(t, hz.write(m, perims+"/absent", body, tok, "*", ctx), 404, apiv0.CodeNotFound)
	}

	body := `{"name":"agences","spec":` + specJSON("lyon", "10.1.0.0/16", "vtnet2", "172.16.50.0/24", "10.184.1.0/24") + `}`
	decode(200, "POST", perims+"?dry_run=true", body, "")
	if p.Status.Application != nil {
		t.Error("essai : état d'application")
	}
	if hz.read(t, perims, tok, &l); len(l.Items) != 1 {
		t.Error("essai écrit")
	}
	tag := decode(201, "POST", perims, body, "")
	if p.ID != 1 || p.Meta.Version != 1 || p.Status.Application.State != "pending" || p.Spec.Bindings[0].Tunnel != "lyon" || p.Spec.Bindings[0].Mode != "shared" || p.Spec.Exposures[0].Interface != "vtnet2" {
		t.Errorf("créé : %+v", p)
	}
	uuid := p.UUID
	if get(perims+"/agences") != tag || get(perims+"/1") != tag || get(perims+"/"+strings.ToUpper(uuid)) != tag {
		t.Error("désignations")
	}
	// Enregistré par UUID : un renommage n'y change rien.
	pol, err := netclass.Load(hz.srv.Network.Path)
	if err != nil {
		t.Fatal(err)
	}
	c := pol.Config()
	if q := c.Perimeters[0]; q.Bindings[0].Tunnel != uuidLyon || q.Exposures[0].Interface != uuidLAN1 || q.Bindings[0].Mode != "" {
		t.Errorf("enregistré : %+v", q)
	}
	var i enclaves.Interface
	if hz.read(t, "/interfaces/vtnet2", tok, &i); strings.Join(i.Status.Perimeters, ",") != "agences" {
		t.Errorf("interface : %v", i.Status.Perimeters)
	}

	// Identifiant choisi, tunnel par identifiant, interface par UUID.
	decode(201, "POST", perims, `{"name":"autre","id":9,"spec":`+specJSON("7", "10.2.0.0/16", uuidLAN2, "172.16.50.0/24", "10.184.2.0/24")+`}`, "")
	if p.ID != 9 || p.Spec.Bindings[0].Tunnel != "paris" || p.Spec.Exposures[0].Interface != "vtnet3" {
		t.Errorf("%+v", p)
	}
	problemOf(t, hz.write("PATCH", perims+"/1", `{"name":"x"}`, tok, "", ctx), 428, apiv0.CodePreconditionRequired)
	problemOf(t, hz.write("PATCH", perims+"/1", `{"name":"x"}`, tok, `"00"`, ctx), 412, apiv0.CodePreconditionFailed)
	problemOf(t, hz.write("PATCH", perims+"/1", `{"spec":{}}`, tok, tag, ctx), 400, apiv0.CodeInvalidField)
	problemOf(t, hz.write("PATCH", perims+"/1", `{"name":"autre"}`, tok, tag, ctx), 409, apiv0.CodeAlreadyExists)
	if same := decode(200, "PUT", perims+"/1", body, tag); same != tag || p.Meta.Version != 1 {
		t.Error("corps identique : version changée")
	}
	tag2 := decode(200, "PATCH", perims+"/1", `{"spec":{"description":"Lyon","policies":[]}}`, tag)
	if tag2 == tag || p.Meta.Version != 2 || p.Spec.Description != "Lyon" || len(p.Spec.Policies) != 0 || p.Spec.Exposures[0].Binat == "" {
		t.Errorf("modifié : %+v", p)
	}
	problemOf(t, hz.write("PUT", perims+"/1", body, tok, tag, ctx), 412, apiv0.CodePreconditionFailed)
	tag = decode(200, "PUT", perims+"/1", body, tag2)
	if p.Spec.Description != "" || len(p.Spec.Policies) != 1 || p.Meta.Version != 3 {
		t.Errorf("remplacé : %+v", p)
	}

	// Ce que dit l'outil root vaut pour la version qu'il a traitée.
	hz.publishPerimeters(t, enclavestate.Perimeter{Enclave: 2, ID: 1, UUID: uuid, Version: 2, State: "applied", Refused: 38, Connections: 4})
	if get(perims + "/1"); p.Status.Application.State != "pending" || p.Status.Refused != 38 {
		t.Errorf("%+v", p.Status)
	}
	hz.publishPerimeters(t, enclavestate.Perimeter{Enclave: 2, ID: 1, UUID: uuid, Version: 3, State: "failed", Detail: "route", Connections: 4})
	if get(perims + "/1"); p.Status.Application.State != "failed" || p.Status.Application.Detail != "route" {
		t.Errorf("%+v", p.Status)
	}
	var auto perimeterAutomatic
	hz.read(t, perims+"/1/automatic", tok, &auto)
	if len(auto.Rules) != 5 || auto.Rules[1].Origin != "perimeters" || len(auto.Routes) != 2 || auto.Routes[0].FIB != 2 {
		t.Errorf("automatiques : %+v", auto)
	}
	if hz.read(t, perims+"/default/automatic", tok, &auto); len(auto.Rules) != 1 {
		t.Errorf("automatiques de default : %+v", auto)
	}

	// Un adressage ne fait pas sortir un Perimeter de l'interface.
	for _, b := range []string{`{"ipv4":{"addresses":["172.16.51.1/24"]}}`, `{"ipv4":{"addresses":[]}}`, `{"ipv4":{"addresses":[],"dhcp":true}}`} {
		if q := problemOf(t, hz.patch("/interfaces/vtnet2", `{"spec":`+b+`}`, tok, "*"), 409, apiv0.CodeConflict); !strings.Contains(q.Errors[0].Detail, "agences") {
			t.Errorf("%s : %+v", b, q)
		}
	}
	iface(t, hz.patch("/interfaces/vtnet2", `{"spec":{"ipv4":{"addresses":["172.16.50.1/24","172.16.50.9/24"]}}}`, tok, "*"))

	// Suppression.
	w := hz.write("DELETE", perims+"/1?dry_run=true", "", tok, tag, ctx)
	if w.Code != 200 || w.Body.String() != `{"bindings":["lyon"],"interfaces":["vtnet2"],"connections":4}`+"\n" {
		t.Errorf("essai : %d %s", w.Code, w.Body)
	}
	problemOf(t, hz.write("DELETE", perims+"/1", "", tok, "", ctx), 428, apiv0.CodePreconditionRequired)
	if w := hz.write("DELETE", perims+"/1", "", tok, tag, ctx); w.Code != 204 || w.Body.Len() != 0 {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	problemOf(t, hz.write("DELETE", perims+"/1", "", tok, tag, ctx), 404, apiv0.CodeNotFound)
	if hz.read(t, perims+"?limit=1", tok, &l); len(l.Items) != 1 || l.NextCursor == "" {
		t.Errorf("page : %+v", l)
	}
	if hz.read(t, perims+"?cursor="+l.NextCursor, tok, &l); len(l.Items) != 1 || l.Items[0].Name != "autre" {
		t.Errorf("page : %+v", l)
	}
	ev := strings.Join(hz.audit.Snapshot(), "\n")
	for _, want := range []string{
		`event=network.perimeter.changed user=alice origin=192.0.2.50 enclave=edge action=create name=agences id=1 version=1 bindings=lyon:10.1.0.0/16 exposures=`,
		`event=network.perimeter.changed user=alice origin=192.0.2.50 enclave=edge perimeter=1 action=delete name=agences`,
		`event=network.perimeter.refused user=alice origin=192.0.2.50 enclave=edge perimeter=1 action=update code=already_exists`,
	} {
		if !strings.Contains(ev, want) {
			t.Errorf("audit sans %q :\n%s", want, ev)
		}
	}
}

// Chaque nature de refus, à son rang ; la valeur reçue n'est jamais rendue.
func TestPerimeterRefused(t *testing.T) {
	hz := newHarness(t)
	hz.setNetwork(t)
	tok, ctx := hz.token(t), t.Context()
	good := specJSON("lyon", "10.1.0.0/16", "vtnet2", "172.16.50.0/24", "")
	// Aucun tunnel : aucun Perimeter possible.
	problemOf(t, hz.write("POST", perims, `{"name":"a","spec":`+good+`}`, tok, "", ctx), 400, apiv0.CodeInvalidField)
	hz.publishPerimeters(t)
	if w := hz.write("POST", perims, `{"name":"un","spec":`+good+`}`, tok, "", ctx); w.Code != 201 {
		t.Fatal(w.Body)
	}
	named := func(name, spec string) string { return `{"name":"` + name + `","spec":` + spec + `}` }
	for _, c := range []struct {
		body   string
		status int
		code   string
		at     string
	}{
		{named("un", good), 409, apiv0.CodeAlreadyExists, "#/name"}, {named("default", good), 409, apiv0.CodeAlreadyExists, "#/name"},
		{named("automatic", good), 400, apiv0.CodeReservedName, "#/name"}, {named("Lyon", good), 400, apiv0.CodeInvalidField, "#/name"},
		{`{"name":"b","id":1,"spec":` + good + `}`, 409, apiv0.CodeAlreadyExists, "#/id"}, {`{"name":"b","id":0,"spec":` + good + `}`, 400, apiv0.CodeInvalidField, "#/id"},
		{`{"name":"b","id":65536,"spec":` + good + `}`, 400, apiv0.CodeInvalidField, "#/id"}, {`{"name":"b"}`, 400, apiv0.CodeInvalidField, "#/spec"},
		{named("b", specJSON("rome", "10.2.0.0/16", "vtnet2", "172.16.50.0/24", "")), 400, apiv0.CodeInvalidField, "#/spec/bindings/0/tunnel"},
		{named("b", specJSON("paris", "10.2.0.1/16", "vtnet2", "172.16.50.0/24", "")), 400, apiv0.CodeInvalidField, "#/spec/bindings/0/remote_prefixes/0"},
		{named("b", specJSON("paris", "0.0.0.0/0", "vtnet2", "172.16.50.0/24", "")), 400, apiv0.CodeInvalidField, "#/spec/bindings/0/remote_prefixes/0"},
		{named("b", specJSON("paris", "10.2.0.0/16", "epair0b", "172.16.50.0/24", "")), 400, apiv0.CodeInvalidField, "#/spec/exposures/0/interface"},
		{named("b", specJSON("paris", "10.2.0.0/16", "vtnet1", "10.0.3.0/24", "")), 400, apiv0.CodeInvalidField, "#/spec/exposures/0/interface"},
		{named("b", specJSON("paris", "10.2.0.0/16", "3", "172.16.50.0/24", "")), 400, apiv0.CodeInvalidField, "#/spec/exposures/0/interface"},
		{named("b", specJSON("paris", "10.2.0.0/16", "vtnet0", "192.0.2.0/24", "")), 409, apiv0.CodeConflict, "#/spec/exposures/0/interface"},
		{named("b", specJSON("paris", "10.1.2.0/24", "vtnet2", "172.16.50.0/24", "")), 409, apiv0.CodeConflict, "#/spec/bindings/0/remote_prefixes/0"},
		{named("b", specJSON("paris", "10.1.0.0/16", "vtnet3", "172.16.50.0/24", "")), 409, apiv0.CodeConflict, "#/spec/exposures/0"},
		{named("b", strings.Replace(good, `["443"]`, `[]`, 1)), 400, apiv0.CodeInvalidField, "#/spec/policies/0/services/0/ports"},
		{named("b", strings.Replace(good, `"443"`, `"443 } quick"`, 1)), 400, apiv0.CodeInvalidField, "#/spec/policies/0/services/0/ports/0"},
		{named("b", strings.Replace(good, `"to":"exposures"`, `"to":"remote"`, 1)), 400, apiv0.CodeInvalidField, "#/spec/policies/0/to"},
		{named("b", strings.Replace(good, `"tcp"`, `"esp"`, 1)), 400, apiv0.CodeInvalidField, "#/spec/policies/0/services/0/protocol"},
		{named("b", strings.Replace(good, `"tunnel"`, `"fib":3,"tunnel"`, 1)), 400, apiv0.CodeInvalidBody, ""},
		{named("b", strings.Replace(good, `"bindings":[`, `"bindings":null,"x":[`, 1)), 400, "", ""},
		{named("b", `{"description":"a\nb",`+good[1:]), 400, apiv0.CodeInvalidField, "#/spec/description"},
	} {
		w := hz.write("POST", perims, c.body, tok, "", ctx)
		if c.code == "" {
			if w.Code != c.status {
				t.Errorf("%s : %d", c.body, w.Code)
			}
			continue
		}
		p := problemOf(t, w, c.status, c.code)
		if c.at != "" && (len(p.Errors) == 0 || p.Errors[0].Pointer != c.at) {
			t.Errorf("%s : %+v", c.body, p.Errors)
		}
	}
	for n := 2; n <= netclass.MaxPerimeters; n++ {
		if w := hz.write("POST", perims, named(fmt.Sprint("p", n), specJSON("paris", fmt.Sprintf("10.%d.0.0/16", n), "vtnet2", "172.16.50.0/24", "")), tok, "", ctx); w.Code != 201 {
			t.Fatalf("%d : %s", n, w.Body)
		}
	}
	problemOf(t, hz.write("POST", perims, named("trop", specJSON("paris", "10.99.0.0/16", "vtnet2", "172.16.50.0/24", "")), tok, "", ctx), 409, apiv0.CodeLimitExceeded)
}
