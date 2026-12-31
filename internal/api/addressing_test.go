// SPDX-License-Identifier: BSD-2-Clause

package api

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/apiv0"
	"github.com/Cloison-OS/cloisonos/internal/enclaves"
	"github.com/Cloison-OS/cloisonos/internal/enclavestate"
	"github.com/Cloison-OS/cloisonos/internal/netclass"
)

// publishAddressing publie vtnet1 (mgmt, bail 10.0.3.15) avec l'adressage donné, et vtnet0
// (edge, statique).
func (hz *harness) publishAddressing(t *testing.T, mgmt enclavestate.Addressing) {
	t.Helper()
	edge := enclavestate.Addressing{State: "applied", InForce: netclass.Addressing{
		IPv4: netclass.IPv4{Addresses: []string{"8.8.4.4/24"}, Gateway: "8.8.4.1"}, IPv6: netclass.IPv6{Addresses: []string{}}}}
	if err := enclavestate.WriteNetwork(hz.srv.Network.Published, &enclavestate.Network{Version: enclavestate.Version,
		Applied: netclass.Config{Version: 1}, Interfaces: []enclavestate.NetworkInterface{
			{Name: "vtnet1", Enclave: 1, Addressing: &mgmt, Addresses: []netip.Prefix{netip.MustParsePrefix("10.0.3.15/24")}},
			{Name: "vtnet0", Enclave: 2, Addressing: &edge}, {Name: "vtnet2", Enclave: 2}}}); err != nil {
		t.Fatal(err)
	}
}

func (hz *harness) write(method, path, body, tok, tag string, ctx context.Context) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, apiv0.Base+path, strings.NewReader(body)).WithContext(ctx)
	r.RemoteAddr = "192.0.2.50:41000"
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer "+tok)
	if tag != "" {
		r.Header.Set("If-Match", tag)
	}
	w := httptest.NewRecorder()
	hz.h.ServeHTTP(w, r)
	return w
}

func iface(t *testing.T, w *httptest.ResponseRecorder) (i enclaves.Interface) {
	t.Helper()
	if err := json.Unmarshal(w.Body.Bytes(), &i); err != nil || w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	return i
}

func dhcp() netclass.Addressing {
	return netclass.Addressing{IPv4: netclass.IPv4{DHCP: true, Addresses: []string{}}, IPv6: netclass.IPv6{Addresses: []string{}}}
}

func TestInterfaceAddressing(t *testing.T) {
	hz := newHarness(t)
	hz.setNetwork(t)
	tok := hz.token(t)
	ctx := t.Context()
	// Rien de publié sur l'adressage : lisible sans lui, non modifiable.
	var i enclaves.Interface
	hz.read(t, "/interfaces/vtnet1", tok, &i)
	if i.Spec == nil || i.Spec.IPv4 != nil || i.Status.Addressing != nil {
		t.Errorf("%+v", i)
	}
	problemOf(t, hz.patch("/interfaces/vtnet1", `{"spec":{"ipv4":{"dhcp":true}}}`, tok, "*"), 503, apiv0.CodeConfigUnavailable)

	hz.publishAddressing(t, enclavestate.Addressing{State: "applied", InForce: dhcp()})
	tag := hz.read(t, "/interfaces/vtnet1", tok, &i)
	if !i.Spec.IPv4.DHCP || i.Spec.IPv4.Addresses == nil || i.Status.Addressing.State != "applied" {
		t.Fatalf("%+v %+v", i.Spec.IPv4, i.Status.Addressing)
	}
	for body, at := range map[string]string{
		`{"ipv4":{"addresses":["10.0.3.77"]}}`: "#/spec/ipv4/addresses/0", `{"ipv4":{"addresses":["10.0.9.7/24","8.8.4.9/24"]}}`: "#/spec/ipv4/addresses/1",
		`{"ipv4":{"dhcp":false}}`: "#/spec/ipv4", `{"ipv4":{"gateway":"10.0.3.2"}}`: "#/spec/ipv4/gateway",
		`{"ipv6":{"addresses":["::1/128"]}}`: "#/spec/ipv6/addresses/0", `{"ipv4":{"gateway":null}}`: "#/spec/ipv4/gateway",
		`{"ipv4":{}}`: "#/spec", `{"ipv6":{"addresses":["` + strings.Repeat(`fd12::7/64","`, 16) + `fd12::8/64"]}}`: "#/spec/ipv6/addresses",
	} {
		p := problemOf(t, hz.patch("/interfaces/vtnet1", `{"spec":`+body+`}`, tok, tag), 400, apiv0.CodeInvalidField)
		if len(p.Errors) == 0 || p.Errors[0].Pointer != at {
			t.Errorf("%s : %+v", body, p.Errors)
		}
	}
	problemOf(t, hz.patch("/interfaces/vtnet1", `{"spec":{"ipv6":{"dhcp":true}}}`, tok, tag), 400, apiv0.CodeInvalidBody)
	problemOf(t, hz.patch("/interfaces/vtnet1", `{"spec":{"mtu":9000}}`, tok, tag), 400, apiv0.CodeInvalidBody)

	// Essai à blanc, puis changement : en attente de l'outil root.
	const body = `{"spec":{"block_private_networks":true,"ipv4":{"dhcp":false,"addresses":["10.0.3.77/24"],"gateway":"10.0.3.2"}}}`
	iface(t, hz.patch("/interfaces/vtnet1?dry_run=true", body, tok, tag))
	if hz.read(t, "/interfaces/vtnet1", tok, &i) != tag {
		t.Error("essai à blanc écrit")
	}
	w := hz.patch("/interfaces/vtnet1", body, tok, tag)
	if i = iface(t, w); i.Status.Addressing.State != "pending" || i.Spec.IPv4.DHCP || i.Spec.IPv4.Gateway != "10.0.3.2" || !i.Spec.Private {
		t.Errorf("%s", w.Body)
	}
	problemOf(t, hz.patch("/interfaces/vtnet1", body, tok, tag), 412, apiv0.CodePreconditionFailed)
	tag = w.Header().Get("ETag")
	saved := func() netclass.Addressing {
		p, err := netclass.Load(hz.srv.Network.Path)
		if err != nil {
			t.Fatal(err)
		}
		a, _ := p.Addressing("vtnet1")
		return a
	}
	first := saved()
	if first.Change == "" || first.Confirmed {
		t.Errorf("%+v", first)
	}
	// Mêmes valeurs, ou cases seules : pas de nouveau changement.
	iface(t, hz.patch("/interfaces/vtnet1", body, tok, tag))
	iface(t, hz.patch("/interfaces/vtnet1", `{"spec":{"block_private_networks":false}}`, tok, "*"))
	if saved().Change != first.Change {
		t.Error("changement renouvelé sans raison")
	}
	// Rien à confirmer encore ; adresse demandée réservée pour les autres interfaces.
	problemOf(t, hz.patch("/interfaces/vtnet1", `{"confirm":true}`, tok, "*"), 409, apiv0.CodeConfirmationRefused)
	problemOf(t, hz.patch("/interfaces/vtnet0", `{"spec":{"ipv4":{"addresses":["10.0.3.77/24"],"gateway":""}}}`, tok, "*"), 400, apiv0.CodeInvalidField)
	// Même réseau que mgmt : averti, pas refusé.
	i = iface(t, hz.patch("/interfaces/vtnet0?dry_run=true", `{"spec":{"ipv4":{"addresses":["10.0.3.78/24"],"gateway":""}}}`, tok, "*"))
	if n := len(i.Status.Warnings); n == 0 || i.Status.Warnings[0].Code != enclaves.WarnNetworksOverlap {
		t.Errorf("%+v", i.Status.Warnings)
	}

	// PUT : tout spec ; identique, il ne change rien.
	const put = `{"spec":{"block_public_networks":false,"block_public_networks_extended":false,"block_private_networks":false,` +
		`"block_private_networks_extended":false,"block_bogon_networks":true,"ipv4":{"dhcp":false,"addresses":["10.0.3.77/24"],"gateway":"10.0.3.2"},"ipv6":{"addresses":[]}}}`
	problemOf(t, hz.write("PUT", "/interfaces/vtnet1", put, tok, "", ctx), 428, apiv0.CodePreconditionRequired)
	problemOf(t, hz.write("PUT", "/interfaces/vtnet1", `{"spec":{"block_bogon_networks":true}}`, tok, "*", ctx), 400, apiv0.CodeInvalidField)
	iface(t, hz.write("PUT", "/interfaces/vtnet1", put, tok, "*", ctx))
	if saved().Change != first.Change {
		t.Error("PUT identique : changement renouvelé")
	}
	// Sans gateway, PUT l'efface.
	i = iface(t, hz.write("PUT", "/interfaces/vtnet1", strings.Replace(put, `,"gateway":"10.0.3.2"`, "", 1), tok, "*", ctx))
	if i.Spec.IPv4.Gateway != "" || saved().Change == first.Change {
		t.Errorf("%+v", i.Spec.IPv4)
	}
	problemOf(t, hz.write("PUT", "/interfaces/epair0b", put, tok, "*", ctx), 403, apiv0.CodeReadOnly)
}

func TestConfirmAddressing(t *testing.T) {
	hz := newHarness(t)
	hz.setNetwork(t)
	tok := hz.token(t)
	hz.publishAddressing(t, enclavestate.Addressing{State: "applied", InForce: dhcp()})
	iface(t, hz.patch("/interfaces/vtnet1", `{"spec":{"ipv4":{"addresses":["10.0.3.77/24"]}}}`, tok, "*"))
	p, _ := netclass.Load(hz.srv.Network.Path)
	want, _ := p.Addressing("vtnet1")
	now := time.Now()
	trial := func(applied, deadline time.Time) {
		hz.publishAddressing(t, enclavestate.Addressing{State: "unconfirmed", InForce: want, Change: want.Change, AppliedAt: applied, Deadline: deadline})
	}
	// conn : connexion ouverte maintenant, vers cette adresse.
	conn := func(to string) context.Context {
		ctx := ConnContext(t.Context(), nil)
		return context.WithValue(ctx, http.LocalAddrContextKey, net.Addr(net.TCPAddrFromAddrPort(netip.MustParseAddrPort(to))))
	}
	confirm := func(ctx context.Context, query string) *httptest.ResponseRecorder {
		return hz.write("PATCH", "/interfaces/vtnet1"+query, `{"confirm":true}`, tok, "*", ctx)
	}
	good := conn("10.0.3.15:443")
	trial(now.Add(-time.Minute), now.Add(time.Minute))
	var i enclaves.Interface
	tag := hz.read(t, "/interfaces/vtnet1", tok, &i)
	if i.Status.Addressing.State != "unconfirmed" || i.Status.Addressing.Deadline.IsZero() || len(i.Spec.IPv4.Addresses) != 1 {
		t.Errorf("%+v", i.Status.Addressing)
	}
	for name, ctx := range map[string]context.Context{"autre adresse": conn("10.0.3.77:443"), "adresse d'edge": conn("8.8.4.4:443"),
		"connexion inconnue": t.Context()} {
		if w := confirm(ctx, ""); w.Code != 409 {
			t.Errorf("%s : %d", name, w.Code)
		}
	}
	trial(time.Now().Add(time.Minute), now.Add(time.Hour))
	problemOf(t, confirm(good, ""), 409, apiv0.CodeConfirmationRefused) // connexion d'avant le changement
	trial(now.Add(-time.Minute), time.Now().Add(confirmMargin/2))
	problemOf(t, confirm(good, ""), 409, apiv0.CodeConfirmationRefused) // trop tard
	trial(now.Add(-time.Minute), now.Add(time.Minute))
	problemOf(t, hz.write("PATCH", "/interfaces/vtnet1", `{"confirm":true,"spec":{"block_bogon_networks":true}}`, tok, "*", good), 400, apiv0.CodeInvalidField)
	problemOf(t, hz.write("PATCH", "/interfaces/vtnet1", `{"confirm":true}`, tok, `"x"`, good), 412, apiv0.CodePreconditionFailed)
	iface(t, confirm(good, "?dry_run=true"))
	if p, _ := netclass.Load(hz.srv.Network.Path); func() bool { a, _ := p.Addressing("vtnet1"); return a.Confirmed }() {
		t.Error("essai à blanc écrit")
	}
	w := confirm(good, "")
	if i = iface(t, w); i.Status.Addressing.State != "applied" || w.Header().Get("ETag") != tag {
		t.Errorf("%s", w.Body)
	}
	if p, _ := netclass.Load(hz.srv.Network.Path); func() bool { a, _ := p.Addressing("vtnet1"); return !a.Confirmed || a.Change != want.Change }() {
		t.Error("confirmation non enregistrée")
	}
	problemOf(t, confirm(good, ""), 409, apiv0.CodeConfirmationRefused)
	// Annulé par l'outil root : l'adressage en vigueur revient dans spec.
	hz.publishAddressing(t, enclavestate.Addressing{State: "reverted", Detail: "cause", InForce: dhcp(), Change: want.Change})
	hz.read(t, "/interfaces/vtnet1", tok, &i)
	if i = iface(t, hz.do("GET", apiv0.Base+"/interfaces/vtnet1", "", tok)); i.Status.Addressing.State != "reverted" || i.Status.Addressing.Detail != "cause" ||
		len(i.Spec.IPv4.Addresses) != 0 {
		t.Errorf("%+v %+v", i.Spec.IPv4, i.Status.Addressing)
	}
}
