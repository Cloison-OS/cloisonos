// SPDX-License-Identifier: BSD-2-Clause

package ifsel

import (
	"encoding/json"
	"errors"
	"net"
	"testing"
)

func mac(s string) net.HardwareAddr {
	hw, err := net.ParseMAC(s)
	if err != nil {
		panic(err)
	}
	return hw
}

func cand(t *testing.T, name, m string) Interface {
	t.Helper()
	c, ok := Candidate(name, mac(m))
	if !ok {
		t.Fatalf("%s écartée", name)
	}
	return c
}

func code(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func TestCandidate(t *testing.T) {
	ok := []string{"vtnet0", "ix1", "mlx5en0", "igb12", "hn0", "em0"}
	for _, n := range ok {
		if _, got := Candidate(n, mac("52:54:00:12:34:56")); !got {
			t.Errorf("%s devrait être candidate", n)
		}
	}
	bad := []string{"lo0", "bridge0", "epair0a", "vlan10", "vtnet0.100", "tap0", "wg0", "0vtnet", "vtnet", "VTNET0", "", "a", "interfacetroplongue0"}
	for _, n := range bad {
		if _, got := Candidate(n, mac("52:54:00:12:34:56")); got {
			t.Errorf("%s ne devrait pas être candidate", n)
		}
	}
	if _, got := Candidate("vtnet0", nil); got {
		t.Error("interface sans adresse MAC acceptée")
	}
	if _, got := Candidate("vtnet0", mac("00:00:00:00:00:00")); got {
		t.Error("adresse MAC nulle acceptée")
	}
	c := cand(t, "vtnet12", "52:54:00:AB:CD:EF")
	if c.Driver != "vtnet" || c.Unit != 12 || c.MAC != "52:54:00:ab:cd:ef" {
		t.Errorf("candidate = %+v", c)
	}
}

func TestDefault(t *testing.T) {
	if a, mode, err := Default(nil); err != nil || mode != ModeNone || len(a) != 0 {
		t.Fatalf("aucune interface : %v %s %v", a, mode, err)
	}
	one := []Interface{cand(t, "vtnet0", "52:54:00:00:00:01")}
	a, mode, err := Default(one)
	if err != nil || mode != ModeSingle || len(a) != 1 || a[0].Enclave != Mgmt {
		t.Fatalf("mono-interface : %+v %s %v", a, mode, err)
	}
	// L'ordre suit le numéro d'unité, pas l'ordre de la liste.
	three := []Interface{
		cand(t, "vtnet2", "52:54:00:00:00:03"),
		cand(t, "vtnet10", "52:54:00:00:00:0a"),
		cand(t, "vtnet1", "52:54:00:00:00:02"),
	}
	a, mode, err = Default(three)
	if err != nil || mode != ModeDual || len(a) != 2 {
		t.Fatalf("trois interfaces : %+v %s %v", a, mode, err)
	}
	if a[0].Name != "vtnet1" || a[0].Enclave != Edge || a[1].Name != "vtnet2" || a[1].Enclave != Mgmt {
		t.Fatalf("attribution = %+v", a)
	}
	mixed := []Interface{cand(t, "vtnet0", "52:54:00:00:00:01"), cand(t, "ix0", "52:54:00:00:00:02")}
	if _, _, err := Default(mixed); code(err) != "byorder_mixed_drivers" {
		t.Fatalf("pilotes différents : %v", err)
	}
}

func TestResolve(t *testing.T) {
	ifs := []Interface{
		cand(t, "vtnet0", "52:54:00:00:00:01"),
		cand(t, "vtnet1", "52:54:00:00:00:02"),
		cand(t, "ix0", "52:54:00:00:00:03"),
	}
	a, err := Resolve(ifs, []Request{
		{Enclave: Edge, Selector: Selector{Kind: ByName, Name: "ix0"}},
		{Enclave: Mgmt, Selector: Selector{Kind: ByMAC, MAC: "52:54:00:00:00:02"}},
	})
	if err != nil || len(a) != 2 || a[0].Name != "ix0" || a[1].Name != "vtnet1" || a[1].Source != "declared" {
		t.Fatalf("byName et byMAC : %+v %v", a, err)
	}

	cases := []struct {
		name string
		reqs []Request
		want string
	}{
		{"pilotes différents", []Request{{Enclave: Edge, Selector: Selector{Kind: ByOrder, Order: 0}}}, "byorder_mixed_drivers"},
		{"nom absent", []Request{{Enclave: Edge, Selector: Selector{Kind: ByName, Name: "em0"}}}, "selector_no_match"},
		{"MAC absente", []Request{{Enclave: Edge, Selector: Selector{Kind: ByMAC, MAC: "52:54:00:00:00:99"}}}, "selector_no_match"},
		{"double revendication", []Request{
			{Enclave: Edge, Selector: Selector{Kind: ByName, Name: "vtnet0"}},
			{Enclave: Mgmt, Selector: Selector{Kind: ByMAC, MAC: "52:54:00:00:00:01"}},
		}, "interface_claimed_twice"},
		{"system", []Request{{Enclave: System, Selector: Selector{Kind: ByName, Name: "vtnet0"}}}, "system_has_no_interface"},
		{"byAddress", []Request{{Enclave: Mgmt, Selector: Selector{Kind: ByAddress, Address: "172.16.0.0/12"}}}, "byaddress_unsupported"},
		{"sorte inconnue", []Request{{Enclave: Mgmt, Selector: Selector{Kind: "byMagic"}}}, "selector_kind_invalid"},
		{"MAC non normalisée", []Request{{Enclave: Mgmt, Selector: Selector{Kind: ByMAC, MAC: "52:54:00:00:00:0A"}}}, "selector_mac_invalid"},
	}
	for _, c := range cases {
		if _, err := Resolve(ifs, c.reqs); code(err) != c.want {
			t.Errorf("%s : %v, attendu %s", c.name, err, c.want)
		}
	}

	same := ifs[:2]
	if _, err := Resolve(same, []Request{{Enclave: Edge, Selector: Selector{Kind: ByOrder, Order: 2}}}); code(err) != "selector_no_match" {
		t.Errorf("rang hors bornes : %v", err)
	}
	a, err = Resolve(same, []Request{{Enclave: Mgmt, Selector: Selector{Kind: ByOrder, Order: 0}}, {Enclave: Edge, Selector: Selector{Kind: ByOrder, Order: 1}}})
	if err != nil || a[0].Name != "vtnet0" || a[0].Enclave != Mgmt || a[1].Name != "vtnet1" {
		t.Fatalf("byOrder : %+v %v", a, err)
	}
}

func TestSelectorJSON(t *testing.T) {
	for _, c := range []struct {
		sel  Selector
		want string
	}{
		{Selector{Kind: ByOrder, Order: 0}, `{"byOrder":0}`},
		{Selector{Kind: ByOrder, Order: 3}, `{"byOrder":3}`},
		{Selector{Kind: ByName, Name: "vtnet1"}, `{"byName":"vtnet1"}`},
		{Selector{Kind: ByMAC, MAC: "52:54:00:00:00:01"}, `{"byMAC":"52:54:00:00:00:01"}`},
		{Selector{Kind: ByAddress, Address: "172.16.0.0/12"}, `{"byAddress":"172.16.0.0/12"}`},
	} {
		b, err := json.Marshal(c.sel)
		if err != nil || string(b) != c.want {
			t.Errorf("%+v : %s %v", c.sel, b, err)
		}
		var back Selector
		if err := json.Unmarshal(b, &back); err != nil || back != c.sel {
			t.Errorf("%s : %+v %v", b, back, err)
		}
	}
	for _, bad := range []string{`{}`, `{"byOrder":0,"byName":"vtnet0"}`, `{"byOrder":-1}`, `{"byOrder":"0"}`, `{"byName":"a b"}`,
		`{"byMAC":"52:54:00:00:00:0A"}`, `{"byAutre":1}`, `[]`, `{"byAddress":"10.0.0.1/8"}`} {
		var s Selector
		if err := json.Unmarshal([]byte(bad), &s); err == nil {
			t.Errorf("%s accepté", bad)
		}
	}
	// Sélecteur vide (attribution sans sélecteur, faite depuis la console) : null.
	if b, err := json.Marshal(Selector{}); err != nil || string(b) != "null" {
		t.Errorf("sélecteur vide : %s %v", b, err)
	}
	s := Selector{Kind: ByOrder, Order: 2}
	if err := json.Unmarshal([]byte("null"), &s); err != nil || s != (Selector{}) {
		t.Errorf("null : %+v %v", s, err)
	}
	if _, err := json.Marshal(Selector{Kind: "byMagic"}); err == nil {
		t.Error("sélecteur invalide écrit")
	}
}

func TestSelectorString(t *testing.T) {
	if s := (Selector{Kind: ByOrder, Order: 1}).String(); s != "byOrder:1" {
		t.Error(s)
	}
	if s := (Selector{Kind: ByMAC, MAC: "52:54:00:00:00:01"}).String(); s != "byMAC:52:54:00:00:00:01" {
		t.Error(s)
	}
}
