// SPDX-License-Identifier: BSD-2-Clause

package enclavestate

import (
	"fmt"
	"net/netip"
	"testing"
)

func TestAdminAddrs(t *testing.T) {
	f := sample()
	m := &f.Enclaves[1]
	m.Interfaces[0].Addresses = nil
	for _, a := range []string{"10.0.3.15/24", "203.0.113.4/24", "fe80::1/64", "fd00::5/64", "10.0.3.15/32", "0.0.0.0/0"} {
		m.Interfaces[0].Addresses = append(m.Interfaces[0].Addresses, netip.MustParsePrefix(a))
	}
	// Le lien porte une adresse ULA, qui n'est pas d'administration.
	m.Interfaces = append(m.Interfaces, Interface{Name: "epair0a", EnclaveLink: true, Addresses: []netip.Prefix{netip.MustParsePrefix("fd6b::2/126")}})
	if got := fmt.Sprint(f.AdminAddrs()); got != "[10.0.3.15 fd00::5]" {
		t.Errorf("adresses : %s", got)
	}
	if got := f.AdminInterfaces(); len(got) != 1 || got[0].Name != "vtnet1" {
		t.Errorf("interfaces : %+v", got)
	}
	if got := f.Failures(); len(got) != 1 || got[0] != "edge : interface introuvable" {
		t.Errorf("échecs : %v", got)
	}
	m.Status, m.Error = Failed, "x"
	if len(f.AdminAddrs()) != 0 {
		t.Error("adresses d'une Enclave en échec")
	}
}
