// SPDX-License-Identifier: BSD-2-Clause

package netclass

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func v4(gw string, a ...string) Addressing {
	return Addressing{IPv4: IPv4{Addresses: a, Gateway: gw}}
}

func v6(gw string, a ...string) Addressing {
	return Addressing{IPv6: IPv6{Addresses: a, Gateway: gw}}
}

func pointer(err error) string {
	var no *AddressingRefusal
	if errors.As(err, &no) {
		return no.Pointer
	}
	return ""
}

func TestAddressingValid(t *testing.T) {
	for _, a := range []Addressing{{}, {IPv4: IPv4{DHCP: true}}, v4("", "10.0.0.1/8"), v4("10.0.3.2", "10.0.3.77/24", "10.0.3.78/24", "10.9.0.1/32"),
		v4("", "10.0.0.0/31", "10.0.0.3/31"), v4("", "203.0.113.10/25"), v6("fe80::1", "fd12::7/64"), v6("fd12::1", "fd12::7/64", "2001:db8::1/128")} {
		if err := a.Valid(); err != nil {
			t.Errorf("%+v : %v", a, err)
		}
	}
	for _, c := range []struct {
		a  Addressing
		at string
	}{
		{v4("", "10.0.3.77"), "/ipv4/addresses/0"}, {v4("", "10.0.3.077/24"), "/ipv4/addresses/0"}, {v4("", "10.0.3.7/24 "), "/ipv4/addresses/0"},
		{v4("", "10.0.3.7/24", "fd12::1/64"), "/ipv4/addresses/1"}, {v6("", "10.0.3.7/24"), "/ipv6/addresses/0"},
		{v4("", "127.0.0.1/8"), "/ipv4/addresses/0"}, {v4("", "0.0.0.0/24"), "/ipv4/addresses/0"}, {v4("", "0.1.2.3/24"), "/ipv4/addresses/0"},
		{v4("", "224.0.0.5/24"), "/ipv4/addresses/0"}, {v4("", "240.0.0.1/24"), "/ipv4/addresses/0"}, {v4("", "255.255.255.255/32"), "/ipv4/addresses/0"},
		{v4("", "169.254.1.1/16"), "/ipv4/addresses/0"}, {v4("", "10.0.3.0/24"), "/ipv4/addresses/0"}, {v4("", "10.0.3.255/24"), "/ipv4/addresses/0"},
		{v4("", "10.0.0.1/0"), "/ipv4/addresses/0"}, {v4("", "203.0.113.254/32"), "/ipv4/addresses/0"}, {v4("", "203.0.113.10/24"), "/ipv4/addresses/0"},
		{v4("", "192.0.0.2/24"), "/ipv4/addresses/0"}, {v4("", "10.0.3.7/24", "10.0.3.7/16"), "/ipv4/addresses/1"},
		{v6("", "::1/128"), "/ipv6/addresses/0"}, {v6("", "::/64"), "/ipv6/addresses/0"}, {v6("", "ff02::1/64"), "/ipv6/addresses/0"},
		{v6("", "fe80::7/64"), "/ipv6/addresses/0"}, {v6("", "fe80::7%em0/64"), "/ipv6/addresses/0"}, {v6("", "::ffff:10.0.3.7/120"), "/ipv6/addresses/0"},
		{v6("", "FD12::7/64"), "/ipv6/addresses/0"}, {v6("", "fd12::/64"), "/ipv6/addresses/0"}, {v6("", "fd6b:3e91:c4d7::9/64"), "/ipv6/addresses/0"},
		{v4("10.0.4.1", "10.0.3.7/24"), "/ipv4/gateway"}, {v4("10.0.3.7", "10.0.3.7/24"), "/ipv4/gateway"}, {v4("x", "10.0.3.7/24"), "/ipv4/gateway"},
		{v4("10.0.3.1"), "/ipv4/gateway"}, {v4("fd12::1", "10.0.3.7/24"), "/ipv4/gateway"}, {v6("fe80::1%vtnet0", "fd12::7/64"), "/ipv6/gateway"},
		{v6("fe80::1"), "/ipv6/gateway"}, {v6("2001:db8::1", "fd12::7/64"), "/ipv6/gateway"},
		{v4("", strings.Fields(strings.Repeat("10.0.3.7/24 ", MaxAddresses+1))...), "/ipv4/addresses"},
	} {
		if err := c.a.Valid(); pointer(err) != c.at {
			t.Errorf("%+v : %v", c.a, err)
		}
	}
}

func TestAddressingCheck(t *testing.T) {
	others := []Neighbor{{Name: "vtnet0", Scope: Scope{Enclave: 2}, Gateway4: true, Addresses: []netip.Prefix{netip.MustParsePrefix("192.0.2.5/24"),
		netip.MustParsePrefix("fe80::1/64")}}, {Name: "vtnet1", Scope: Scope{Enclave: 1}, Gateway6: true, Addresses: []netip.Prefix{netip.MustParsePrefix("10.0.3.15/24")}}}
	for _, c := range []struct {
		a       Addressing
		enclave uint32
		at      string
	}{
		{v4("", "10.0.4.7/24"), 1, ""}, {v4("", "198.51.100.7/24"), 1, "/ipv4/addresses/0"}, {v6("", "2001:db8::7/64"), 1, "/ipv6/addresses/0"},
		{Addressing{IPv4: IPv4{Addresses: []string{"10.0.4.7/24"}}, IPv6: IPv6{Addresses: []string{"fd12::7/64", "2001:db8::7/64"}}}, 1, "/ipv6/addresses/1"},
		{Addressing{}, 1, "/ipv4"}, {Addressing{IPv4: IPv4{DHCP: true}}, 1, ""}, {Addressing{}, 2, ""},
		{v4("", "10.0.3.15/32"), 2, "/ipv4/addresses/0"}, {v4("", "192.0.2.5/24"), 1, "/ipv4/addresses/0"},
		{v4("", "192.0.2.9/24"), 2, "/ipv4/addresses/0"}, // même Enclave
		{v4("", "10.0.3.9/24"), 2, ""},                   // autre Enclave : avertissement
		{v4("198.51.100.1", "198.51.100.7/24"), 2, "/ipv4/gateway"}, {v6("fe80::1", "fd12::7/64"), 1, "/ipv6/gateway"}, {v6("fe80::1", "fd12::7/64"), 2, ""},
	} {
		if err := c.a.Check(c.enclave, "vtnet2", others); pointer(err) != c.at || (err == nil) != (c.at == "") {
			t.Errorf("Enclave %d, %+v : %v", c.enclave, c.a, err)
		}
	}
	// Deux réseaux locaux d'edge ont chacun leur table : même plage, même adresse. Une
	// passerelle, un bail ou l'absence d'adresse ramène dans celle de l'Enclave.
	lan := v4("", "172.16.0.1/24")
	others = append(others, Neighbor{Name: "vtnet3", Scope: lan.Scope(2, "vtnet3"), Addresses: lan.Prefixes()})
	for _, c := range []struct {
		a       Addressing
		enclave uint32
		at      string
	}{
		{lan, 2, ""}, {v4("", "172.16.0.9/16"), 2, ""}, {v4("172.16.0.2", "172.16.0.1/24"), 2, "/ipv4/addresses/0"},
		{Addressing{IPv4: IPv4{DHCP: true, Addresses: []string{"172.16.0.9/24"}}}, 2, "/ipv4/addresses/0"},
		{v4("", "172.16.0.9/24"), 1, ""}, {lan, 1, "/ipv4/addresses/0"}, // avertissement ; adresse en double
	} {
		if err := c.a.Check(c.enclave, "vtnet2", others); pointer(err) != c.at || (err == nil) != (c.at == "") {
			t.Errorf("Enclave %d, %+v : %v", c.enclave, c.a, err)
		}
	}
	for enclave, own := range map[uint32]bool{0: false, 1: false, 2: true, 3: true} {
		if lan.OwnFIB(enclave) != own || (Addressing{}).OwnFIB(enclave) || v6("fe80::1", "fd12::7/64").OwnFIB(enclave) {
			t.Errorf("Enclave %d : table", enclave)
		}
	}
	self := Neighbor{Name: "vtnet2", Scope: Scope{Enclave: 2}, Addresses: []netip.Prefix{netip.MustParsePrefix("10.0.0.9/16"), netip.MustParsePrefix("fe80::2/64")}}
	if with := Overlapping(self, others); len(with) != 1 || with[0] != "vtnet1" {
		t.Errorf("recouvrement : %v", with)
	}
}

// Les cases et l'adressage se modifient l'un sans l'autre ; un adressage refusé fait refuser
// la configuration entière.
func TestConfigAddressing(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef"
	c, yes := Config{Version: 1}, true
	a := v4("", "10.0.3.77/24")
	a.Change = id
	c.SetAddressing("vtnet1", a)
	c.SetBlocks("vtnet1", Blocks{Private: &yes})
	c.SetBlocks("vtnet0", Blocks{Private: &yes})
	c.SetAddressing("vtnet0", Addressing{Change: id, IPv4: IPv4{DHCP: true}})
	b, p, err := c.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, ok := p.Addressing("vtnet1")
	if !ok || !got.Equal(a) || got.Change != id || !p.Blocks("vtnet1", Blocks{}).Refuses(Private) || !p.Blocks("vtnet0", Blocks{}).Refuses(Private) {
		t.Errorf("%+v\n%s", got, b)
	}
	got.IPv4.Addresses[0] = "x"
	if again, _ := p.Addressing("vtnet1"); again.IPv4.Addresses[0] != "10.0.3.77/24" {
		t.Error("adressage partagé")
	}
	for _, bad := range []string{
		strings.Replace(string(b), id, "", 1), strings.Replace(string(b), id, id[1:], 1), strings.Replace(string(b), "10.0.3.77/24", "127.0.0.1/8", 1),
		strings.Replace(string(b), `"dhcp": true`, `"dhcp": null`, 1), strings.Replace(string(b), `"dhcp": true`, `"dhcp": true, "mtu": 9000`, 1),
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("admis : %s", bad)
		}
	}
}
