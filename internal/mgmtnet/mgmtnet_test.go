// SPDX-License-Identifier: BSD-2-Clause

package mgmtnet

import (
	"net/netip"
	"testing"
)

func TestAllowed(t *testing.T) {
	for s, want := range map[string]bool{
		"10.0.0.1": true, "10.255.255.255": true, "172.16.0.1": true, "172.31.255.254": true,
		"192.168.1.10": true, "100.64.0.1": true, "100.127.255.254": true,
		"fd12:3456::1": true, "fc00::1": true, "fe80::1%vtnet1": true, "::ffff:10.1.2.3": true,
		"172.15.255.255": false, "172.32.0.1": false, "192.169.0.1": false, "100.63.255.255": false,
		"100.128.0.1": false, "8.8.8.8": false, "45.13.156.1": false, "192.0.2.10": false,
		"127.0.0.1": false, "::1": false, "2001:db8::1": false, "2a00:6420:ffff:ffff::1": false,
		"fec0::1": false, "::ffff:8.8.8.8": false, "0.0.0.0": false, "::": false,
	} {
		if got := Allowed(netip.MustParseAddr(s)); got != want {
			t.Errorf("%s : %v", s, got)
		}
	}
	if len(Prefixes()) != 6 {
		t.Fatal("six plages attendues")
	}
}
