// SPDX-License-Identifier: BSD-2-Clause

package proxyproto

import (
	"bytes"
	"net/netip"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	for _, s := range []string{"192.0.2.10:51234", "[2001:db8::7]:443"} {
		src := netip.MustParseAddrPort(s)
		dst := netip.MustParseAddrPort("[2001:db8::1]:8443")
		if src.Addr().Is4() {
			dst = netip.MustParseAddrPort("198.51.100.1:8443")
		}
		hdr := Encode(src, dst)
		r := bytes.NewReader(append(hdr, "suite"...))
		h, err := Read(r)
		if err != nil {
			t.Fatalf("%s : %v", s, err)
		}
		if h.Local || h.Source != src || h.Destination != dst {
			t.Fatalf("%s : source %v, destination %v", s, h.Source, h.Destination)
		}
		if rest := r.Len(); rest != len("suite") {
			t.Fatalf("%s : %d octets consommés en trop", s, len("suite")-rest)
		}
	}
}

func TestLocal(t *testing.T) {
	hdr := append(append([]byte{}, signature...), 0x20, 0x00, 0x00, 0x00)
	h, err := Read(bytes.NewReader(hdr))
	if err != nil || !h.Local {
		t.Fatalf("LOCAL : %+v %v", h, err)
	}
}

func TestRejects(t *testing.T) {
	good := Encode(netip.MustParseAddrPort("192.0.2.1:1"), netip.MustParseAddrPort("192.0.2.2:2"))
	cases := map[string][]byte{
		"sans en-tête (TLS direct)": []byte("\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03abcdefgh"),
		"version 1":                 func() []byte { b := bytes.Clone(good); b[12] = 0x11; return b }(),
		"commande inconnue":         func() []byte { b := bytes.Clone(good); b[12] = 0x2f; return b }(),
		"famille UDP":               func() []byte { b := bytes.Clone(good); b[13] = 0x12; return b }(),
		"longueur trop grande":      func() []byte { b := bytes.Clone(good); b[14], b[15] = 0xff, 0xff; return b }(),
		"tronqué":                   good[:20],
		"IPv4 trop court":           func() []byte { b := bytes.Clone(good[:16]); b[15] = 4; return append(b, 1, 2, 3, 4) }(),
	}
	for name, in := range cases {
		if _, err := Read(bytes.NewReader(in)); err == nil {
			t.Errorf("%s : accepté", name)
		}
	}
}
