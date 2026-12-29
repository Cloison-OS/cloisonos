// SPDX-License-Identifier: BSD-2-Clause

package naming

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

const u1 = "019b59e8-2c41-7e82-8a19-3c7b5d0f2a41"

func TestCheckName(t *testing.T) {
	for _, ok := range []string{"a", "edge", "client-name-tunnel", "paris_lyon", "t1", "a-", "z" + strings.Repeat("9", 30),
		"automatic-1", "statuses", "tunnel", "abcdef0123456789abcdef012345678"} {
		if err := CheckName(ok); err != nil {
			t.Errorf("%q refusé : %v", ok, err)
		}
	}
	for _, bad := range []string{"", "1", "42", "1abc", "-a", "_a", "Edge", "edgE", "é", "a b", "a.b", "a/b", "a%2Fb",
		"a" + strings.Repeat("x", 31), "paris↔lyon", "a\x00", strings.ReplaceAll(u1, "-", "")} {
		if err := CheckName(bad); !errors.Is(err, ErrInvalidName) || errors.Is(err, ErrReserved) {
			t.Errorf("%q : %v", bad, err)
		}
	}
	for _, r := range Reserved() {
		if err := CheckName(r); !errors.Is(err, ErrReserved) || !IsReserved(r) {
			t.Errorf("mot réservé %q : %v", r, err)
		}
	}
	want := []string{"aliases", "automatic", "bindings", "certificates", "clients", "enclaves", "interfaces", "perimeters",
		"service-accounts", "status", "tunnels"}
	if got := Reserved(); strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("mots réservés : %v", got)
	}
}

func TestCanonicalUUID(t *testing.T) {
	short := strings.ReplaceAll(u1, "-", "")
	for _, in := range []string{u1, short, strings.ToUpper(u1), strings.ToUpper(short)} {
		if got, ok := CanonicalUUID(in); !ok || got != u1 {
			t.Errorf("%q : %q %v", in, got, ok)
		}
	}
	for _, in := range []string{"", u1[:35], u1 + "0", short[:31], short + "0", strings.Replace(u1, "-", "x", 1),
		"019b59e82-c41-7e82-8a19-3c7b5d0f2a41", strings.Replace(short, "0", "g", 1), "{" + u1[1:35] + "}"} {
		if got, ok := CanonicalUUID(in); ok {
			t.Errorf("%q accepté : %q", in, got)
		}
	}
}

// Les trois formes d'une désignation, et leurs refus (A32.1 à A32.4).
func TestParseRef(t *testing.T) {
	short := strings.ReplaceAll(u1, "-", "")
	for in, want := range map[string]Ref{
		"0": {Kind: ByID}, "2": {Kind: ByID, ID: 2}, "117": {Kind: ByID, ID: 117}, "65535": {Kind: ByID, ID: 65535},
		u1: {Kind: ByUUID, UUID: u1}, short: {Kind: ByUUID, UUID: u1}, strings.ToUpper(short): {Kind: ByUUID, UUID: u1},
		"edge": {Kind: ByName, Name: "edge"}, "client-name-tunnel": {Kind: ByName, Name: "client-name-tunnel"},
	} {
		got, err := ParseRef(in, MaxAnchorID)
		if err != nil || got != want {
			t.Errorf("%q : %+v %v", in, got, err)
		}
		if got.String() != strings.ToLower(map[bool]string{true: u1, false: in}[got.Kind == ByUUID]) {
			t.Errorf("%q : forme canonique %q", in, got.String())
		}
	}
	if r, err := ParseRef("4294967295", MaxID); err != nil || r.ID != MaxID {
		t.Errorf("identifiant sur 32 bits : %+v %v", r, err)
	}
	for _, in := range []string{"", "042", "00", "-1", "+1", "65536", "4294967296", "1e3", " 1", "1 ", "Edge", "1/2", "*",
		"a" + strings.Repeat("x", 31), u1 + "x", short[:31] + "g", "édge", "paris↔lyon"} {
		if r, err := ParseRef(in, MaxAnchorID); !errors.Is(err, ErrInvalid) || errors.Is(err, ErrReserved) {
			t.Errorf("%q : %+v %v", in, r, err)
		}
	}
	for _, in := range []string{"automatic", "status", "tunnels", "clients"} {
		if r, err := ParseRef(in, MaxAnchorID); !errors.Is(err, ErrReserved) {
			t.Errorf("%q : %+v %v", in, r, err)
		}
	}
}

func TestMatches(t *testing.T) {
	if !(Ref{}).Matches(1, u1, "edge") || !(Ref{}).IsZero() {
		t.Error("désignation vide")
	}
	for _, c := range []struct {
		r    Ref
		want bool
	}{
		{Ref{Kind: ByID, ID: 2}, true}, {Ref{Kind: ByID, ID: 3}, false},
		{Ref{Kind: ByUUID, UUID: u1}, true}, {Ref{Kind: ByUUID, UUID: strings.Replace(u1, "1", "2", 1)}, false},
		{Ref{Kind: ByName, Name: "edge"}, true}, {Ref{Kind: ByName, Name: "mgmt"}, false},
	} {
		if got := c.r.Matches(2, u1, "edge"); got != c.want {
			t.Errorf("%+v : %v", c.r, got)
		}
	}
}

// Les motifs exportés décrivent exactement ce que ParseRef accepte.
func TestPatternsMatchParseRef(t *testing.T) {
	name := regexp.MustCompile(NamePattern)
	long, short := regexp.MustCompile(UUIDLongPattern), regexp.MustCompile(UUIDShortPattern)
	for _, max := range []uint32{0, 1, 9, 10, 99, 100, 255, 1000, MaxAnchorID, MaxID} {
		id := regexp.MustCompile(IDPattern(max))
		accept := func(s string) bool {
			if name.MatchString(s) {
				return !IsReserved(s)
			}
			return long.MatchString(s) || short.MatchString(s) || id.MatchString(s)
		}
		samples := []string{"", "a", "edge", "Edge", "a-b_c", "-a", "_a", "1a", strings.Repeat("a", 31),
			strings.Repeat("a", 32), "automatic", "status", "service-accounts", "é", "a.b", "a b",
			"019b59e8-2c41-7e82-8a19-3c7b5d0f2a41", "019B59E8-2C41-7E82-8A19-3C7B5D0F2A41",
			"019b59e82c417e828a193c7b5d0f2a41", "019b59e82c417e828a193c7b5d0f2a4", "019b59e8-2c41-7e82-8a19-3c7b5d0f2a4g",
			"00", "01", "007", "-1", "+1", "1e3", "4294967296", "18446744073709551616", "65536", "65535"}
		for n := uint64(0); n <= 70000; n++ {
			samples = append(samples, strconv.FormatUint(n, 10))
		}
		for _, n := range []uint64{uint64(max), uint64(max) + 1, 1 << 31, 1<<32 - 1, 1 << 32, 99999999999} {
			samples = append(samples, strconv.FormatUint(n, 10))
		}
		for _, s := range samples {
			_, err := ParseRef(s, max)
			if got := accept(s); got != (err == nil) {
				t.Errorf("max %d, %q : motifs %v, ParseRef %v (%s)", max, s, got, err, IDPattern(max))
			}
		}
	}
}
