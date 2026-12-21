// SPDX-License-Identifier: BSD-2-Clause

package audit

import (
	"strings"
	"testing"
)

func TestFormat(t *testing.T) {
	got := Format("session.refused", "user", "a b=\"c\"\n", "origin", "192.0.2.1", "reason", "")
	want := `event=session.refused user="a b=\"c\"\n" origin=192.0.2.1 reason=""`
	if got != want {
		t.Fatalf("%s", got)
	}
	if long := Format("x", "user", strings.Repeat("a", 100)); len(long) > len("event=x user=")+64 {
		t.Fatalf("non tronqué : %d", len(long))
	}
	if g := Format("x", "user", "\u00e9"); g != `event=x user="\u00e9"` {
		t.Fatalf("%s", g)
	}
}
