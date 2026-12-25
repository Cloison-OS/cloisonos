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

type plain struct{ got []string }

func (p *plain) Event(name string, kv ...string) { p.got = append(p.got, Format(name, kv...)) }

func TestAlert(t *testing.T) {
	m := &Memory{}
	Alert(m, "tunnel.alias.stale", "name", "pair.example.net")
	p := &plain{}
	Alert(p, "tunnel.alias.stale", "name", "pair.example.net")
	want := "event=tunnel.alias.stale level=alert name=pair.example.net"
	if ev := m.Snapshot(); len(ev) != 1 || ev[0] != want || len(p.got) != 1 || p.got[0] != want {
		t.Fatalf("%v %v", ev, p.got)
	}
}
