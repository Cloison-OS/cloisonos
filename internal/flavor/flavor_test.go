// SPDX-License-Identifier: BSD-2-Clause

package flavor

import "testing"

func TestEffective(t *testing.T) {
	if Effective("Locked") != Locked {
		t.Fatal("VARIANT=Locked ignorée")
	}
	want := Flex
	if Compiled == Locked {
		want = Locked
	}
	for _, v := range []string{"", "Flex", "locked", "autre"} {
		if got := Effective(v); got != want {
			t.Fatalf("Effective(%q) = %s, attendu %s", v, got, want)
		}
	}
}
