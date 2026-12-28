// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"crypto/fips140"
	"testing"
)

// La ligne « godebug fips140=on » de go.mod doit s'appliquer au binaire.
func TestFIPS140Enabled(t *testing.T) {
	if !fips140.Enabled() {
		t.Fatal("module FIPS 140-3 inactif : vérifier « godebug fips140=on » dans go.mod")
	}
}

// Réglages de la route d'état : valeurs fermées, toute autre refuse le démarrage.
func TestParseStatusSettings(t *testing.T) {
	for _, c := range []struct {
		code, public string
		want         statusSettings
	}{
		{"503", "true", statusSettings{503, true}}, {"200", "true", statusSettings{200, true}},
		{"503", "false", statusSettings{503, false}}, {"200", "false", statusSettings{200, false}},
	} {
		if got, err := parseStatusSettings(c.code, c.public); err != nil || got != c.want {
			t.Errorf("%s, %s : %+v %v", c.code, c.public, got, err)
		}
	}
	for _, bad := range [][2]string{{"", "true"}, {"500", "true"}, {"0503", "true"}, {" 200", "true"},
		{"503", ""}, {"503", "YES"}, {"503", "True"}, {"503", "0"}} {
		if _, err := parseStatusSettings(bad[0], bad[1]); err == nil {
			t.Errorf("accepté : %q", bad)
		}
	}
}
