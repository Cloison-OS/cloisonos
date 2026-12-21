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
