// SPDX-License-Identifier: BSD-2-Clause

package passphrase

import (
	"bytes"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
)

func TestGenerate(t *testing.T) {
	seen := map[string]bool{}
	for range 200 {
		p, err := Generate(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if !Valid(p) {
			t.Fatalf("phrase hors format : %d lettres", len(p))
		}
		if seen[string(p)] {
			t.Fatal("phrase de passe répétée")
		}
		seen[string(p)] = true
	}
}

// Octets imposés : 255 est rejeté (biais du modulo), les autres donnent b % 17.
func TestGenerateRejectsBias(t *testing.T) {
	src := bytes.Repeat([]byte{255, 0, 16, 17, 254}, 64)
	p, err := Generate(bytes.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	// 0 → b, 16 → x, 17 → b, 254 = 14 × 17 + 16 → x.
	if want := strings.Repeat("bxbx", 8)[:Len]; string(p) != want {
		t.Errorf("phrase = %s, attendu %s", p, want)
	}
}

// Répartition : chaque lettre apparaît à peu près 1/17 du temps.
func TestGenerateUniform(t *testing.T) {
	counts := map[byte]int{}
	const n = 2000
	for range n {
		p, err := Generate(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range p {
			counts[c]++
		}
	}
	exp := float64(n*Len) / float64(len(Alphabet))
	for i := 0; i < len(Alphabet); i++ {
		c := float64(counts[Alphabet[i]])
		if c < exp*0.9 || c > exp*1.1 {
			t.Errorf("lettre %c : %v tirages, attendu environ %v", Alphabet[i], c, exp)
		}
	}
}

func TestGenerateShortReader(t *testing.T) {
	if _, err := Generate(bytes.NewReader([]byte{1, 2, 3})); err == nil {
		t.Error("source épuisée acceptée")
	}
}

func TestGroupedAndCheck(t *testing.T) {
	p := []byte("bcdefghjknprstuvxbcdefghjknprst")[:Len]
	g := Grouped(p)
	if string(g) != "bcdef ghjkn prstu vxbcd efghj knprs" {
		t.Errorf("forme affichée : %q", g)
	}
	if err := Check(p, p); err != nil {
		t.Errorf("saisie exacte refusée : %v", err)
	}
	if err := Check(p, g); err != nil {
		t.Errorf("forme groupée d'origine refusée : %v", err)
	}
	// Autres espaces : refusés (comme par pam_cloison_passphrase).
	for _, bad := range [][]byte{append([]byte(" "), g...), append(append([]byte{}, g...), ' '),
		bytes.Replace(g, []byte(" "), []byte("  "), 1), bytes.Replace(g, []byte(" "), []byte("\t"), 1),
		append(append(append([]byte{}, p[:3]...), ' '), p[3:]...)} {
		if err := Check(p, bad); !errors.Is(err, ErrSpaces) {
			t.Errorf("%q : %v", bad, err)
		}
	}
	if err := Check(p, bytes.Replace(g, []byte(" "), []byte(""), 1)); !errors.Is(err, ErrSpaces) {
		t.Errorf("saisie avec espaces : %v", err)
	}
	if err := Check(p, bytes.ToUpper(p)); !errors.Is(err, ErrMismatch) {
		t.Errorf("majuscules acceptées : %v", err)
	}
	if err := Check(p, p[:Len-1]); !errors.Is(err, ErrMismatch) {
		t.Errorf("saisie courte acceptée : %v", err)
	}
	if err := Check(p, append(append([]byte{}, p...), 'b')); !errors.Is(err, ErrMismatch) {
		t.Errorf("saisie longue acceptée : %v", err)
	}
	if Valid([]byte(strings.Repeat("a", Len))) {
		t.Error("lettre hors alphabet acceptée")
	}
	Wipe(p)
	if !bytes.Equal(p, make([]byte, Len)) {
		t.Error("phrase non effacée")
	}
}

func TestUngroup(t *testing.T) {
	p := []byte("bcdefghjknprstuvxbcdefghjknprst")[:Len]
	g := Grouped(p)
	if u := Ungroup(g); !bytes.Equal(u, p) {
		t.Errorf("Ungroup(%q) = %q", g, u)
	}
	// Formes autres : rendues inchangées (même tableau).
	for _, in := range [][]byte{p, bytes.ToUpper(g), bytes.Replace(g, []byte("b"), []byte("a"), 1),
		append(append([]byte{}, g[:Len+Groups-2]...), ' '), []byte("")} {
		if u := Ungroup(in); !bytes.Equal(u, in) {
			t.Errorf("Ungroup(%q) = %q, attendu inchangé", in, u)
		}
	}
}
