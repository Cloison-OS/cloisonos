// SPDX-License-Identifier: BSD-2-Clause

package lockmem

import (
	"bytes"
	"errors"
	"testing"
)

func TestKeys(t *testing.T) {
	a, err := New()
	if err != nil {
		t.Fatal(err)
	}
	b, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Bytes()) != SlotSize || cap(a.Bytes()) != SlotSize {
		t.Fatalf("taille %d, capacité %d", len(a.Bytes()), cap(a.Bytes()))
	}
	copy(a.Bytes(), bytes.Repeat([]byte{0xAA}, SlotSize))
	if !bytes.Equal(b.Bytes(), make([]byte, SlotSize)) {
		t.Fatal("emplacements qui se recouvrent")
	}
	raw := a.Bytes()
	a.Destroy()
	if !bytes.Equal(raw, make([]byte, SlotSize)) {
		t.Fatal("clé non effacée")
	}
	if a.Bytes() != nil {
		t.Fatal("clé utilisable après Destroy")
	}
	a.Destroy() // sans effet
	c, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if &c.Bytes()[0] != &raw[0] {
		t.Fatal("emplacement rendu non repris")
	}
	c.Destroy()
	b.Destroy()
}

// Après Reserve, la mémoire est verrouillée et bornée : épuisée, elle refuse.
func TestReserve(t *testing.T) {
	if err := Reserve(); err != nil {
		t.Skipf("verrouillage refusé sur ce poste : %v", err)
	}
	var keys []*Key
	defer func() {
		for _, k := range keys {
			k.Destroy()
		}
		mu.Lock()
		strict = false
		mu.Unlock()
	}()
	for {
		k, err := New()
		if errors.Is(err, ErrExhausted) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if keys = append(keys, k); len(keys) > 1<<16 {
			t.Fatal("mémoire sans borne après Reserve")
		}
	}
	keys[0].Destroy()
	k, err := New()
	if err != nil {
		t.Fatalf("emplacement rendu : %v", err)
	}
	keys = append(keys, k)
}
