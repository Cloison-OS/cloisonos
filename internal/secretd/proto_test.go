// SPDX-License-Identifier: BSD-2-Clause

package secretd

import (
	"bytes"
	"strings"
	"testing"
)

func TestRequestRoundTrip(t *testing.T) {
	for _, r := range []Request{{Op: OpAPIChain}, {Op: OpAPICert, Body: []byte("a\nb\x00c")}, {Op: OpAPICert, Body: make([]byte, RequestMax)}} {
		b, err := EncodeRequest(r)
		if err != nil {
			t.Fatal(err)
		}
		got, err := DecodeRequest(b)
		if err != nil || got.Op != r.Op || !bytes.Equal(got.Body, r.Body) {
			t.Fatalf("%s : %v", r.Op, err)
		}
	}
	if _, err := EncodeRequest(Request{Op: "KEK"}); err == nil {
		t.Fatal("opération inconnue mise en forme")
	}
	if _, err := EncodeRequest(Request{Op: OpAPICert, Body: make([]byte, RequestMax+1)}); err == nil {
		t.Fatal("corps trop long mis en forme")
	}
}

// Requêtes hostiles : une seule écriture est admise.
func TestDecodeRequestStrict(t *testing.T) {
	v := Version
	for in, want := range map[string]string{
		"":                                ReasonMalformed,
		"\n":                              ReasonMalformed,
		v + " API-CHAIN 0":                ReasonMalformed, // sans fin de ligne
		v + " API-CHAIN 0\r\n":            ReasonMalformed,
		v + " API-CHAIN\n":                ReasonMalformed,
		v + " API-CHAIN 0 \n":             ReasonMalformed,
		v + "  API-CHAIN 0\n":             ReasonMalformed,
		" " + v + " API-CHAIN 0\n":        ReasonMalformed,
		v + " API-CHAIN 00\n":             ReasonMalformed,
		v + " API-CHAIN +0\n":             ReasonMalformed,
		v + " API-CHAIN -1\n":             ReasonMalformed,
		v + " API-CHAIN 0x0\n":            ReasonMalformed,
		v + " API-CHAIN 1\n":              ReasonMalformed, // corps plus court qu'annoncé
		v + " API-CHAIN 0\nx":             ReasonMalformed, // corps plus long
		v + " API-CHAIN 99999999999999\n": ReasonMalformed,
		v + " API-CHAIN 0 0\n":            ReasonMalformed,
		v + "\tAPI-CHAIN 0\n":             ReasonMalformed,
		v + " API-CHAIN\x00 0\n":          ReasonMalformed,
		"CLOISON-SECRETD/2 API-CHAIN 0\n": ReasonVersion,
		"CLOISON-SECRETD/2 X Y\n":         ReasonVersion,
		"cloison-secretd/1 API-CHAIN 0\n": ReasonMalformed,
		"GET / HTTP/1.1\n":                ReasonMalformed,
		v + " api-chain 0\n":              ReasonOperation,
		v + " KEK 0\n":                    ReasonOperation,
		v + " API-CERTS 0\n":              ReasonOperation,
		v + " " + strings.Repeat("A", HeaderMax) + " 0\n":          ReasonMalformed,
		v + " API-CERT 2049\n" + strings.Repeat("x", RequestMax+1): ReasonMalformed,
		v + " API-CERT 1\n" + v + " API-CHAIN 0\n":                 ReasonMalformed,
	} {
		if _, err := DecodeRequest([]byte(in)); err == nil || ReasonOf(err) != want {
			t.Errorf("%q : %v, attendu %s", in, err, want)
		}
	}
}

func TestDecodeResponse(t *testing.T) {
	if b, err := DecodeResponse(EncodeOK([]byte("xyz"))); err != nil || string(b) != "xyz" {
		t.Fatalf("%q %v", b, err)
	}
	for _, e := range []*Error{{Refused: true, Reason: ReasonDenied}, {Reason: ReasonBusy}} {
		_, err := DecodeResponse(EncodeError(e))
		if got, ok := err.(*Error); !ok || *got != *e {
			t.Fatalf("%v : %v", e, err)
		}
	}
	// Un motif hors de la liste ne sort jamais du démon.
	if b := string(EncodeError(&Error{Refused: true, Reason: "détail interne"})); b != Version+" ERROR internal\n" {
		t.Fatalf("%q", b)
	}
	for _, in := range []string{"", Version + " OK 1\n", Version + " OK 0\nx", Version + " REFUSED denied\nx",
		Version + " REFUSED autre\n", Version + " ERROR denied\n", Version + " YES 0\n", "CLOISON-SECRETD/2 OK 0\n"} {
		if _, err := DecodeResponse([]byte(in)); err == nil {
			t.Errorf("%q accepté", in)
		}
	}
}

func FuzzDecodeRequest(f *testing.F) {
	f.Add([]byte(Version + " API-CHAIN 0\n"))
	f.Add([]byte(Version + " API-CERT 3\nabc"))
	f.Add([]byte("CLOISON-SECRETD/2 X 0\n"))
	f.Fuzz(func(t *testing.T, in []byte) {
		r, err := DecodeRequest(in)
		if err != nil {
			if e, ok := err.(*Error); !ok || !e.Refused {
				t.Fatalf("erreur hors du protocole : %v", err)
			}
			return
		}
		// Une seule écriture : ce qui est admis se remet en forme à l'identique.
		out, err := EncodeRequest(r)
		if err != nil || !bytes.Equal(in, out) {
			t.Fatalf("%q devient %q (%v)", in, out, err)
		}
	})
}

func FuzzDecodeResponse(f *testing.F) {
	f.Add(EncodeOK([]byte("abc")))
	f.Add(EncodeError(&Error{Refused: true, Reason: ReasonRate}))
	f.Fuzz(func(t *testing.T, in []byte) {
		if b, err := DecodeResponse(in); err == nil {
			if !bytes.Equal(EncodeOK(b), in) {
				t.Fatalf("%q", in)
			}
			_, _ = parseChain(b, 2)
		}
	})
}
