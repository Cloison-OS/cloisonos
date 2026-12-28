// SPDX-License-Identifier: BSD-2-Clause

// Package secretd parle à cloison-secretd, seul détenteur du cache scellé, de la KEK
// et des clés de la mini-PKI (ADR-0015, ADR-0026 A23 § 10). Il porte le protocole,
// commun au démon (internal/secretd/server) et à ses clients, et le client de l'API.
//
// Une requête par connexion, sur un socket Unix. L'appelant ferme son sens
// d'écriture après la requête ; le démon répond, puis ferme.
//
//	requête : CLOISON-SECRETD/1 <OPÉRATION> <longueur>\n<corps>
//	réponse : CLOISON-SECRETD/1 OK <longueur>\n<corps>
//	          CLOISON-SECRETD/1 REFUSED <motif>\n   rien n'a été exécuté
//	          CLOISON-SECRETD/1 ERROR <motif>\n     l'opération a échoué
//
// Tout est fermé : version, opérations, motifs, une seule écriture possible (une
// espace entre les mots, longueur décimale sans zéro de tête, égale à celle du
// corps). Aucune opération ne rend une KEK, une DEK ni une clé privée.
package secretd

import (
	"bytes"
	"crypto/x509"
	"errors"
	"slices"
	"strconv"
	"strings"
)

// Version est le premier mot de toute requête et de toute réponse.
const Version = "CLOISON-SECRETD/1"

// Tailles : en-tête (fin de ligne comprise) et corps.
const (
	HeaderMax   = 64
	RequestMax  = 2048  // demande PKCS #10 : environ 300 octets en P-384
	ResponseMax = 16384 // chaîne de trois certificats : environ 2 Kio
)

// Op est une opération du démon.
type Op string

const (
	// OpAPIChain rend l'intermédiaire « services » courant et la racine : deux
	// certificats, publics. Aucun corps.
	OpAPIChain Op = "API-CHAIN"
	// OpAPICert émet le certificat TLS de l'API pour une demande PKCS #10 (DER) :
	// feuille, intermédiaire, racine. Le démon ne retient de la demande que la clé
	// publique ; noms, usages et durée sont les siens.
	OpAPICert Op = "API-CERT"
)

// Ops est la liste fermée des opérations.
var Ops = []Op{OpAPIChain, OpAPICert}

// Motifs d'une réponse négative.
const (
	// REFUSED : rien n'a été exécuté.
	ReasonDenied    = "denied"    // appelant ou opération hors de la politique
	ReasonVersion   = "version"   // autre version du protocole
	ReasonMalformed = "malformed" // requête hors du format, trop longue ou incomplète
	ReasonOperation = "operation" // opération inconnue
	ReasonCSR       = "csr"       // demande illisible, ou clé hors ECDSA P-384
	ReasonRate      = "rate"      // trop de requêtes ou d'émissions
	// ERROR : à retenter plus tard.
	ReasonBusy     = "busy"     // trop de connexions simultanées
	ReasonInternal = "internal" // échec du démon, détaillé dans son seul journal
)

var (
	refusals = []string{ReasonDenied, ReasonVersion, ReasonMalformed, ReasonOperation, ReasonCSR, ReasonRate}
	failures = []string{ReasonBusy, ReasonInternal}
)

// Error est une réponse négative du démon, ou l'échec de l'échange.
type Error struct {
	Refused bool   // rien n'a été exécuté, la même requête sera refusée de même (sauf rate)
	Reason  string // motif du protocole, ou description de l'échec de l'échange
}

func (e *Error) Error() string {
	if e.Refused {
		return "cloison-secretd : requête refusée (" + e.Reason + ")"
	}
	return "cloison-secretd : " + e.Reason
}

// Request est une requête décodée.
type Request struct {
	Op   Op
	Body []byte
}

// EncodeRequest met une requête en forme.
func EncodeRequest(r Request) ([]byte, error) {
	if !slices.Contains(Ops, r.Op) || len(r.Body) > RequestMax {
		return nil, &Error{Refused: true, Reason: ReasonMalformed}
	}
	return frame(string(r.Op), r.Body), nil
}

func frame(word string, body []byte) []byte {
	b := make([]byte, 0, HeaderMax+len(body))
	b = append(b, Version+" "+word+" "+strconv.Itoa(len(body))+"\n"...)
	return append(b, body...)
}

// DecodeRequest décode une requête entière. Une erreur est toujours un *Error refusé.
func DecodeRequest(b []byte) (Request, error) {
	refuse := func(reason string) (Request, error) { return Request{}, &Error{Refused: true, Reason: reason} }
	words, body, ok := split(b)
	if !ok {
		return refuse(ReasonMalformed)
	}
	if words[0] != Version {
		if strings.HasPrefix(words[0], "CLOISON-SECRETD/") {
			return refuse(ReasonVersion)
		}
		return refuse(ReasonMalformed)
	}
	if len(words) != 3 || !sized(words[2], body, RequestMax) {
		return refuse(ReasonMalformed)
	}
	op := Op(words[1])
	if !slices.Contains(Ops, op) {
		return refuse(ReasonOperation)
	}
	return Request{Op: op, Body: body}, nil
}

// split sépare l'en-tête, en mots ASCII visibles séparés par une seule espace, du
// corps.
func split(b []byte) (words []string, body []byte, ok bool) {
	i := bytes.IndexByte(b[:min(len(b), HeaderMax)], '\n')
	if i < 0 {
		return nil, nil, false
	}
	for _, c := range b[:i] {
		if c < ' ' || c > '~' {
			return nil, nil, false
		}
	}
	words = strings.Split(string(b[:i]), " ")
	if len(words) > 3 || slices.Contains(words, "") {
		return nil, nil, false
	}
	return words, b[i+1:], true
}

// sized : s est la longueur exacte de body, en écriture canonique, max au plus.
func sized(s string, body []byte, max int) bool {
	return len(body) <= max && s == strconv.Itoa(len(body))
}

// EncodeOK met une réponse positive en forme.
func EncodeOK(body []byte) []byte { return frame("OK", body) }

// EncodeError met une réponse négative en forme ; un motif inconnu devient internal.
func EncodeError(e *Error) []byte {
	word, reason := "ERROR", ReasonInternal
	if e.Refused && slices.Contains(refusals, e.Reason) {
		word, reason = "REFUSED", e.Reason
	} else if !e.Refused && slices.Contains(failures, e.Reason) {
		reason = e.Reason
	}
	return []byte(Version + " " + word + " " + reason + "\n")
}

// DecodeResponse rend le corps d'une réponse positive, ou l'erreur qu'elle porte.
func DecodeResponse(b []byte) ([]byte, error) {
	bad := &Error{Reason: "réponse inattendue"}
	words, body, ok := split(b)
	if !ok || len(words) != 3 || words[0] != Version {
		return nil, bad
	}
	switch words[1] {
	case "OK":
		if sized(words[2], body, ResponseMax) {
			return body, nil
		}
	case "REFUSED":
		if len(body) == 0 && slices.Contains(refusals, words[2]) {
			return nil, &Error{Refused: true, Reason: words[2]}
		}
	case "ERROR":
		if len(body) == 0 && slices.Contains(failures, words[2]) {
			return nil, &Error{Reason: words[2]}
		}
	}
	return nil, bad
}

// ReasonOf rend le motif d'une erreur du protocole, internal pour toute autre.
func ReasonOf(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Reason
	}
	return ReasonInternal
}

// parseChain lit n certificats DER mis bout à bout.
func parseChain(b []byte, n int) ([]*x509.Certificate, error) {
	cs, err := x509.ParseCertificates(b)
	if err != nil || len(cs) != n {
		return nil, &Error{Reason: "chaîne inattendue"}
	}
	return cs, nil
}
