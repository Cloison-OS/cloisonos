// SPDX-License-Identifier: BSD-2-Clause

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"reflect"
	"slices"
	"strings"

	"github.com/Cloison-OS/cloisonos/internal/apiv0"
	"github.com/Cloison-OS/cloisonos/internal/ijson"
	"github.com/Cloison-OS/cloisonos/internal/schema"
)

// Réception des corps JSON (ADR-0041, point 5, cloisonos#66) : seul point d'entrée,
// appelé par la table des routes avant tout gestionnaire.
//  1. lecture bornée par la taille de la route (413) et type application/json (415) ;
//  2. analyse I-JSON stricte et forme canonique (paquet ijson) : 400 invalid_body ;
//  3. schéma de la route, celui de la spécification (paquet schema) : champ inconnu,
//     400 invalid_body ; valeur refusée, 400 invalid_field ;
//  4. décodage de la forme canonique, et d'elle seule, dans le type de la route.
//
// Le corps reçu et sa forme canonique, qui peuvent porter des secrets, sont effacés
// dès le décodage. Aucune réponse ni aucun événement ne reprend une valeur reçue.

// causes de refus propres à la réception, en plus de celles d'ijson.
const (
	causeUnknownField = "unknown_field" // champ que le schéma ne prévoit pas
	causeRead         = "read"          // lecture du corps interrompue
	causeDecode       = "decode"        // écart entre un type et son schéma : faute de notre code
)

// auditedCauses : refus de structure, portés à l'audit (ADR-0041, point 7) avec leur
// cause stable (cloisonos#67). Une faute de syntaxe ou de valeur n'y va pas.
var auditedCauses = []string{string(ijson.DuplicateKey), string(ijson.NulByte), string(ijson.TooDeep),
	string(ijson.TooManyKeys), string(ijson.TooManyItems), string(ijson.InvalidKey), string(ijson.PrototypeKey),
	causeUnknownField, causeDecode}

// bodyReader reçoit le corps d'une route.
type bodyReader struct {
	route string // méthode et motif, pour l'audit
	typ   reflect.Type
	val   *schema.Validator
	limit int64
}

// newBodyReader prépare la réception du corps de rt ; nil si elle n'en a pas. Un
// type sans schéma applicable est une faute de notre code : elle arrête le démon au
// démarrage, et les tests avant lui.
func newBodyReader(rt route) *bodyReader {
	if rt.request == nil {
		return nil
	}
	val, err := schema.NewValidator(rt.request)
	if err != nil {
		panic(fmt.Sprintf("%s %s : %v", rt.method, rt.path, err))
	}
	return &bodyReader{route: rt.method + " " + rt.path, typ: reflect.TypeOf(rt.request), val: val, limit: rt.maxBody}
}

type bodyKey struct{}

// received rend la valeur validée du corps, dans un gestionnaire dont la route la
// déclare (route.request, de type T).
func received[T any](r *http.Request) *T { return r.Context().Value(bodyKey{}).(*T) }

// receive reçoit le corps de la requête et rend celle à passer au gestionnaire, qui
// porte la valeur validée (received) et n'a plus de corps. Un refus est écrit ici ;
// user est le compte de la session, s'il y en a une.
func (s *Server) receive(w http.ResponseWriter, r *http.Request, b *bodyReader, user string) (*http.Request, bool) {
	ctx := r.Context()
	if b != nil {
		v, p := b.read(w, r)
		if p != nil {
			if slices.Contains(auditedCauses, p.cause) {
				kv := []string{"cause", p.cause, "route", b.route, "origin", origin(r)}
				if user != "" {
					kv = append(kv, "user", user)
				}
				s.Audit.Event("request.refused", kv...)
			}
			p.write(w)
			return nil, false
		}
		ctx = context.WithValue(ctx, bodyKey{}, v)
	}
	r = r.WithContext(ctx)
	r.Body = http.NoBody
	return r, true
}

// read rend un pointeur sur la valeur validée, du type de la route, ou le refus.
func (b *bodyReader) read(w http.ResponseWriter, r *http.Request) (any, *problem) {
	if !jsonContent(r.Header) {
		return nil, &problem{code: apiv0.CodeUnsupportedMediaType,
			detail: "Type de contenu attendu : application/json (charset=utf-8 toléré)."}
	}
	if r.ContentLength > b.limit {
		return nil, tooLarge(b.limit)
	}
	raw, err := readAll(http.MaxBytesReader(w, r.Body, b.limit), r.ContentLength, b.limit)
	defer clear(raw)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			// Limite atteinte : celle de la route, ou celle de limitBody si elle est
			// plus basse.
			return nil, tooLarge(min(b.limit, mbe.Limit))
		}
		return nil, &problem{code: apiv0.CodeInvalidBody, cause: causeRead, detail: "Lecture du corps interrompue."}
	}
	// Seule une route d'opération groupée dépasse la taille d'un objet.
	body, refusal := ijson.Canonical(raw, ijson.Options{Bulk: b.limit > MaxObjectBody})
	if refusal != nil {
		p := &problem{code: apiv0.CodeInvalidBody, cause: string(refusal.Cause),
			detail: "Corps JSON refusé : " + refusal.Detail + "."}
		if refusal.Pointer != "" {
			p.fields = []apiv0.FieldError{{Pointer: refusal.Pointer, Detail: refusal.Detail}}
		}
		return nil, p
	}
	defer clear(body)
	if bad := b.val.Validate(body); len(bad) > 0 {
		p := &problem{code: apiv0.CodeInvalidField, detail: "Champ " + bad[0].Pointer + " refusé : " + bad[0].Detail + "."}
		if bad[0].Unknown {
			p.code, p.cause, p.detail = apiv0.CodeInvalidBody, causeUnknownField, "Champ inconnu."
		}
		for _, v := range bad {
			p.fields = append(p.fields, apiv0.FieldError{Pointer: v.Pointer, Detail: v.Detail})
		}
		return nil, p
	}
	v := reflect.New(b.typ)
	if err := json.Unmarshal(body, v.Interface()); err != nil {
		return nil, &problem{code: apiv0.CodeInvalidBody, cause: causeDecode, detail: "Corps non décodé."}
	}
	return v.Interface(), nil
}

// jsonContent : un seul Content-Type, application/json, sans autre paramètre que
// charset=utf-8 (ADR-0041, mise en œuvre, point 3).
func jsonContent(h http.Header) bool {
	ct := h.Values("Content-Type")
	if len(ct) != 1 {
		return false
	}
	mt, params, err := mime.ParseMediaType(ct[0])
	if err != nil || mt != "application/json" {
		return false
	}
	for k, v := range params {
		if k != "charset" || !strings.EqualFold(v, "utf-8") {
			return false
		}
	}
	return true
}

// readAll lit r jusqu'au bout. La longueur annoncée ne sert qu'à réserver la bonne
// taille ; toute zone abandonnée en cours de route est effacée (secrets). r ne rend
// jamais plus de limit octets.
func readAll(r io.Reader, announced, limit int64) ([]byte, error) {
	size := int64(4 << 10)
	if announced >= 0 {
		size = announced
	}
	buf := make([]byte, 0, min(size, limit)+1)
	for {
		if len(buf) == cap(buf) {
			bigger := make([]byte, len(buf), min(2*int64(cap(buf)), limit+1))
			copy(bigger, buf)
			clear(buf)
			buf = bigger
		}
		n, err := r.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if err == io.EOF {
			return buf, nil
		}
		if err != nil {
			return buf, err
		}
	}
}
