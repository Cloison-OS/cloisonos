// SPDX-License-Identifier: BSD-2-Clause

package api

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/Cloison-OS/cloisonos/internal/apiv0"
	"github.com/Cloison-OS/cloisonos/internal/enclaves"
	"github.com/Cloison-OS/cloisonos/internal/naming"
	"github.com/Cloison-OS/cloisonos/internal/schema"
)

// Routes /enclaves et /interfaces, en lecture seule (A46, cloisonos#38). Leur source
// est le fichier d'état des Enclaves, relu à chaque requête (paquet enclaves).
//
//   - Fichier absent (image sans Enclaves, ou création pas encore passée) : les
//     Enclaves par défaut existent toujours, dans un état unknown ; les interfaces ne
//     sont pas connues, et une liste vide ou un 404 affirmerait qu'il n'y en a pas :
//     503 enclaves_unavailable.
//   - Fichier illisible ou invalide : 503 enclaves_unavailable partout.

// Pagination (A32.19).
const (
	defaultLimit = 100
	maxLimit     = 1000
	maxCursor    = 64
)

type enclaveList struct {
	Items      []enclaves.Enclave `json:"items"`
	NextCursor string             `json:"next_cursor,omitempty"`
}

type interfaceList struct {
	Items      []enclaves.Interface `json:"items"`
	NextCursor string               `json:"next_cursor,omitempty"`
}

var nextCursorField = schema.Field{Description: "Curseur de la page suivante, opaque, à rendre dans cursor ; absent à la dernière page.",
	Pattern: schema.Base64URLPattern, MinLength: 1, MaxLength: maxCursor}

func (enclaveList) Schema() schema.Object {
	return schema.Object{Name: "EnclaveList", Description: "Enclaves, triées par identifiant.",
		Fields: map[string]schema.Field{
			"items":       {Description: "Enclaves de la page.", MaxItems: maxLimit},
			"next_cursor": nextCursorField,
		}}
}

func (interfaceList) Schema() schema.Object {
	return schema.Object{Name: "InterfaceList", Description: "Interfaces, triées par nom (ordre des octets).",
		Fields: map[string]schema.Field{
			"items":       {Description: "Interfaces de la page.", MaxItems: maxLimit},
			"next_cursor": nextCursorField,
		}}
}

// query lit les paramètres de requête, dont seuls ceux de allowed sont admis, une
// fois chacun. Sinon : 400 invalid_parameter écrit, ok est faux.
func query(w http.ResponseWriter, r *http.Request, allowed ...string) (q url.Values, ok bool) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeProblem(w, apiv0.CodeInvalidParameter, "Paramètres de requête mal formés.")
		return nil, false
	}
	var fields []apiv0.FieldError
	for k, v := range q {
		switch {
		case !slices.Contains(allowed, k):
			fields = append(fields, apiv0.FieldError{Parameter: k, Detail: "paramètre non admis"})
		case len(v) > 1:
			fields = append(fields, apiv0.FieldError{Parameter: k, Detail: "paramètre répété"})
		}
	}
	if fields == nil {
		return q, true
	}
	slices.SortFunc(fields, func(a, b apiv0.FieldError) int { return strings.Compare(a.Parameter, b.Parameter) })
	detail := "Aucun paramètre admis."
	if len(allowed) > 0 {
		detail = "Paramètres admis, une fois chacun : " + strings.Join(allowed, ", ") + "."
	}
	writeProblem(w, apiv0.CodeInvalidParameter, detail, fields[:min(len(fields), 64)]...)
	return nil, false
}

// page lit limit et cursor ; after : clé du dernier élément déjà rendu. kind entre
// dans le curseur : celui d'une collection ne vaut pas pour une autre.
func page(w http.ResponseWriter, r *http.Request, kind string) (limit int, after string, ok bool) {
	q, ok := query(w, r, paramCursor, paramLimit)
	if !ok {
		return 0, "", false
	}
	bad := func(name, detail string) (int, string, bool) {
		writeProblem(w, apiv0.CodeInvalidParameter, "Paramètre de requête invalide.", apiv0.FieldError{Parameter: name, Detail: detail})
		return 0, "", false
	}
	limit = defaultLimit
	if q.Has(paramLimit) {
		v := q.Get(paramLimit)
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxLimit || strconv.Itoa(n) != v {
			return bad(paramLimit, "entier de 1 à "+strconv.Itoa(maxLimit)+" attendu")
		}
		limit = n
	}
	if q.Has(paramCursor) {
		v := q.Get(paramCursor)
		b, err := base64.RawURLEncoding.Strict().DecodeString(v)
		if after, ok = strings.CutPrefix(string(b), kind+":"); !ok || err != nil || len(v) > maxCursor || after == "" {
			return bad(paramCursor, "curseur rendu par une page précédente attendu")
		}
	}
	return limit, after, true
}

// cut rend la page de items, triés par key (jamais vide), qui suit la clé after, et le curseur de la
// suivante. Le curseur porte une clé, pas un rang : il reste juste si la liste change.
func cut[T any](items []T, kind, after string, limit int, key func(T) string) ([]T, string) {
	items = items[sort.Search(len(items), func(i int) bool { return key(items[i]) > after }):]
	if len(items) <= limit {
		return items, ""
	}
	items = items[:limit]
	return items, base64.RawURLEncoding.EncodeToString([]byte(kind + ":" + key(items[limit-1])))
}

// ref lit la désignation d'un objet dans le chemin ; illisible ou réservée : 400
// écrit, ok est faux.
func ref(w http.ResponseWriter, param, value string, maxID uint32) (out naming.Ref, ok bool) {
	out, err := naming.ParseRef(value, maxID)
	if err == nil {
		return out, true
	}
	code, detail := apiv0.CodeInvalidReference, "Désignation attendue : nom, UUID ou identifiant numérique."
	if errors.Is(err, naming.ErrReserved) {
		code, detail = apiv0.CodeReservedName, "Mot réservé : il ne désigne aucun objet."
	}
	writeProblem(w, code, detail, apiv0.FieldError{Parameter: param, Detail: err.Error()})
	return out, false
}

// enclaveState lit l'état des Enclaves. absent est vrai si le fichier n'existe pas.
// Fichier illisible ou invalide : 503 écrit, ok est faux ; la cause va au journal
// par la route d'état (status.changed), pas au client.
func (s *Server) enclaveState(w http.ResponseWriter) (st *enclaves.State, absent, ok bool) {
	if s.EnclavesFile == "" {
		return enclaves.Absent(), true, true
	}
	st, err := enclaves.Read(s.EnclavesFile)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return enclaves.Absent(), true, true
	case err != nil:
		writeProblem(w, apiv0.CodeEnclavesUnavailable, "État des Enclaves illisible ou invalide.")
		return nil, false, false
	}
	return st, false, true
}

func (s *Server) listEnclaves(w http.ResponseWriter, r *http.Request, a authed) {
	limit, after, ok := page(w, r, "e")
	if !ok {
		return
	}
	st, _, ok := s.enclaveState(w)
	if !ok {
		return
	}
	var resp enclaveList
	resp.Items, resp.NextCursor = cut(st.Enclaves, "e", after, limit,
		func(e enclaves.Enclave) string { return fmt.Sprintf("%05d", e.ID) })
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) getEnclave(w http.ResponseWriter, r *http.Request, a authed) {
	if _, ok := query(w, r); !ok {
		return
	}
	want, ok := ref(w, "enclave", r.PathValue("enclave"), naming.MaxAnchorID)
	if !ok {
		return
	}
	st, _, ok := s.enclaveState(w)
	if !ok {
		return
	}
	// Le fichier d'état ne porte pas encore d'UUID d'Enclave : aucun ne correspond.
	for _, e := range st.Enclaves {
		if want.Matches(e.ID, "", e.Name) {
			writeJSON(w, http.StatusOK, e)
			return
		}
	}
	writeProblem(w, apiv0.CodeNotFound, "Enclave inconnue.")
}

// noInterfaces : aucun fichier d'état, donc aucune interface connue.
const noInterfaces = "Interfaces inconnues : aucun état des Enclaves sur cette appliance."

func (s *Server) listInterfaces(w http.ResponseWriter, r *http.Request, a authed) {
	limit, after, ok := page(w, r, "i")
	if !ok {
		return
	}
	st, absent, ok := s.enclaveState(w)
	if !ok {
		return
	}
	if absent {
		writeProblem(w, apiv0.CodeEnclavesUnavailable, noInterfaces)
		return
	}
	var resp interfaceList
	resp.Items, resp.NextCursor = cut(st.Interfaces, "i", after, limit,
		func(i enclaves.Interface) string { return i.Name })
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) getInterface(w http.ResponseWriter, r *http.Request, a authed) {
	if _, ok := query(w, r); !ok {
		return
	}
	want, ok := ref(w, "interface", r.PathValue("interface"), naming.MaxID)
	if !ok {
		return
	}
	st, absent, ok := s.enclaveState(w)
	if !ok {
		return
	}
	if absent {
		writeProblem(w, apiv0.CodeEnclavesUnavailable, noInterfaces)
		return
	}
	// Le fichier d'état ne porte encore ni UUID ni identifiant numérique
	// d'interface : ces formes sont lues, et ne désignent aucune interface.
	for _, i := range st.Interfaces {
		if want.Kind == naming.ByName && want.Name == i.Name {
			writeJSON(w, http.StatusOK, i)
			return
		}
	}
	writeProblem(w, apiv0.CodeNotFound, "Interface inconnue.")
}
