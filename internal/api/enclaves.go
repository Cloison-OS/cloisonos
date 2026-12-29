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

// Routes /enclaves et /interfaces (A46, cloisonos#38), en lecture seule ici ; les cases
// des interfaces se modifient par network.go. Leur source est le fichier d'état des Enclaves, relu à chaque requête (paquet enclaves).
//
//   - Fichier absent (image sans Enclaves, ou création pas encore passée) : les
//     Enclaves par défaut existent toujours, dans un état unknown ; les interfaces ne
//     sont pas connues, et une liste vide ou un 404 affirmerait qu'il n'y en a pas :
//     503 enclaves_unavailable.
//   - Fichier d'un autre démarrage (boot_id) : il ne dit rien de celui-ci, donc comme
//     un fichier absent.
//   - Fichier illisible ou invalide : 503 enclaves_unavailable partout.
//   - UUID demandé qui ne correspond à aucun objet, alors que l'API ne connaît pas
//     celui de tous : 503 plutôt qu'un 404, qu'un client qui a l'UUID pour clé
//     (Terraform) lirait comme une suppression.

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

// enclaveState lit l'état des Enclaves. Sans constat pour ce démarrage (fichier absent
// ou périmé), missing dit pourquoi les interfaces ne sont pas connues. Fichier illisible
// ou invalide : 503 écrit, ok est faux ; la cause va au journal par la route d'état
// (status.changed), pas au client.
func (s *Server) enclaveState(w http.ResponseWriter) (st *enclaves.State, missing string, ok bool) {
	if s.EnclavesFile == "" {
		return enclaves.Absent(), noState, true
	}
	st, err := enclaves.Read(s.EnclavesFile, s.BootID)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return enclaves.Absent(), noState, true
	case errors.Is(err, enclaves.ErrStale):
		return enclaves.Absent(), staleState, true
	case err != nil:
		writeProblem(w, apiv0.CodeEnclavesUnavailable, "État des Enclaves illisible ou invalide.")
		return nil, "", false
	}
	return st, "", true
}

// Interfaces non connues.
const (
	noState    = "Interfaces inconnues : aucun état des Enclaves sur cette appliance."
	staleState = "Interfaces inconnues : l'état des Enclaves date d'un autre démarrage."
)

// notFound répond qu'aucun objet ne correspond à want ; partial : l'API ne connaît pas
// l'UUID de tous les objets, et ne peut donc pas affirmer que celui-ci n'existe pas.
func notFound(w http.ResponseWriter, want naming.Ref, partial bool, detail string) {
	if want.Kind == naming.ByUUID && partial {
		writeProblem(w, apiv0.CodeEnclavesUnavailable, "UUID introuvable, mais l'état des Enclaves ne les donne pas tous.")
		return
	}
	writeProblem(w, apiv0.CodeNotFound, detail)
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
	if e := s.enclave(w, r); e != nil {
		writeJSON(w, http.StatusOK, e)
	}
}

// enclave rend l'Enclave que désigne le chemin ; nil : refus écrit.
func (s *Server) enclave(w http.ResponseWriter, r *http.Request) *enclaves.Enclave {
	want, ok := ref(w, "enclave", r.PathValue("enclave"), naming.MaxAnchorID)
	if !ok {
		return nil
	}
	st, _, ok := s.enclaveState(w)
	if !ok {
		return nil
	}
	e, partial := findEnclave(st, want)
	if e == nil {
		notFound(w, want, partial, "Enclave inconnue.")
	}
	return e
}

// findEnclave cherche une Enclave ; partial : l'UUID de l'une d'elles n'est pas connu.
func findEnclave(st *enclaves.State, want naming.Ref) (e *enclaves.Enclave, partial bool) {
	for i, e := range st.Enclaves {
		if want.Matches(e.ID, e.UUID, e.Name) {
			return &st.Enclaves[i], false
		}
		partial = partial || e.UUID == ""
	}
	return nil, partial
}

func (s *Server) listInterfaces(w http.ResponseWriter, r *http.Request, a authed) {
	limit, after, ok := page(w, r, "i")
	if !ok {
		return
	}
	st, missing, ok := s.enclaveState(w)
	if !ok {
		return
	}
	if missing != "" {
		writeProblem(w, apiv0.CodeEnclavesUnavailable, missing)
		return
	}
	s.blocks(st.Interfaces)
	var resp interfaceList
	resp.Items, resp.NextCursor = cut(st.Interfaces, "i", after, limit,
		func(i enclaves.Interface) string { return i.Name })
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) getInterface(w http.ResponseWriter, r *http.Request, a authed) {
	if _, ok := query(w, r); !ok {
		return
	}
	i := s.iface(w, r)
	if i == nil {
		return
	}
	s.blocks(i)
	if i[0].Spec != nil {
		w.Header().Set("ETag", etag(i[0].Name, i[0].Spec))
	}
	writeJSON(w, http.StatusOK, i[0])
}

// iface rend l'interface que désigne le chemin, seule dans une liste ; nil : refus écrit.
func (s *Server) iface(w http.ResponseWriter, r *http.Request) []enclaves.Interface {
	want, ok := ref(w, "interface", r.PathValue("interface"), naming.MaxID)
	if !ok {
		return nil
	}
	st, missing, ok := s.enclaveState(w)
	if !ok {
		return nil
	}
	if missing != "" {
		writeProblem(w, apiv0.CodeEnclavesUnavailable, missing)
		return nil
	}
	// Une interface n'a pas d'identifiant numérique : cette forme n'en désigne aucune.
	// Les interfaces d'une Enclave en échec ou sans constat ne sont pas toutes relevées.
	partial := slices.ContainsFunc(st.Enclaves, func(e enclaves.Enclave) bool { return e.Status.State != enclaves.Up })
	for n, i := range st.Interfaces {
		if want.Kind != naming.ByID && want.Matches(0, i.UUID, i.Name) {
			return st.Interfaces[n : n+1]
		}
		partial = partial || i.UUID == ""
	}
	notFound(w, want, partial, "Interface inconnue.")
	return nil
}
