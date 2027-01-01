// SPDX-License-Identifier: BSD-2-Clause

package api

import (
	"net/http"
	"strings"

	"github.com/Cloison-OS/cloisonos/internal/apiv0"
	"github.com/Cloison-OS/cloisonos/internal/authd"
	"github.com/Cloison-OS/cloisonos/internal/enclaves"
	"github.com/Cloison-OS/cloisonos/internal/naming"
	"github.com/Cloison-OS/cloisonos/internal/netclass"
	"github.com/Cloison-OS/cloisonos/internal/openapi"
	"github.com/Cloison-OS/cloisonos/internal/schema"
	"github.com/Cloison-OS/cloisonos/internal/status"
)

// route déclare une route de l'API : le routeur l'enregistre (Handler) et la
// spécification OpenAPI en est produite (OpenAPI), depuis cette seule table. Les
// codes d'erreur communs se déduisent de la déclaration (corps, session,
// paramètres de chemin, méthode) ; errors ne porte que ceux propres à la route.
type route struct {
	method, path string // path : relatif à apiv0.Base, motif du ServeMux
	id, summary  string
	description  string
	tag          string
	// Un seul des trois gestionnaires : public (aucune session), session (session
	// exigée, par withSession) ou optional (publique, réponse plus complète avec une
	// session, par withOptionalSession ; nil : sans session). La sécurité de la
	// spécification s'en déduit.
	public   func(*Server, http.ResponseWriter, *http.Request)
	session  func(*Server, http.ResponseWriter, *http.Request, authed)
	optional func(*Server, http.ResponseWriter, *http.Request, *authed)
	// request : prototype du corps reçu (nil : aucun) ; maxBody : sa limite.
	request any
	maxBody int64
	// status : statut de la réponse réussie ; response : prototype de son corps
	// (nil : aucun corps) ; headers : en-têtes de cette réponse (components/headers).
	status   int
	response any
	okDesc   string
	headers  []string
	errors   []string
	// query : paramètres de requête admis (queryParams) ; tout autre reçoit 400
	// invalid_parameter, à déclarer dans errors.
	query []string
	// conditional : modification qui exige If-Match, déclaré dans la spécification.
	conditional bool
	// anonymous : prototype du corps rendu sans session (optional) ; others : autres
	// réponses qui ne sont pas des erreurs RFC 9457, par statut.
	anonymous any
	others    []otherResponse
}

// otherResponse : réponse de plus d'une route, hors erreurs RFC 9457. body : même
// corps que la réponse réussie ; sinon aucun.
type otherResponse struct {
	status  int
	desc    string
	headers []string
	body    bool
	// response : prototype d'un autre corps que celui de la réponse réussie.
	response any
}

// params rend les paramètres du chemin ({enclave}…), dans l'ordre.
func (rt route) params() []string {
	var out []string
	for _, seg := range strings.Split(rt.path, "/") {
		if p, ok := strings.CutPrefix(seg, "{"); ok {
			out = append(out, strings.TrimSuffix(p, "}"))
		}
	}
	return out
}

// codes rend tous les codes d'erreur que la route peut rendre, dans l'ordre de
// apiv0.Codes.
func (rt route) codes() []string {
	set := map[string]bool{apiv0.CodePayloadTooLarge: true, apiv0.CodeInvalidHeader: true, apiv0.CodeNotInitialized: true}
	if rt.request != nil {
		set[apiv0.CodeInvalidBody], set[apiv0.CodeInvalidField], set[apiv0.CodeUnsupportedMediaType] = true, true, true
	}
	if rt.session != nil || rt.optional != nil {
		set[apiv0.CodeUnauthenticated], set[apiv0.CodeInvalidToken] = true, true
		if !safeMethod(rt.method) {
			set[apiv0.CodeCSRFFailed] = true
		}
	}
	if len(rt.params()) > 0 {
		set[apiv0.CodeInvalidReference], set[apiv0.CodeReservedName], set[apiv0.CodeNotFound] = true, true, true
	}
	if rt.conditional {
		set[apiv0.CodePreconditionRequired], set[apiv0.CodePreconditionFailed] = true, true
	}
	for _, c := range rt.errors {
		set[c] = true
	}
	var out []string
	for _, c := range apiv0.Codes() {
		if set[c] {
			out = append(out, c)
		}
	}
	return out
}

// handler rend le gestionnaire de la route pour s. Le corps est reçu et validé ici,
// après l'authentification s'il en faut une ; le gestionnaire n'en voit que la valeur
// validée (received).
func (rt route) handler(s *Server) http.HandlerFunc {
	body := newBodyReader(rt)
	if rt.session != nil {
		return s.withSession(func(w http.ResponseWriter, r *http.Request, a authed) {
			if r, ok := s.receive(w, r, body, a.sess.User); ok {
				rt.session(s, w, r, a)
			}
		})
	}
	if rt.optional != nil {
		return s.withOptionalSession(func(w http.ResponseWriter, r *http.Request, a *authed) {
			user := ""
			if a != nil {
				user = a.sess.User
			}
			if r, ok := s.receive(w, r, body, user); ok {
				rt.optional(s, w, r, a)
			}
		})
	}
	return func(w http.ResponseWriter, r *http.Request) {
		if r, ok := s.receive(w, r, body, ""); ok {
			rt.public(s, w, r)
		}
	}
}

// safeMethod : méthode sûre (RFC 9110 § 9.2.1), sans jeton anti-CSRF.
func safeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

// Étiquettes des opérations.
const (
	tagSession    = "session"
	tagStatus     = "status"
	tagAutomatic  = "automatic"
	tagEnclaves   = "enclaves"
	tagNetwork    = "network"
	tagPerimeters = "perimeters"
	tagSpec       = "openapi"
)

// routes : toutes les routes de l'API v0 (référentiel des routes, § 7).
var routes = []route{
	{method: "POST", path: apiv0.PathSession, id: "createSession", tag: tagSession,
		summary: "Ouvrir une session",
		description: "Compte local membre de cloison-admin, phrase de passe, puis code TOTP ou code de secours (A15). " +
			"Échecs indistincts, quel que soit le motif, avec un délai plancher commun (1,5 s) ; 10 échecs par 5 min " +
			"par origine et par compte, puis 429 avec Retry-After ; chaque essai est réservé avant sa vérification, " +
			"si bien qu'en rafale simultanée aucun essai au-delà de la limite n'est vérifié (429 aussitôt, cloisonos#70). " +
			"Le compte initial est toujours refusé (ADR-0018). " +
			"Transport bearer (défaut) : jeton dans le corps. Transport cookie (interface web, A33) : cookie " +
			SessionCookie + " et csrf_token dans le corps, aucun jeton.",
		public: (*Server).login, request: loginRequest{}, maxBody: MaxSessionBody,
		status: http.StatusCreated, response: loginResponse{}, okDesc: "Session ouverte.", headers: []string{hdrSetCookie},
		errors: []string{apiv0.CodeAuthenticationFailed, apiv0.CodeTooManyAttempts,
			apiv0.CodeAuthUnavailable}},
	{method: "DELETE", path: apiv0.PathSession, id: "deleteSession", tag: tagSession,
		summary:     "Fermer la session",
		description: "Ferme la session présentée. Par cookie : " + CSRFHeader + " exigé, cookie effacé (Max-Age=0).",
		session:     (*Server).logout, status: http.StatusNoContent, okDesc: "Session fermée.",
		headers: []string{hdrSetCookie}},
	{method: "GET", path: apiv0.PathWhoami, id: "getWhoami", tag: tagSession,
		summary:     "Identité de la session",
		description: "Compte, second facteur et échéance de la session ; par cookie, le jeton anti-CSRF en plus.",
		session:     (*Server).whoami, status: http.StatusOK, response: whoamiResponse{}, okDesc: "Session en cours."},
	{method: "GET", path: apiv0.PathStatus, id: "getStatus", tag: tagStatus,
		summary: "État de l'appliance",
		description: "Route publique (A38.2), pour les sondes des passerelles et des répartiteurs de charge. Sans session : " +
			"état minimal (StatusPublic : état global, nom court, état de chaque composant). Avec une session : le détail " +
			"(Status). Une session présentée mais inconnue, expirée ou mal formée reçoit 401, jamais l'état minimal. " +
			"État relevé en arrière-plan toutes les 10 s : une requête ne déclenche aucune sonde. " +
			"État unhealthy : 503 avec le corps JSON de l'état (application/json) et Retry-After: 30, distinct de " +
			"503 not_initialized (application/problem+json, code). Réglages de l'exploitant : status.unhealthy_code " +
			"(503 par défaut, ou 200) et status.public (true par défaut ; false : 204 sans corps à toute requête sans session).",
		optional: (*Server).status, status: http.StatusOK, response: status.Status{}, anonymous: status.Public{},
		okDesc: "État healthy ou degraded ; état unhealthy aussi si status.unhealthy_code vaut 200.",
		others: []otherResponse{
			{status: http.StatusNoContent, desc: "Requête sans session, état minimal désactivé (status.public à false)."},
			{status: http.StatusServiceUnavailable, body: true, headers: []string{hdrRetryAfter},
				desc: "application/json : état unhealthy, corps de l'état."},
		}},
	{method: "GET", path: apiv0.PathEnclaves, id: "listEnclaves", tag: tagEnclaves,
		summary: "Enclaves",
		description: "Enclaves, triées par identifiant : system (0), mgmt (1) et edge (2) y sont toujours (ADR-0025). Lecture " +
			"seule. Sans constat depuis le démarrage (image sans Enclaves, ou création pas encore passée), leur état est unknown.",
		session: (*Server).listEnclaves, status: http.StatusOK, response: enclaveList{}, okDesc: "Enclaves.",
		query: []string{paramLimit, paramCursor}, errors: []string{apiv0.CodeInvalidParameter, apiv0.CodeEnclavesUnavailable}},
	{method: "GET", path: apiv0.PathEnclave, id: "getEnclave", tag: tagEnclaves,
		summary: "Une Enclave",
		description: "Enclave désignée par son nom, son UUID (forme longue ou courte) ou son identifiant numérique. UUID sans " +
			"correspondance : 404 si l'API connaît celui de toutes les Enclaves, 503 enclaves_unavailable sinon.",
		session: (*Server).getEnclave, status: http.StatusOK, response: enclaves.Enclave{}, okDesc: "Enclave.",
		errors: []string{apiv0.CodeInvalidParameter, apiv0.CodeEnclavesUnavailable}},
	{method: "GET", path: apiv0.PathInterfaces, id: "listInterfaces", tag: tagEnclaves,
		summary: "Interfaces",
		description: "Interfaces de toutes les Enclaves, liens entre Enclaves compris, triées par nom. Lecture seule. Sans constat " +
			"depuis le démarrage, les interfaces ne sont pas connues : 503 enclaves_unavailable, jamais une liste vide. " +
			"spec manque si les cases ne sont pas connues.",
		session: (*Server).listInterfaces, status: http.StatusOK, response: interfaceList{}, okDesc: "Interfaces.",
		query: []string{paramLimit, paramCursor}, errors: []string{apiv0.CodeInvalidParameter, apiv0.CodeEnclavesUnavailable}},
	{method: "GET", path: apiv0.PathInterface, id: "getInterface", tag: tagEnclaves,
		summary: "Une interface",
		description: "Interface désignée par son nom ou son UUID (forme longue ou courte). Une interface n'a pas d'identifiant " +
			"numérique : cette forme, bien écrite, reçoit 404. UUID sans correspondance : 404 si toutes les Enclaves sont en place " +
			"et l'UUID de toutes les interfaces connu, 503 enclaves_unavailable sinon.",
		session: (*Server).getInterface, status: http.StatusOK, response: enclaves.Interface{}, okDesc: "Interface ; ETag si spec y est.",
		headers: []string{hdrETag},
		errors:  []string{apiv0.CodeInvalidParameter, apiv0.CodeEnclavesUnavailable}},
	{method: "PATCH", path: apiv0.PathInterface, id: "updateInterface", tag: tagNetwork,
		summary: "Modifier une interface",
		description: "Classes de sources que l'interface refuse en entrée (ADR-0037) et adressage. Un champ absent du corps garde sa valeur " +
			"(RFC 7396). La configuration est enregistrée, puis appliquée ; cocher une case coupe les connexions qu'elle refuse. " +
			applyDescription + " Avertissements sans blocage : status.warnings. " + addressingDescription,
		session: (*Server).patchInterface, request: interfacePatch{}, maxBody: MaxObjectBody, conditional: true,
		status: http.StatusOK, response: enclaves.Interface{}, okDesc: "Interface modifiée.", headers: []string{hdrETag},
		query: []string{paramDryRun}, errors: []string{apiv0.CodeInvalidParameter, apiv0.CodeReadOnly, apiv0.CodeConfirmationRefused, apiv0.CodeConflict,
			apiv0.CodeEnclavesUnavailable, apiv0.CodeConfigUnavailable}},
	{method: "PUT", path: apiv0.PathInterface, id: "replaceInterface", tag: tagNetwork,
		summary: "Remplacer la configuration d'une interface",
		description: "Comme PATCH, avec tout spec : voie des automates. Un corps identique à la configuration en place ne change rien. " +
			applyDescription + " " + addressingDescription,
		session: (*Server).putInterface, request: interfacePut{}, maxBody: MaxObjectBody, conditional: true,
		status: http.StatusOK, response: enclaves.Interface{}, okDesc: "Interface modifiée.", headers: []string{hdrETag},
		query: []string{paramDryRun}, errors: []string{apiv0.CodeInvalidParameter, apiv0.CodeReadOnly, apiv0.CodeConflict, apiv0.CodeEnclavesUnavailable, apiv0.CodeConfigUnavailable}},
	{method: "GET", path: apiv0.PathAliases, id: "listAliases", tag: tagNetwork,
		summary: "Alias d'une Enclave",
		description: "Alias lisibles depuis l'Enclave, triés par nom. Ceux de la plateforme (RFC_…, NET_…, SYS_…) sont à system et " +
			"partagés : les autres Enclaves les lisent sans pouvoir les modifier.",
		session: (*Server).listAliases, status: http.StatusOK, response: aliasList{}, okDesc: "Alias.",
		query: []string{paramLimit, paramCursor}, errors: []string{apiv0.CodeInvalidParameter, apiv0.CodeEnclavesUnavailable, apiv0.CodeConfigUnavailable}},
	{method: "GET", path: apiv0.PathAlias, id: "getAlias", tag: tagNetwork,
		summary:     "Un alias",
		description: "Alias désigné par son nom. Ceux de la plateforme n'ont ni UUID ni identifiant : ces formes, bien écrites, reçoivent 404.",
		session:     (*Server).getAlias, status: http.StatusOK, response: alias{}, okDesc: "Alias.", headers: []string{hdrETag},
		errors: []string{apiv0.CodeInvalidParameter, apiv0.CodeEnclavesUnavailable, apiv0.CodeConfigUnavailable}},
	{method: "PATCH", path: apiv0.PathAlias, id: "updateAlias", tag: tagNetwork,
		summary: "Modifier un alias",
		description: "Remplace tous les membres (spec), ou revient aux valeurs d'origine (reset) : l'un des deux. Seuls les groupes " +
			"NET_… et SYS_…, hors NET_PUBLIC, se modifient, depuis system. " + applyDescription,
		session: (*Server).patchAlias, request: aliasPatch{}, maxBody: MaxObjectBody, conditional: true,
		status: http.StatusOK, response: alias{}, okDesc: "Alias modifié.", headers: []string{hdrETag},
		query: []string{paramDryRun}, errors: []string{apiv0.CodeInvalidParameter, apiv0.CodeReadOnly, apiv0.CodeEnclavesUnavailable, apiv0.CodeConfigUnavailable}},
	{method: "GET", path: apiv0.PathPerimeters, id: "listPerimeters", tag: tagPerimeters,
		summary:     "Perimeters d'une Enclave",
		description: "Triés par identifiant. default (0) existe toujours : en lecture seule, il dit que tout est refusé.",
		session:     (*Server).listPerimeters, status: http.StatusOK, response: perimeterList{}, okDesc: "Perimeters.",
		query: []string{paramLimit, paramCursor}, errors: perimeterErrors},
	{method: "POST", path: apiv0.PathPerimeters, id: "createPerimeter", tag: tagPerimeters,
		summary:     "Créer un Perimeter",
		description: "mgmt et system n'ont que default : 403 read_only. " + perimeterDescription,
		session:     (*Server).createPerimeter, request: perimeterCreate{}, maxBody: MaxObjectBody,
		status: http.StatusCreated, response: perimeter{}, okDesc: "Perimeter créé.", headers: []string{hdrETag, hdrLocation},
		others: []otherResponse{{status: http.StatusOK, desc: "Essai (dry_run) : admis, rien n'est écrit.", headers: []string{hdrETag}, body: true}},
		query:  []string{paramDryRun}, errors: append([]string{apiv0.CodeReadOnly, apiv0.CodeReservedName, apiv0.CodeAlreadyExists, apiv0.CodeConflict, apiv0.CodeLimitExceeded}, perimeterErrors...)},
	{method: "GET", path: apiv0.PathPerimeter, id: "getPerimeter", tag: tagPerimeters,
		summary: "Un Perimeter", description: "Tunnels et interfaces y sont rendus par leur nom.",
		session: (*Server).getPerimeter, status: http.StatusOK, response: perimeter{}, okDesc: "Perimeter ; ETag, sauf pour default.",
		headers: []string{hdrETag}, errors: perimeterErrors},
	{method: "PATCH", path: apiv0.PathPerimeter, id: "updatePerimeter", tag: tagPerimeters,
		summary:     "Modifier un Perimeter",
		description: "Un champ absent garde sa valeur ; un tableau est remplacé en entier. " + perimeterDescription,
		session:     (*Server).patchPerimeter, request: perimeterPatch{}, maxBody: MaxObjectBody, conditional: true,
		status: http.StatusOK, response: perimeter{}, okDesc: "Perimeter modifié.", headers: []string{hdrETag},
		query: []string{paramDryRun}, errors: append([]string{apiv0.CodeReadOnly, apiv0.CodeAlreadyExists, apiv0.CodeConflict, apiv0.CodeLimitExceeded}, perimeterErrors...)},
	{method: "PUT", path: apiv0.PathPerimeter, id: "replacePerimeter", tag: tagPerimeters,
		summary:     "Remplacer un Perimeter",
		description: "Comme PATCH, avec le nom et toute la déclaration : voie des automates. Un corps identique ne change rien. " + perimeterDescription,
		session:     (*Server).putPerimeter, request: perimeterPut{}, maxBody: MaxObjectBody, conditional: true,
		status: http.StatusOK, response: perimeter{}, okDesc: "Perimeter modifié.", headers: []string{hdrETag},
		query: []string{paramDryRun}, errors: append([]string{apiv0.CodeReadOnly, apiv0.CodeAlreadyExists, apiv0.CodeConflict, apiv0.CodeLimitExceeded}, perimeterErrors...)},
	{method: "DELETE", path: apiv0.PathPerimeter, id: "deletePerimeter", tag: tagPerimeters,
		summary:     "Supprimer un Perimeter",
		description: "Ses règles, ses routes et ses connexions disparaissent en quelques secondes, dans la minute au plus tard ; ses tunnels restent montés.",
		session:     (*Server).deletePerimeter, conditional: true, status: http.StatusNoContent, okDesc: "Perimeter supprimé.",
		others: []otherResponse{{status: http.StatusOK, desc: "Essai (dry_run) : ce que la suppression couperait.", response: perimeterDeletion{}}},
		query:  []string{paramDryRun}, errors: append([]string{apiv0.CodeReadOnly}, perimeterErrors...)},
	{method: "GET", path: apiv0.PathPerimeterAuto, id: "listPerimeterAutomatic", tag: tagAutomatic,
		summary:     "Objets automatiques d'un Perimeter",
		description: "Règles et routes que la plateforme en déduit, en lecture seule ; pour default, ce que le jeu de l'Enclave refuse en son nom.",
		session:     (*Server).perimeterAutomatic, status: http.StatusOK, response: perimeterAutomatic{}, okDesc: "Objets automatiques.",
		errors: perimeterErrors},
	{method: "GET", path: apiv0.PathAutomatic, id: "listAutomatic", tag: tagAutomatic,
		summary:     "Objets automatiques de toutes les Enclaves",
		description: "Alias et règles en lecture seule, regroupés par parent (ADR-0034), et règles de chaque Enclave (rules). Aucun paramètre de requête admis.",
		session:     (*Server).automatic, status: http.StatusOK, response: automaticResponse{}, okDesc: "Objets automatiques.",
		errors: []string{apiv0.CodeInvalidParameter, apiv0.CodeEnclavesUnavailable}},
	{method: "GET", path: apiv0.PathEnclaveAutomatic, id: "listEnclaveAutomatic", tag: tagAutomatic,
		summary: "Objets automatiques d'une Enclave",
		description: "Enclave désignée par son nom, son UUID (forme longue ou courte) ou son identifiant numérique (A32.1). " +
			"rules : ses règles, dans l'ordre d'évaluation.",
		session: (*Server).automatic, status: http.StatusOK, response: automaticResponse{}, okDesc: "Objets automatiques.",
		errors: []string{apiv0.CodeInvalidParameter, apiv0.CodeEnclavesUnavailable}},
	{method: "GET", path: apiv0.PathTunnelAutomatic, id: "listTunnelAutomatic", tag: tagAutomatic,
		summary:     "Objets automatiques d'un tunnel",
		description: "Enclave et tunnel désignés chacun par son nom, son UUID ou son identifiant numérique (A32.1).",
		session:     (*Server).automatic, status: http.StatusOK, response: automaticResponse{}, okDesc: "Objets automatiques.",
		errors: []string{apiv0.CodeInvalidParameter}},
	{method: "GET", path: apiv0.PathOpenAPI, id: "getOpenAPI", tag: tagSpec,
		summary: "Spécification OpenAPI de l'API",
		description: "Ce document, tel qu'il est versionné dans le dépôt (apispec/openapi.json), Flex comme Locked, " +
			"après authentification (A32.21).",
		session: (*Server).spec, status: http.StatusOK, response: openAPIDocument{}, okDesc: "Spécification OpenAPI 3.1."},
}

// perimeterErrors : erreurs communes aux routes des Perimeters.
var perimeterErrors = []string{apiv0.CodeInvalidParameter, apiv0.CodeEnclavesUnavailable, apiv0.CodeConfigUnavailable}

const perimeterDescription = "Enregistré d'un bloc, puis contrôlé de nouveau et appliqué en quelques secondes, dans la minute au plus tard (status.application). Un changement " +
	"qui touche le trafic coupe les connexions de ce Perimeter, pas celles des autres. 400 : le corps est fautif à lui seul ; 409 : il se heurte à " +
	"un autre objet. ?dry_run=true contrôle tout sans rien écrire."

const applyDescription = "status.application dit où en est l'application : un échec n'annule pas la modification, il est rejoué. " +
	"?dry_run=true contrôle tout sans rien écrire."

const addressingDescription = "Adressage : appliqué en quelques secondes, dans la minute au plus tard (status.addressing). Sur une interface d'administration, il est à " +
	"l'essai : l'API redémarre avec ses nouvelles adresses, et sans confirmation (PATCH, confirm à true) par la nouvelle adresse avant " +
	"status.addressing.deadline, ou après un redémarrage, l'adressage précédent revient de lui-même."

// aliasPattern : nom d'un alias de la plateforme.
const aliasPattern = `^[A-Z][A-Z0-9_]{0,30}$`

// Paramètres de chemin et désignation qu'ils admettent (A32.1 à A32.4).
var pathParams = map[string]pathParam{
	"enclave": {"AnchorRef", "Enclave : nom, UUID (forme longue ou courte, casse indifférente) ou identifiant numérique (0 à 65 535)."},
	"alias":   {"AliasRef", "Alias : nom."},
	"interface": {"ObjectRef", "Interface : nom, UUID (forme longue ou courte, casse indifférente) ou identifiant numérique " +
		"(0 à 4 294 967 295)."},
	"perimeter": {"AnchorRef", "Perimeter de l'Enclave : nom, UUID (forme longue ou courte, casse indifférente) ou identifiant numérique (0 à 65 535)."},
	"tunnel":    {"AnchorRef", "Tunnel de l'Enclave : nom, UUID (forme longue ou courte, casse indifférente) ou identifiant numérique (0 à 65 535)."},
}

// pathParam : composant du schéma d'un paramètre de chemin, et sa description.
type pathParam struct{ schema, desc string }

// Paramètres de requête des collections (A32.19).
const (
	paramLimit  = "limit"
	paramCursor = "cursor"
	paramDryRun = "dry_run" // de toute écriture (A32)
)

var queryParams = map[string]*openapi.Parameter{
	paramLimit: {Name: paramLimit, In: "query", Description: "Nombre d'éléments au plus par page (A32.19).",
		Schema: &schema.Schema{Type: "integer", Minimum: schema.Int(1), Maximum: schema.Int(maxLimit), Default: defaultLimit}},
	paramCursor: {Name: paramCursor, In: "query", Description: "Page suivante : next_cursor de la page précédente. Opaque ; " +
		"reste juste si la collection change entre deux pages.",
		Schema: &schema.Schema{Type: "string", Pattern: schema.Base64URLPattern, MinLength: 1, MaxLength: maxCursor}},
	paramDryRun: {Name: paramDryRun, In: "query", Description: "true : tout est contrôlé, rien n'est écrit ni appliqué.",
		Schema: &schema.Schema{Type: "boolean", Default: false}},
}

// refSchema : schéma d'une désignation (identifiant de 0 à maxID), depuis les motifs
// du paquet naming.
func refSchema(what string, maxID uint32, bounds string) *schema.Schema {
	return &schema.Schema{Type: "string", Description: "Désignation d'un objet " + what + " : " +
		"nom, UUID ou identifiant numérique (A32.1 à A32.4). Les trois formes ne se recouvrent jamais.",
		MinLength: 1, MaxLength: 36,
		AnyOf: []*schema.Schema{
			{Title: "nom", Pattern: naming.NamePattern, Not: &schema.Schema{Enum: naming.Reserved()},
				Description: "Minuscules, chiffres, « - » et « _ », commence par une lettre, 31 caractères au plus ; " +
					"jamais un mot réservé (400 reserved_name)."},
			{Title: "UUID, forme longue", Pattern: naming.UUIDLongPattern},
			{Title: "UUID, forme courte", Pattern: naming.UUIDShortPattern},
			{Title: "identifiant numérique", Pattern: naming.IDPattern(maxID),
				Description: "Décimal sans zéro de tête, " + bounds + "."},
		}}
}

// Schémas des types de l'API (paquet schema, ADR-0041).

func (loginRequest) Schema() schema.Object {
	return schema.Object{Name: "SessionRequest", Description: "Ouverture de session (A15, A33).",
		Fields: map[string]schema.Field{
			// Bornes et caractères de cloison-authd (paquet authd), en octets : ce que le
			// schéma admet, le helper le lit en entier, sans troncature. Un compte ne se
			// décrit que par sa forme, la même qu'il existe ou non.
			"user": {Description: "Compte local, membre de cloison-admin (32 octets au plus).", MinLength: 1,
				MaxLength: authd.UserMax, Pattern: `^[A-Za-z0-9_][A-Za-z0-9_.-]*$`},
			"password": {Description: "Phrase de passe (256 octets UTF-8 au plus, sans caractère de contrôle). " +
				"Jamais journalisée.", MinLength: 1, MaxLength: authd.PassMax, Pattern: `^[^\x00-\x1f\x7f]*$`},
			"code": {Description: "Code TOTP à 6 chiffres, ou code de secours, espaces admis (64 octets au plus).",
				MinLength: 1, MaxLength: authd.CodeMax, Pattern: `^[0-9A-Za-z ]*$`},
			"transport": {Description: "Transport de la session : bearer (jeton dans le corps) ou cookie (interface web).",
				Enum: []string{transportBearer, transportCookie}, Optional: true, Default: transportBearer},
		}}
}

var secondFactorField = schema.Field{Description: "Second facteur de la session : totp, ou recovery (code de secours).",
	Enum: []string{"totp", "recovery"}}

var tokenField = schema.Field{Pattern: `^[A-Za-z0-9_-]{43}$`}

func (loginResponse) Schema() schema.Object {
	f := func(fl schema.Field, d string) schema.Field { fl.Description = d; return fl }
	return schema.Object{Name: "SessionResponse", Description: "Session ouverte ; token ou csrf_token selon le transport.",
		Fields: map[string]schema.Field{
			"token": f(tokenField, "Jeton Bearer (32 octets aléatoires en base64url) ; transport bearer seulement. "+
				"Valable 15 min par défaut, 60 au plus, non renouvelable."),
			"csrf_token":          f(tokenField, "Jeton anti-CSRF, à joindre en "+CSRFHeader+" ; transport cookie seulement."),
			"expires_at":          {Description: "Échéance de la session, UTC."},
			"second_factor":       secondFactorField,
			"recovery_codes_left": {Description: "Codes de secours restants ; présent après un code de secours.", Min: schema.Int(0)},
		}}
}

func (whoamiResponse) Schema() schema.Object {
	f := func(fl schema.Field, d string) schema.Field { fl.Description = d; return fl }
	return schema.Object{Name: "Whoami", Description: "Identité de la session en cours.",
		Fields: map[string]schema.Field{
			"user":                {Description: "Compte de la session."},
			"second_factor":       secondFactorField,
			"recovery_codes_left": {Description: "Codes de secours restants ; présent si la session s'est ouverte par l'un d'eux.", Min: schema.Int(0)},
			"expires_at":          {Description: "Échéance de la session, UTC."},
			"csrf_token":          f(tokenField, "Jeton anti-CSRF ; session par cookie seulement (page rechargée)."),
		}}
}

func (automaticResponse) Schema() schema.Object {
	return schema.Object{Name: "AutomaticList", Description: "Objets automatiques, regroupés par parent.",
		Fields: map[string]schema.Field{
			"parents": {Description: "Parents, triés par identifiant numérique.", MaxItems: 65536},
			"rules": {Description: "Règles que la plateforme pose dans chaque Enclave en place, dans l'ordre d'évaluation ; absent " +
				"pour un tunnel, et si l'outil de création n'a rien publié depuis le démarrage.", MaxItems: 65536},
		}}
}

func (automaticRule) Schema() schema.Object {
	return schema.Object{Name: "AutomaticRule", Description: "Règle pf automatique, en lecture seule.",
		Fields: map[string]schema.Field{
			"enclave":   {Description: "Enclave de la règle."},
			"order":     {Description: "Rang dans le jeu de l'Enclave.", Min: schema.Int(1)},
			"section":   {Description: "ether : filtrage Ethernet ; nat ; filter : filtrage IP. Évaluées dans cet ordre.", Enum: []string{"ether", "nat", "filter"}},
			"origin":    {Description: "Ce qui a produit la règle : liste ouverte."},
			"reason":    {Description: "Raison de la règle, pour un humain."},
			"interface": {Description: "Interface qu'elle vise ; absente si elle vaut pour toutes."},
			"text":      {Description: "Texte pf."},
			"read_only": {Description: "Toujours vrai."},
		}}
}

func (alias) Schema() schema.Object {
	return schema.Object{Name: "Alias", Description: "Groupe de réseaux (ADR-0037).",
		Fields: map[string]schema.Field{
			"name":        {Description: "Nom de l'alias.", Pattern: aliasPattern},
			"description": {Description: "Description."},
			"shared":      {Description: "Alias de system, lisible depuis toutes les Enclaves."},
			"read_only":   {Description: "Non modifiable, du moins depuis l'Enclave désignée."},
			"spec":        {Description: "Ce qui se modifie."},
			"status":      {Description: "Constat."},
		}}
}

func (aliasSpec) Schema() schema.Object {
	return schema.Object{Name: "AliasSpec", Description: "Contenu d'un alias.", Fields: map[string]schema.Field{
		"members": {Description: "Noms d'alias ou préfixes ; vide pour un alias calculé.", MaxItems: netclass.MaxMembers},
	}}
}

func (aliasStatus) Schema() schema.Object {
	return schema.Object{Name: "AliasStatus", Description: "Constat sur un alias.", Fields: map[string]schema.Field{
		"computed": {Description: "Contenu déduit des autres alias (NET_PUBLIC)."},
		"modified": {Description: "Des membres ont été enregistrés ; reset les efface."},
		"application": {Description: "Application de la configuration dans edge, toutes interfaces confondues ; absent d'un alias non " +
			"modifiable, d'un essai (dry_run), et si les interfaces ne sont pas connues."},
	}}
}

func (aliasList) Schema() schema.Object {
	return schema.Object{Name: "AliasList", Description: "Alias, triés par nom.", Fields: map[string]schema.Field{
		"items":       {Description: "Alias de la page.", MaxItems: maxLimit},
		"next_cursor": nextCursorField,
	}}
}

func (aliasPatch) Schema() schema.Object {
	return schema.Object{Name: "AliasPatch", Description: "Modification d'un alias : spec, ou reset à true.", Fields: map[string]schema.Field{
		"spec":  {Description: "Nouveau contenu."},
		"reset": {Description: "true : retour aux valeurs d'origine."},
	}}
}

func (aliasPatchSpec) Schema() schema.Object {
	return schema.Object{Name: "AliasPatchSpec", Description: "Nouveau contenu d'un alias.", Fields: map[string]schema.Field{
		"members": {Description: "Tous les membres : noms d'alias du même étage ou d'un étage inférieur, ou préfixes canoniques.",
			MaxItems: netclass.MaxMembers, Items: &schema.Field{MinLength: 1, MaxLength: 50}},
	}}
}

// openAPIDocument : corps de GET /api/v0/openapi.json, ce document lui-même.
type openAPIDocument struct{}

func (openAPIDocument) Schema() schema.Object {
	return schema.Object{Name: "OpenAPIDocument", Open: true,
		Description: "Document OpenAPI 3.1 (https://spec.openapis.org/oas/v3.1.1)."}
}
