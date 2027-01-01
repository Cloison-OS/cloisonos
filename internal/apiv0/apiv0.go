// SPDX-License-Identifier: BSD-2-Clause

// Package apiv0 porte ce que le serveur de l'API et ses clients Go (CLI, tests de
// bout en bout) partagent du contrat de l'API v0 (révision A32, référentiel des
// routes) : chemin de base, chemins des routes, forme des erreurs (RFC 9457) et
// leurs codes stables.
//
// Un seul endroit pour les chemins, les codes et leur statut : la spécification
// OpenAPI (api/openapi.json, cloisonos#45) en est produite, et son test de
// conformité les compare. Le paquet ne dépend que de la bibliothèque standard et
// du paquet schema (bibliothèque standard seule).
package apiv0

import (
	"net/http"

	"github.com/Cloison-OS/cloisonos/internal/schema"
)

// Base : préfixe de toutes les routes de l'API (A32.6). L'interface web est servie
// à la racine, hors de ce préfixe. v0 reste instable jusqu'au MVP (ADR-0038).
const Base = "/api/v0"

// Namespace : tout chemin sous ce préfixe relève de l'API (erreurs RFC 9457, CSP
// fermée, no-store), même hors de v0 ; le reste relève de l'interface web.
const Namespace = "/api/"

// Chemins des routes, relatifs à Base.
const (
	PathSession          = "/session"
	PathWhoami           = "/whoami"
	PathStatus           = "/status"
	PathEnclaves         = "/enclaves"
	PathAutomatic        = PathEnclaves + "/automatic"
	PathEnclaveAutomatic = PathEnclaves + "/{enclave}/automatic"
	PathTunnelAutomatic  = PathEnclaves + "/{enclave}/tunnels/{tunnel}/automatic"
	PathAliases          = PathEnclaves + "/{enclave}/aliases"
	PathAlias            = PathAliases + "/{alias}"
	PathEnclave          = PathEnclaves + "/{enclave}"
	PathPerimeters       = PathEnclaves + "/{enclave}/perimeters"
	PathPerimeter        = PathPerimeters + "/{perimeter}"
	PathPerimeterAuto    = PathPerimeter + "/automatic"
	PathInterfaces       = "/interfaces"
	PathInterface        = PathInterfaces + "/{interface}"
	PathOpenAPI          = "/openapi.json"
)

// ProblemType : type des réponses d'erreur (RFC 9457 § 3).
const ProblemType = "application/problem+json"

// Problem est une réponse d'erreur au format RFC 9457. Type est l'URI propre à
// son code (TypeOf) ; « about:blank » pour les erreurs génériques, sans
// information complémentaire (RFC 9457 § 4.2.1). Code est l'extension qui fait
// foi pour les clients, qui ne lisent jamais Type ; Errors liste les champs ou
// paramètres fautifs ; MaxBytes donne la limite dépassée (413).
type Problem struct {
	Type     string       `json:"type"`
	Title    string       `json:"title"`
	Status   int          `json:"status"`
	Detail   string       `json:"detail,omitempty"`
	Code     string       `json:"code"`
	Errors   []FieldError `json:"errors,omitempty"`
	MaxBytes int64        `json:"max_bytes,omitempty"`
}

// ProblemBase : base des URI de type des erreurs. Principe DÉCIDÉ : une erreur
// porteuse d'informations renvoie le lien de sa page de la base de connaissances
// en ligne ; base d'URI PROPOSÉE (référentiel des routes, § 4), chemin à caler
// avec le site. Les clients ne lisent que le code.
const ProblemBase = "https://cloison-os.fr/api/problemes/"

// generic : codes des erreurs génériques, sans information complémentaire, de
// type « about:blank ».
var generic = map[string]bool{CodeNotFound: true, CodeMethodNotAllowed: true}

// TypeOf rend le type RFC 9457 d'un code : « about:blank » pour une erreur
// générique, ProblemBase + code sinon.
func TypeOf(code string) string {
	if generic[code] {
		return "about:blank"
	}
	return ProblemBase + code
}

// Codes rend tous les codes stables, dans l'ordre des statuts.
func Codes() []string {
	out := make([]string, len(catalog))
	for i, e := range catalog {
		out[i] = e.code
	}
	return out
}

// StatusOf rend le statut HTTP d'un code ; 500 pour un code inconnu (jamais
// rendu : TestCatalog).
func StatusOf(code string) int {
	for _, e := range catalog {
		if e.code == code {
			return e.status
		}
	}
	return http.StatusInternalServerError
}

// Meaning rend le sens d'un code, tel que la spécification le documente.
func Meaning(code string) string {
	for _, e := range catalog {
		if e.code == code {
			return e.meaning
		}
	}
	return ""
}

// catalog : chaque code, son statut et son sens (référentiel des routes, § 4),
// dans l'ordre des statuts. Le statut d'une erreur ne vient que d'ici.
var catalog = []struct {
	code    string
	status  int
	meaning string
}{
	{CodeInvalidBody, http.StatusBadRequest, "Corps refusé par l'analyse stricte (ADR-0041) : JSON mal formé ou vide, UTF-8 invalide, octet nul, clé en double, champ inconnu ou interdit, nombre hors des entiers sûrs, racine qui n'est pas un objet, donnée après elle, profondeur ou nombre d'éléments dépassés (errors[].pointer : le champ, s'il est connu)."},
	{CodeInvalidField, http.StatusBadRequest, "Valeur d'un champ refusée par le schéma de la route : type, null, longueur, motif, énumération, borne, ou champ obligatoire absent (errors[].pointer, jamais la valeur)."},
	{CodeInvalidParameter, http.StatusBadRequest, "Paramètre de requête non admis par la route, répété, ou de valeur invalide (errors[].parameter)."},
	{CodeInvalidHeader, http.StatusBadRequest, "En-tête CloisonOS-* qu'un client n'a pas à envoyer, ou répété (errors[].parameter : son nom, jamais sa valeur)."},
	{CodeInvalidReference, http.StatusBadRequest, "Désignation illisible : ni nom valide, ni UUID, ni identifiant dans ses bornes (errors[].parameter)."},
	{CodeReservedName, http.StatusBadRequest, "Mot réservé employé comme nom ou désignation (errors[].parameter)."},
	{CodeUnauthenticated, http.StatusUnauthorized, "Aucune session présentée (WWW-Authenticate)."},
	{CodeInvalidToken, http.StatusUnauthorized, "Session inconnue, expirée ou fermée (WWW-Authenticate avec error=\"invalid_token\" ; par cookie : cookie effacé)."},
	{CodeAuthenticationFailed, http.StatusUnauthorized, "Identifiants refusés ; le motif n'est jamais dit (réponse indistincte, délai plancher)."},
	{CodeCSRFFailed, http.StatusForbidden, "Écriture par cookie sans jeton anti-CSRF valable (CloisonOS-API-CSRF-Token)."},
	{CodeReadOnly, http.StatusForbidden, "Objet en lecture seule : alias RFC_… ou calculé, alias de system désigné par une autre Enclave, lien entre Enclaves, Perimeter default, tout Perimeter de mgmt et de system."},
	{CodeNotFound, http.StatusNotFound, "Route ou objet inconnu (générique)."},
	{CodeMethodNotAllowed, http.StatusMethodNotAllowed, "Méthode non admise sur une route connue (générique, en-tête Allow)."},
	{CodeConfirmationRefused, http.StatusConflict, "Rien à confirmer, délai passé, ou connexion qui n'arrive pas par la nouvelle adresse de l'interface."},
	{CodeAlreadyExists, http.StatusConflict, "Nom ou identifiant déjà pris dans l'Enclave (errors[].pointer)."},
	{CodeConflict, http.StatusConflict, "Recouvrement ou incompatibilité avec un autre objet, que nomme errors[].detail (errors[].pointer)."},
	{CodeLimitExceeded, http.StatusConflict, "Plafond d'objets ou de règles atteint."},
	{CodePreconditionFailed, http.StatusPreconditionFailed, "Objet modifié depuis sa lecture : If-Match ne porte pas son ETag. Relire, puis recommencer."},
	{CodePayloadTooLarge, http.StatusRequestEntityTooLarge, "Corps au-delà de sa limite (max_bytes : la limite dépassée)."},
	{CodeUnsupportedMediaType, http.StatusUnsupportedMediaType, "Corps d'un autre type que application/json (seul paramètre toléré : charset=utf-8)."},
	{CodePreconditionRequired, http.StatusPreconditionRequired, "Modification sans If-Match : l'ETag de l'objet lu est exigé (ou *)."},
	{CodeTooManyAttempts, http.StatusTooManyRequests, "Trop d'échecs de connexion, par origine ou par compte (Retry-After)."},
	{CodeAuthUnavailable, http.StatusServiceUnavailable, "Vérification des identifiants indisponible (cloison-authd)."},
	{CodeEnclavesUnavailable, http.StatusServiceUnavailable, "État des Enclaves absent (image sans Enclaves, ou création pas encore passée depuis le démarrage), illisible, invalide ou sans l'UUID demandé : l'API ne peut pas répondre."},
	{CodeConfigUnavailable, http.StatusServiceUnavailable, "Configuration réseau indisponible, ou non enregistrée : rien n'a été modifié."},
	{CodeNotInitialized, http.StatusServiceUnavailable, "Appliance non initialisée : compte initial pas encore créé sur la console (Retry-After)."},
}

// FieldError désigne un champ du corps (Pointer, pointeur JSON de la RFC 6901
// sous forme de fragment, « #/transport ») ou un paramètre du chemin, de la
// requête ou un en-tête (Parameter, « enclave », « Cloisonos-Inconnu »), avec
// la raison du refus.
type FieldError struct {
	Pointer   string `json:"pointer,omitempty"`
	Parameter string `json:"parameter,omitempty"`
	Detail    string `json:"detail"`
}

// Codes stables des erreurs. Un client ne s'appuie que sur eux (et sur le statut),
// jamais sur le texte de detail.
const (
	CodeInvalidBody          = "invalid_body"           // 400 : corps refusé par l'analyse stricte, champ inconnu
	CodeInvalidField         = "invalid_field"          // 400 : valeur d'un champ refusée par le schéma
	CodeInvalidParameter     = "invalid_parameter"      // 400 : paramètre de requête non admis ou invalide
	CodeInvalidHeader        = "invalid_header"         // 400 : en-tête CloisonOS-* non admis d'un client (A43)
	CodeInvalidReference     = "invalid_reference"      // 400 : ni nom, ni UUID, ni identifiant numérique
	CodeReservedName         = "reserved_name"          // 400 : mot réservé employé comme nom
	CodeUnauthenticated      = "unauthenticated"        // 401 : aucune session
	CodeInvalidToken         = "invalid_token"          // 401 : session inconnue ou expirée
	CodeAuthenticationFailed = "authentication_failed"  // 401 : identifiants refusés, motif indistinct
	CodeCSRFFailed           = "csrf_failed"            // 403 : jeton anti-CSRF absent ou faux
	CodeReadOnly             = "read_only"              // 403 : objet que l'API ne modifie pas
	CodeNotFound             = "not_found"              // 404
	CodeMethodNotAllowed     = "method_not_allowed"     // 405, avec Allow
	CodeConfirmationRefused  = "confirmation_refused"   // 409 : changement d'adresse non confirmable
	CodeAlreadyExists        = "already_exists"         // 409 : nom ou identifiant pris
	CodeConflict             = "conflict"               // 409 : incompatible avec un autre objet
	CodeLimitExceeded        = "limit_exceeded"         // 409 : plafond atteint
	CodePreconditionFailed   = "precondition_failed"    // 412 : objet modifié depuis sa lecture
	CodePayloadTooLarge      = "payload_too_large"      // 413, avec max_bytes : corps au-delà de la limite
	CodeUnsupportedMediaType = "unsupported_media_type" // 415 : application/json attendu
	CodePreconditionRequired = "precondition_required"  // 428 : If-Match absent
	CodeTooManyAttempts      = "too_many_attempts"      // 429, avec Retry-After
	CodeAuthUnavailable      = "auth_unavailable"       // 503 : cloison-authd indisponible
	CodeEnclavesUnavailable  = "enclaves_unavailable"   // 503 : état des Enclaves absent, périmé ou invalide
	CodeConfigUnavailable    = "config_unavailable"     // 503 : configuration réseau illisible, ou non enregistrée
	CodeNotInitialized       = "not_initialized"        // 503, avec Retry-After : appliance non initialisée (B29)
)

// Schema déclare le schéma de Problem (paquet schema, ADR-0041).
func (Problem) Schema() schema.Object {
	return schema.Object{Name: "Problem", Description: "Erreur au format RFC 9457 (application/problem+json). " +
		"Les clients ne lisent que code (et le statut), jamais type ni detail.",
		Fields: map[string]schema.Field{
			"type": {Description: "Lien vers la page de l'erreur dans la base de connaissances (" + ProblemBase +
				"<code>) ; about:blank pour une erreur générique.", Format: "uri"},
			"title":  {Description: "Texte du statut HTTP.", MinLength: 1},
			"status": {Description: "Statut HTTP de la réponse.", Min: schema.Int(400), Max: schema.Int(599)},
			"detail": {Description: "Explication pour un humain, sans valeur reçue ; jamais lue par un client."},
			"code":   {Description: "Code stable de l'erreur, seul lu par les clients.", Enum: Codes()},
			"errors": {Description: "Champs du corps ou paramètres fautifs.", MaxItems: 64},
			"max_bytes": {Description: "Limite dépassée, en octets (413 payload_too_large).",
				Min: schema.Int(1), Max: schema.Int(2 << 20)},
		}}
}

// Schema déclare le schéma de FieldError.
func (FieldError) Schema() schema.Object {
	return schema.Object{Name: "FieldError", Description: "Champ du corps (pointer) ou paramètre (parameter) fautif ; " +
		"l'un ou l'autre.", Fields: map[string]schema.Field{
		"pointer": {Description: "Pointeur JSON (RFC 6901) du champ, en fragment d'URI : #/transport.",
			Pattern: `^#(/.*)?$`},
		"parameter": {Description: "Paramètre du chemin ou de la requête (enclave, tunnel, limit…), ou nom d'en-tête (invalid_header)."},
		"detail":    {Description: "Raison du refus, sans la valeur reçue."},
	}}
}
