// SPDX-License-Identifier: BSD-2-Clause

// Package apiv0 porte ce que le serveur de l'API et ses clients Go (CLI, tests de
// bout en bout) partagent du contrat de l'API v0 (révision A32, référentiel des
// routes) : chemin de base, chemins des routes, forme des erreurs (RFC 9457) et
// leurs codes stables.
//
// Un seul endroit pour les chemins : la spécification OpenAPI et son test de
// conformité (cloisonos#45) s'y appuieront. Le paquet ne dépend que de la
// bibliothèque standard.
package apiv0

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
	return []string{CodeInvalidBody, CodeInvalidField, CodeInvalidParameter, CodeInvalidReference, CodeReservedName,
		CodeUnauthenticated, CodeInvalidToken, CodeAuthenticationFailed, CodeCSRFFailed, CodeNotFound,
		CodeMethodNotAllowed, CodePayloadTooLarge, CodeUnsupportedMediaType, CodeTooManyAttempts,
		CodeAuthUnavailable, CodeNotInitialized}
}

// FieldError désigne un champ du corps (Pointer, pointeur JSON de la RFC 6901
// sous forme de fragment, « #/transport ») ou un paramètre du chemin ou de la
// requête (Parameter, « enclave »), avec la raison du refus.
type FieldError struct {
	Pointer   string `json:"pointer,omitempty"`
	Parameter string `json:"parameter,omitempty"`
	Detail    string `json:"detail"`
}

// Codes stables des erreurs. Un client ne s'appuie que sur eux (et sur le statut),
// jamais sur le texte de detail.
const (
	CodeInvalidBody          = "invalid_body"           // 400 : JSON illisible, champ inconnu, second objet
	CodeInvalidField         = "invalid_field"          // 400 : valeur d'un champ refusée
	CodeInvalidParameter     = "invalid_parameter"      // 400 : paramètre de requête non admis
	CodeInvalidReference     = "invalid_reference"      // 400 : ni nom, ni UUID, ni identifiant numérique
	CodeReservedName         = "reserved_name"          // 400 : mot réservé employé comme nom
	CodeUnauthenticated      = "unauthenticated"        // 401 : aucune session
	CodeInvalidToken         = "invalid_token"          // 401 : session inconnue ou expirée
	CodeAuthenticationFailed = "authentication_failed"  // 401 : identifiants refusés, motif indistinct
	CodeCSRFFailed           = "csrf_failed"            // 403 : jeton anti-CSRF absent ou faux
	CodeNotFound             = "not_found"              // 404
	CodeMethodNotAllowed     = "method_not_allowed"     // 405, avec Allow
	CodePayloadTooLarge      = "payload_too_large"      // 413, avec max_bytes : corps au-delà de la limite
	CodeUnsupportedMediaType = "unsupported_media_type" // 415 : application/json attendu
	CodeTooManyAttempts      = "too_many_attempts"      // 429, avec Retry-After
	CodeAuthUnavailable      = "auth_unavailable"       // 503 : cloison-authd indisponible
	CodeNotInitialized       = "not_initialized"        // 503, avec Retry-After : appliance non initialisée (B29)
)
