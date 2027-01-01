// SPDX-License-Identifier: BSD-2-Clause

package api

import (
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/Cloison-OS/cloisonos/apispec"
	"github.com/Cloison-OS/cloisonos/internal/apiv0"
	"github.com/Cloison-OS/cloisonos/internal/naming"
	"github.com/Cloison-OS/cloisonos/internal/openapi"
	"github.com/Cloison-OS/cloisonos/internal/schema"
)

// En-têtes de réponse documentés (components/headers).
const (
	hdrRetryAfter      = "Retry-After"
	hdrWWWAuthenticate = "WWW-Authenticate"
	hdrAllow           = "Allow"
	hdrSetCookie       = "Set-Cookie"
	hdrConnection      = "Connection"
	hdrETag            = "ETag"
	hdrLocation        = "Location"
	hdrIfMatch         = "If-Match"
)

// codeHeaders : en-têtes qui accompagnent un code d'erreur (référentiel, § 4).
var codeHeaders = map[string][]string{
	apiv0.CodeUnauthenticated:  {hdrWWWAuthenticate},
	apiv0.CodeInvalidToken:     {hdrWWWAuthenticate, hdrSetCookie},
	apiv0.CodeMethodNotAllowed: {hdrAllow},
	apiv0.CodeTooManyAttempts:  {hdrRetryAfter},
	apiv0.CodeNotInitialized:   {hdrRetryAfter},
	apiv0.CodePayloadTooLarge:  {hdrConnection},
}

// Schémas de sécurité.
const (
	secBearer = "bearer"
	secCookie = "cookie"
	secCSRF   = "csrf"
	secMTLS   = "mtls"
)

// problemRef : nom du composant d'erreur propre à un code.
func problemRef(code string) string { return "Problem." + code }

const description = `API de l'appliance CloisonOS, version v0 (instable jusqu'au MVP, ADR-0038). Cette spécification est produite depuis le code Go (types, déclarations de routes et de contraintes) et fait foi pour les schémas ; le référentiel des routes (dépôt docs, docs/architecture/api-routes.md) fait foi pour les statuts et les arbitrages.

Frontière : toutes les routes sont sous /api/v0/. Tout chemin sous /api/ relève de l'API (erreurs RFC 9457, CSP fermée, Cache-Control: no-store) ; l'interface web (GET / et ses fichiers statiques) est servie à la racine, hors de cette spécification. Une route GET admet aussi HEAD. Une autre méthode sur un chemin connu reçoit 405 method_not_allowed avec Allow ; un chemin inconnu, 404 not_found.

Désignation (A32.1 à A32.4) : un objet se désigne dans son parent par son nom, son UUID v7 (forme longue ou courte, casse indifférente en entrée ; rendu toujours en forme longue minuscule) ou son identifiant numérique.

Pagination (A32.19) : une collection rend items, et next_cursor s'il reste des éléments ; limit (100 par défaut, 1 000 au plus) et cursor. Tout autre paramètre de requête, ou l'un d'eux répété ou de valeur invalide : 400 invalid_parameter. Filtres et tri : pas encore admis.

Écriture : PATCH, champ absent inchangé. If-Match obligatoire, avec l'ETag de la lecture : 428 precondition_required sans lui, 412 precondition_failed si l'objet a changé. ?dry_run=true contrôle tout sans rien écrire. spec porte ce qui se modifie, status ce qui est constaté.

Corps (A32.20, ADR-0041) : application/json seulement, charset=utf-8 toléré (415 sinon). I-JSON strict (RFC 7493), 400 invalid_body sinon : UTF-8 valide sans BOM, aucun octet nul, clé en double refusée, racine objet, rien après elle, entiers décimaux de ±(2^53-1) sans exposant ni -0, aucun champ inconnu, clés au motif ^[a-z][a-z0-9_]{0,62}$ (jamais __proto__, constructor ni prototype), 16 niveaux, 64 clés par objet et 1 000 éléments par tableau au plus (opération groupée : tableau de premier niveau borné par la taille du corps). Valeur hors du schéma : 400 invalid_field ; null n'est admis nulle part. La longueur d'une chaîne reçue se compte en octets UTF-8 (x-cloison-max-bytes), maxLength en caractères : les deux sont tenus. Tailles : 4 Kio pour la session, 64 Kio pour un objet, 2 Mio pour une opération groupée ; aucun corps de plus de 64 Kio sans en-tête d'opération groupée (` + ForceCreateHeader + `: true ou ` + ForceDeleteHeader + `: true, valeur insensible à la casse), plafond absolu compilé de 2 Mio ; contrôle avant le routage et l'authentification, 413 payload_too_large avec max_bytes. Un en-tête de groupe sur une route qui n'admet pas d'opération groupée n'ouvre rien. Aucune route v0 n'admet encore d'opération groupée (en-têtes déclarés dans components/parameters). Dates RFC 3339 UTC, durées ISO 8601, binaire en base64url.

En-têtes (A43) : standard quand une norme existe ; sinon CloisonOS-<DOMAINE>-<Nom>, jamais X- (RFC 6648). Noms insensibles à la casse (RFC 9110), forme canonique donnée ici. Seuls ` + ForceCreateHeader + `, ` + ForceDeleteHeader + ` et ` + CSRFHeader + ` viennent d'un client ; tout autre en-tête CloisonOS-* (CloisonOS-HTTP-* et CloisonOS-ALLOY-*, réservés à nos services, compris ; ` + VersionHeader + ` tant que les révisions ne sont pas servies), ou l'un d'eux répété, reçoit 400 invalid_header (son nom dans errors[].parameter), sur tout chemin, après le contrôle des tailles et avant le routage et l'authentification. Les anciens noms X-Force-Create, X-Force-Delete et X-CSRF-Token n'ont aucun effet. CORS jamais ouvert : aucun en-tête Access-Control-*, jamais Vary: Origin. Compression : jamais sur une réponse authentifiée qui porte un secret (BREACH) ; aucune réponse n'est compressée aujourd'hui.

Erreurs (RFC 9457) : application/problem+json, code stable (seul lu par les clients), type propre à chaque code (lien vers sa page de la base de connaissances ; about:blank pour not_found et method_not_allowed). Appliance non initialisée : toute route reçoit 503 not_initialized (Retry-After: 30), sauf un corps annoncé au-delà de sa limite (413 d'abord) ou un en-tête CloisonOS-* non admis (400 invalid_header d'abord). GET /status a un autre 503, en application/json : l'état unhealthy, avec son corps.

Authentification : jeton Bearer (POST /session, transport bearer), ou cookie de session ` + SessionCookie + ` avec ` + CSRFHeader + ` sur toute méthode non sûre (transport cookie, interface web, A33) ; Authorization l'emporte sur le cookie. Certificat client mTLS des automates : DÉCIDÉ, pas encore accepté.`

// OpenAPI produit la spécification OpenAPI 3.1 de l'API, depuis la table des
// routes et les déclarations de schéma des types. Sortie stable : deux appels
// rendent les mêmes octets (go generate ./apispec, cloisonos#45).
func OpenAPI() ([]byte, error) {
	d, err := document()
	if err != nil {
		return nil, err
	}
	return openapi.Marshal(d)
}

func document() (*openapi.Document, error) {
	set := schema.NewSet()
	d := &openapi.Document{
		OpenAPI:           openapi.Version,
		JSONSchemaDialect: openapi.Dialect,
		Info: openapi.Info{Title: "API CloisonOS", Version: "v0", Description: description,
			Summary: "Administration de l'appliance CloisonOS (routeur et pare-feu FreeBSD durci).",
			License: &openapi.License{Name: "BSD-2-Clause", Identifier: "BSD-2-Clause"}},
		Servers: []openapi.Server{{URL: apiv0.Base, Description: "API de l'appliance, derrière le relais de mgmt (TLS 1.3)."}},
		Tags: []openapi.Tag{
			{Name: tagSession, Description: "Sessions humaines : compte local et TOTP (A15, A33)."},
			{Name: tagStatus, Description: "État de l'appliance."},
			{Name: tagEnclaves, Description: "Enclaves et interfaces : lecture (ADR-0025, A46)."},
			{Name: tagNetwork, Description: "Alias de la plateforme, cases (ADR-0037) et adressage des interfaces."},
			{Name: tagPerimeters, Description: "Perimeters : qui joint quoi, par quel tunnel et par quels services (ADR-0005)."},
			{Name: tagAutomatic, Description: "Objets automatiques en lecture seule (ADR-0034)."},
			{Name: tagSpec, Description: "Cette spécification (A32.21)."},
		},
		Paths: map[string]*openapi.PathItem{},
		BodyLimits: map[string]int64{"session": MaxSessionBody, "object": MaxObjectBody, "bulk": MaxBulkBody,
			"absolute": MaxRequestBody},
		Components: openapi.Components{
			Parameters:      map[string]*openapi.Parameter{},
			Headers:         headers(),
			SecuritySchemes: securitySchemes(),
			Responses:       map[string]*openapi.Response{},
		},
	}
	// Erreurs : le schéma commun, puis une variante par code, avec son type et son
	// statut.
	if _, err := set.Of(apiv0.Problem{}, schema.Response); err != nil {
		return nil, err
	}
	for _, code := range apiv0.Codes() {
		status := int64(apiv0.StatusOf(code))
		v := &schema.Schema{Description: apiv0.Meaning(code), AllOf: []*schema.Schema{
			{Ref: schema.RefPrefix + "Problem"},
			{Properties: map[string]*schema.Schema{
				"code":   {Const: code},
				"type":   {Const: apiv0.TypeOf(code)},
				"status": {Const: status},
			}},
		}}
		if code == apiv0.CodePayloadTooLarge {
			v.AllOf[1].Required = []string{"max_bytes"}
			v.AllOf[1].Properties["max_bytes"] = &schema.Schema{Minimum: schema.Int(1)}
		}
		if err := set.Add(problemRef(code), v); err != nil {
			return nil, err
		}
	}
	d.Components.Responses["MethodNotAllowed"] = problemResponse([]string{apiv0.CodeMethodNotAllowed})
	if err := set.Add("AnchorRef", refSchema("à ancre pf (Enclave, tunnel, Perimeter)", naming.MaxAnchorID, "0 à 65 535")); err != nil {
		return nil, err
	}
	if err := set.Add("ObjectRef", refSchema("sans ancre pf (interface)", naming.MaxID, "0 à 4 294 967 295")); err != nil {
		return nil, err
	}
	if err := set.Add("AliasRef", &schema.Schema{Type: "string", Pattern: aliasPattern, MaxLength: 31,
		Description: "Nom d'un alias de la plateforme : majuscules, chiffres et « _ »."}); err != nil {
		return nil, err
	}
	d.Components.Parameters[hdrIfMatch] = &openapi.Parameter{Name: hdrIfMatch, In: "header", Required: true,
		Description: "ETag de l'objet lu, ou * pour écraser. Absent : 428 precondition_required ; périmé : 412 precondition_failed.",
		Schema:      &schema.Schema{Type: "string"}}
	for name, p := range pathParams {
		d.Components.Parameters[name] = &openapi.Parameter{Name: name, In: "path", Required: true, Description: p.desc,
			Schema: &schema.Schema{Ref: schema.RefPrefix + p.schema}}
	}
	for name, p := range queryParams {
		d.Components.Parameters[name] = p
	}
	for _, h := range []string{ForceCreateHeader, ForceDeleteHeader} {
		d.Components.Parameters[h] = &openapi.Parameter{Name: h, In: "header",
			Description: "Opération groupée (A32.13) : seule valeur admise true, casse indifférente ; ouvre la limite " +
				"du corps au-delà de 64 Kio, jusqu'à 2 Mio, sur une route qui admet l'opération groupée. Aucune route v0.",
			Schema: &schema.Schema{Type: "string", Pattern: "^[Tt][Rr][Uu][Ee]$"}}
	}

	for _, rt := range routes {
		op, err := operation(rt, set)
		if err != nil {
			return nil, fmt.Errorf("%s %s : %w", rt.method, rt.path, err)
		}
		item := d.Paths[rt.path]
		if item == nil {
			item = &openapi.PathItem{}
			d.Paths[rt.path] = item
		}
		if !item.Set(rt.method, op) {
			return nil, fmt.Errorf("%s %s : méthode non prévue ou en double", rt.method, rt.path)
		}
	}
	d.Components.Schemas = set.Components()
	return d, nil
}

func operation(rt route, set *schema.Set) (*openapi.Operation, error) {
	handlers := 0
	for _, set := range []bool{rt.public != nil, rt.session != nil, rt.optional != nil} {
		if set {
			handlers++
		}
	}
	if handlers != 1 {
		return nil, fmt.Errorf("un gestionnaire : public, de session ou à session facultative")
	}
	if (rt.optional != nil) != (rt.anonymous != nil) || (rt.optional != nil && !safeMethod(rt.method)) {
		return nil, fmt.Errorf("session facultative : corps sans session exigé, méthode sûre seulement")
	}
	op := &openapi.Operation{OperationID: rt.id, Summary: rt.summary, Description: rt.description,
		Tags: []string{rt.tag}, Responses: map[string]*openapi.Response{}, Security: []openapi.SecurityRequirement{}}
	if rt.session != nil {
		op.Security = []openapi.SecurityRequirement{{secBearer: {}}, {secCookie: {}}}
		if !safeMethod(rt.method) {
			op.Security[1] = openapi.SecurityRequirement{secCookie: {}, secCSRF: {}}
		}
	}
	if rt.optional != nil {
		// Exigence vide : la route répond aussi sans session (OpenAPI 3.1, § 4.8.30).
		op.Security = []openapi.SecurityRequirement{{}, {secBearer: {}}, {secCookie: {}}}
	}
	for _, p := range rt.params() {
		if pathParams[p].desc == "" {
			return nil, fmt.Errorf("paramètre {%s} sans déclaration", p)
		}
		op.Parameters = append(op.Parameters, &openapi.Parameter{Ref: "#/components/parameters/" + p})
	}
	for _, p := range rt.query {
		if queryParams[p] == nil || !slices.Contains(rt.errors, apiv0.CodeInvalidParameter) {
			return nil, fmt.Errorf("paramètre de requête %s sans déclaration, ou sans %s", p, apiv0.CodeInvalidParameter)
		}
		op.Parameters = append(op.Parameters, &openapi.Parameter{Ref: "#/components/parameters/" + p})
	}
	if rt.conditional {
		op.Parameters = append(op.Parameters, &openapi.Parameter{Ref: "#/components/parameters/" + hdrIfMatch})
	}
	if rt.request != nil {
		sc, err := set.Of(rt.request, schema.Request)
		if err != nil {
			return nil, err
		}
		op.MaxBody = rt.maxBody
		op.RequestBody = &openapi.RequestBody{Required: true,
			Description: "Objet JSON, " + strconv.FormatInt(rt.maxBody, 10) + " octets au plus (413 au-delà).",
			Content:     map[string]*openapi.MediaType{"application/json": {Schema: sc}}}
	}
	var body *schema.Schema
	if rt.response != nil {
		sc, err := set.Of(rt.response, schema.Response)
		if err != nil {
			return nil, err
		}
		body = sc
		if rt.anonymous != nil {
			an, err := set.Of(rt.anonymous, schema.Response)
			if err != nil {
				return nil, err
			}
			body = &schema.Schema{OneOf: []*schema.Schema{an, sc}}
		}
	}
	op.Responses[strconv.Itoa(rt.status)] = response(rt.okDesc, body, rt.headers)
	// Erreurs, regroupées par statut.
	byStatus := map[int][]string{}
	for _, c := range rt.codes() {
		byStatus[apiv0.StatusOf(c)] = append(byStatus[apiv0.StatusOf(c)], c)
	}
	for st, codes := range byStatus {
		op.Responses[strconv.Itoa(st)] = problemResponse(codes)
	}
	// Autres réponses ; un statut partagé avec une erreur porte les deux types de
	// contenu (GET /status : 503 en application/json ou en application/problem+json).
	for _, o := range rt.others {
		var sc *schema.Schema
		if o.body {
			sc = body
		}
		if o.response != nil {
			var err error
			if sc, err = set.Of(o.response, schema.Response); err != nil {
				return nil, err
			}
		}
		r := response(o.desc, sc, o.headers)
		if e := op.Responses[strconv.Itoa(o.status)]; e != nil {
			r.Description += " " + apiv0.ProblemType + " : " + e.Description
			for mt, c := range e.Content {
				r.Content[mt] = c
			}
			for h, v := range e.Headers {
				if r.Headers[h] == nil {
					r.Headers[h] = v
				}
			}
		}
		op.Responses[strconv.Itoa(o.status)] = r
	}
	return op, nil
}

// response : réponse qui n'est pas une erreur ; body nil : aucun corps.
func response(desc string, body *schema.Schema, hdrs []string) *openapi.Response {
	r := &openapi.Response{Description: desc}
	if body != nil {
		r.Content = map[string]*openapi.MediaType{"application/json": {Schema: body}}
	}
	for _, h := range hdrs {
		if r.Headers == nil {
			r.Headers = map[string]*openapi.Header{}
		}
		r.Headers[h] = &openapi.Header{Ref: "#/components/headers/" + h}
	}
	return r
}

// problemResponse : réponse d'erreur d'un statut, pour les codes donnés.
func problemResponse(codes []string) *openapi.Response {
	var refs []*schema.Schema
	var desc []string
	hdrs := map[string][]string{}
	for _, c := range codes {
		refs = append(refs, &schema.Schema{Ref: schema.RefPrefix + problemRef(c)})
		desc = append(desc, c+" : "+apiv0.Meaning(c))
		for _, h := range codeHeaders[c] {
			hdrs[h] = append(hdrs[h], c)
		}
	}
	sc := refs[0]
	if len(refs) > 1 {
		sc = &schema.Schema{OneOf: refs}
	}
	r := &openapi.Response{Description: strings.Join(desc, " "),
		Content: map[string]*openapi.MediaType{apiv0.ProblemType: {Schema: sc}}}
	for h, cs := range hdrs {
		if r.Headers == nil {
			r.Headers = map[string]*openapi.Header{}
		}
		slices.Sort(cs)
		r.Headers[h] = &openapi.Header{Ref: "#/components/headers/" + h, Description: "Avec " + strings.Join(cs, ", ") + "."}
	}
	return r
}

func headers() map[string]*openapi.Header {
	return map[string]*openapi.Header{
		hdrRetryAfter: {Description: "Délai avant un nouvel essai, en secondes (429 too_many_attempts ; 503 not_initialized et 503 d'un état unhealthy : 30).",
			Schema: &schema.Schema{Type: "integer", Minimum: schema.Int(1), Maximum: schema.Int(schema.MaxSafeInt)}},
		hdrWWWAuthenticate: {Description: `Défi Bearer (RFC 6750) : Bearer realm="cloisonos", avec error="invalid_token" pour une session inconnue ou expirée.`,
			Schema: &schema.Schema{Type: "string"}},
		hdrAllow: {Description: "Méthodes admises sur le chemin (GET, HEAD ; GET, HEAD, PATCH ; DELETE, POST).",
			Schema: &schema.Schema{Type: "string"}},
		hdrETag: {Description: "Étiquette de ce qui se modifie dans l'objet, à rendre dans If-Match.",
			Schema: &schema.Schema{Type: "string", Pattern: `^"[0-9a-f]{32}"$`}},
		hdrLocation: {Description: "Chemin de l'objet créé.", Schema: &schema.Schema{Type: "string", Pattern: "^/api/v0/"}},
		hdrConnection: {Description: "HTTP/1.1, 413 payload_too_large : close. La réponse part complète, puis le reste du corps " +
			"refusé est lu et jeté (jamais au-delà du plafond absolu de 2 Mio, ni plus de 2 s) avant la fermeture : " +
			"le client lit la réponse au lieu d'une connexion coupée en plein envoi.",
			Schema: &schema.Schema{Type: "string", Const: "close"}},
		hdrSetCookie: {Description: "Transport cookie : pose (ouverture) ou efface (fermeture, session inconnue) le cookie " +
			SessionCookie + " : Secure, HttpOnly, SameSite=Strict, Path=/, sans Domain, Max-Age égal à la durée restante.",
			Schema: &schema.Schema{Type: "string"}},
	}
}

func securitySchemes() map[string]*openapi.SecurityScheme {
	return map[string]*openapi.SecurityScheme{
		secBearer: {Type: "http", Scheme: "bearer", BearerFormat: "base64url, 43 caractères",
			Description: "Jeton de session rendu par POST /session (transport bearer) : 15 min par défaut, 60 au plus, " +
				"non renouvelable ; seule son empreinte SHA-256 est gardée."},
		secCookie: {Type: "apiKey", In: "cookie", Name: SessionCookie,
			Description: "Session de l'interface web (transport cookie, A33). Ignoré si Authorization est présent."},
		secCSRF: {Type: "apiKey", In: "header", Name: CSRFHeader,
			Description: "Jeton anti-CSRF (csrf_token), exigé avec le cookie sur toute méthode non sûre ; absent ou faux : 403 csrf_failed."},
		secMTLS: {Type: "mutualTLS",
			Description: "Certificat client mTLS de 24 h au plus, émis à un compte de service (A32.23) : DÉCIDÉ, pas encore " +
				"accepté ; aucune opération ne l'exige encore."},
	}
}

// spec sert la spécification versionnée (apispec/openapi.json), identique à celle
// que produit OpenAPI (TestOpenAPIUpToDate).
func (s *Server) spec(w http.ResponseWriter, r *http.Request, a authed) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(apispec.OpenAPIJSON)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(apispec.OpenAPIJSON)
}
