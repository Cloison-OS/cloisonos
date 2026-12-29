// SPDX-License-Identifier: BSD-2-Clause

// Package api porte les routes de l'API v0 minimale (squelette v0, cloisonos#19),
// toutes sous /api/v0/ (révision A32, cloisonos#46) : ouverture et fermeture de
// session (compte local + TOTP ou code de secours, A15), whoami et status en
// lecture seule (status : état minimal sans session, détail avec, A38.2), lecture des
// Enclaves et des interfaces (A46), et des objets automatiques par parent (ADR-0034,
// section « Automatiques »). Seules écritures : les alias et les cases des interfaces
// (ADR-0037, network.go).
//
// La session se transporte de deux façons, au choix du client à l'ouverture :
// jeton Bearer (CLI, automates) ou cookie HttpOnly avec jeton anti-CSRF (interface
// web, cloisonos#22). Les fichiers de l'interface web sont servis à la racine.
//
// Un objet se désigne par son nom, son UUID (forme longue ou courte) ou son
// identifiant numérique, au choix (A32.1 à A32.3, paquet naming) :
// /api/v0/enclaves/edge/tunnels/paris/automatic et
// /api/v0/enclaves/2/tunnels/<uuid>/automatic peuvent désigner la même ressource.
//
// Tout corps JSON passe par un seul point d'entrée (body.go, ADR-0041) : taille,
// analyse I-JSON stricte, schéma de la route, forme canonique. Un gestionnaire ne
// reçoit que la valeur validée ; il ne lit jamais le corps.
//
// Toute erreur est rendue au format RFC 9457 (application/problem+json), avec un
// code stable (paquet apiv0).
//
// Les routes sont déclarées dans une seule table (routes.go) : le routeur les
// enregistre et la spécification OpenAPI 3.1 en est produite (OpenAPI, go generate
// ./apispec), avec les schémas déclarés à côté des types (paquet schema). Le
// test de conformité compare les routes enregistrées, la table et le fichier
// versionné apispec/openapi.json, servi à GET /api/v0/openapi.json (cloisonos#45).
//
// Réponses d'échec de connexion identiques quel que soit le motif (compte inconnu,
// hors du groupe cloison-admin, phrase de passe ou code faux, second facteur
// verrouillé), avec un délai plancher commun ; le motif réel ne va qu'à l'audit.
package api

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/apiv0"
	"github.com/Cloison-OS/cloisonos/internal/audit"
	"github.com/Cloison-OS/cloisonos/internal/authd"
	"github.com/Cloison-OS/cloisonos/internal/enclaves"
	"github.com/Cloison-OS/cloisonos/internal/naming"
	"github.com/Cloison-OS/cloisonos/internal/netapply"
	"github.com/Cloison-OS/cloisonos/internal/ratelimit"
	"github.com/Cloison-OS/cloisonos/internal/session"
	"github.com/Cloison-OS/cloisonos/internal/status"
	"github.com/Cloison-OS/cloisonos/internal/tunnelapply"
)

// AutomaticSource donne les objets automatiques appliqués, regroupés par parent
// (*tunnelapply.Manager le fournit). enclave et tunnel : désignations déjà
// validées, vides pour tout rendre ; found est faux si l'objet désigné est inconnu.
type AutomaticSource interface {
	Automatic(enclave, tunnel naming.Ref) (parents []tunnelapply.Parent, found bool)
}

// Tailles maximales des corps de requête (A32.20, DÉCIDÉ le 2026-12-27) ; au-delà :
// 413 payload_too_large.
const (
	MaxSessionBody = 4 << 10  // POST /api/v0/session
	MaxObjectBody  = 64 << 10 // objet ; plafond de toute requête sans en-tête de groupe
	MaxBulkBody    = 2 << 20  // opération groupée (CloisonOS-API-Force-Create, -Delete)
	// MaxRequestBody : plafond absolu, compilé, de toute requête du service web
	// (API et interface), quel que soit le chemin ; aucun réglage ne le relève.
	MaxRequestBody = MaxBulkBody
)

// bulk dit si la requête se déclare opération groupée (ForceCreateHeader ou
// ForceDeleteHeader, headers.go), valeur « true », casse indifférente. Les
// anciens noms (X-Force-Create, X-Force-Delete) n'ont plus aucun effet (A43).
func bulk(r *http.Request) bool {
	return strings.EqualFold(r.Header.Get(ForceCreateHeader), "true") ||
		strings.EqualFold(r.Header.Get(ForceDeleteHeader), "true")
}

// isAPI dit si un chemin relève de l'API (tout /api/…) plutôt que de l'interface web.
func isAPI(p string) bool { return p == "/api" || strings.HasPrefix(p, apiv0.Namespace) }

// Server regroupe les dépendances des routes.
type Server struct {
	Auth      authd.Checker
	Sessions  *session.Store
	PerOrigin *ratelimit.Limiter // échecs par adresse du client
	PerUser   *ratelimit.Limiter // échecs par compte saisi
	Status    *status.Source
	// StatusUnhealthyCode : statut HTTP de GET /api/v0/status quand l'état est
	// unhealthy (réglage status.unhealthy_code) : 503, ou 200. 0 : 503.
	StatusUnhealthyCode int
	// StatusPrivate : état minimal désactivé (réglage status.public à false) : 204
	// sans corps à toute requête sans session.
	StatusPrivate bool
	Audit         audit.Logger
	// Automatic : objets automatiques, en lecture seule ; nil : aucun.
	Automatic AutomaticSource
	// EnclavesFile : fichier d'état des Enclaves (enclavestate.Path), source de
	// /enclaves et /interfaces ; vide : traité comme un fichier absent.
	EnclavesFile string
	// Network : configuration réseau enregistrée (alias, cases) et son application ;
	// nil : aucune, ses routes répondent 503 config_unavailable.
	Network *netapply.Manager
	// BootID : démarrage courant (kern.boot_id, comme enclavestate.File.BootID) ; un
	// état relevé pendant un autre est tenu pour absent. Vide : non comparé.
	BootID string
	// Floor : durée minimale d'une réponse à POST /api/v0/session, succès ou échec.
	Floor time.Duration
	// Web : fichiers statiques de l'interface web (cloisonos#22, paquet webui) ;
	// nil : aucune interface web.
	Web http.Handler
	// Ready dit si l'appliance est initialisée (compte initial créé sur la console,
	// B29) ; tant qu'elle ne l'est pas, toute requête reçoit 503 not_initialized,
	// sans atteindre aucune route ni cloison-authd ; seuls les fichiers statiques
	// de l'interface web restent servis. nil : toujours prête (tests).
	Ready func() bool

	sleep func(context.Context, time.Duration)
}

// Handler renvoie le routeur, avec les en-têtes de sécurité sur toute réponse.
func (s *Server) Handler() http.Handler {
	if s.sleep == nil {
		s.sleep = func(ctx context.Context, d time.Duration) {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-t.C:
			case <-ctx.Done():
			}
		}
	}
	// Routes de l'API (table routes, d'où la spécification OpenAPI est aussi
	// produite), chacune avec sa méthode : le ServeMux répond lui-même 405 (avec
	// Allow) à une autre méthode sur un chemin connu, 404 sinon ; problems rend ces
	// deux réponses au format RFC 9457.
	api := s.apiMux(nil)

	root := http.NewServeMux()
	root.Handle(apiv0.Namespace, problems(api))
	if s.Web != nil {
		// Sans méthode dans le motif : le paquet webui refuse lui-même ce qui n'est
		// ni GET ni HEAD. Les anciennes routes /v0/… n'y ont aucun alias (404).
		root.Handle("/", webHeaders(s.Web))
	} else {
		root.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			writeProblem(w, apiv0.CodeNotFound, "Ressource inconnue.")
		})
	}
	// Contrôles de sécurité avant tout le reste, sur tout chemin : taille des
	// corps (413), puis en-têtes CloisonOS-* (400 invalid_header), avant
	// l'appliance non initialisée (503), le routage et l'authentification.
	return apiHeaders(limitBody(checkHeaders(s.initialized(root))), s.Web != nil)
}

// apiMux enregistre les routes de la table dans un ServeMux ; record, s'il n'est
// pas nil, reçoit chaque motif enregistré (test de conformité à la spécification).
func (s *Server) apiMux(record func(pattern string)) *http.ServeMux {
	mux := http.NewServeMux()
	for _, rt := range routes {
		pattern := rt.method + " " + apiv0.Base + rt.path
		mux.HandleFunc(pattern, rt.handler(s))
		if record != nil {
			record(pattern)
		}
	}
	return mux
}

// problems rend au format RFC 9457 les réponses que le ServeMux de l'API produit
// lui-même : 405 (méthode non admise sur un chemin connu, Allow conservé) et 404.
func problems(mux *http.ServeMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, pattern := mux.Handler(r); pattern != "" {
			mux.ServeHTTP(w, r)
			return
		}
		c := &capture{h: http.Header{}}
		mux.ServeHTTP(c, r)
		if c.code == http.StatusMethodNotAllowed {
			w.Header().Set("Allow", c.h.Get("Allow"))
			writeProblem(w, apiv0.CodeMethodNotAllowed, "Méthode non admise.")
			return
		}
		writeProblem(w, apiv0.CodeNotFound, "Ressource inconnue.")
	})
}

// capture garde le statut et les en-têtes d'une réponse du ServeMux, sans son corps.
type capture struct {
	h    http.Header
	code int
}

func (c *capture) Header() http.Header         { return c.h }
func (c *capture) Write(b []byte) (int, error) { return len(b), nil }
func (c *capture) WriteHeader(code int)        { c.code = code }

// limitBody pose la limite des corps de toute requête, API et interface web,
// avant le routage et l'authentification : MaxObjectBody, ou MaxRequestBody
// (plafond absolu) pour une requête qui se déclare opération groupée. Refus
// immédiat si la longueur annoncée la dépasse ; sinon, lecture coupée à la
// limite, Content-Length absent ou faux compris, sans jamais garder plus en
// mémoire. Chaque route borne ensuite son corps à sa propre taille (body.go) :
// un en-tête de groupe sur une route qui n'en admet pas n'ouvre rien.
//
// Tout 413, d'ici ou d'une route, ferme la connexion en douceur (closeGently).
func limitBody(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		limit := int64(MaxObjectBody)
		if bulk(r) {
			limit = MaxRequestBody
		}
		body := &countedBody{ReadCloser: r.Body}
		r.Body = http.MaxBytesReader(w, body, limit)
		gw := w
		var guard *sizeGuard
		if r.ProtoMajor == 1 {
			guard = &sizeGuard{ResponseWriter: w}
			gw = guard
		}
		if r.ContentLength > limit {
			// Refus sur la longueur annoncée : le corps n'est pas lu pour la requête.
			tooLarge(limit).write(gw)
		} else {
			h.ServeHTTP(gw, r)
		}
		if guard != nil && guard.tooLarge {
			closeGently(w, r, body)
		}
	})
}

// DrainTimeout borne la lecture, après un 413, du reste d'un corps refusé.
const DrainTimeout = 2 * time.Second

// countedBody compte les octets lus du corps de la requête.
type countedBody struct {
	io.ReadCloser
	n int64
}

func (b *countedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.n += int64(n)
	return n, err
}

// sizeGuard repère un 413 (HTTP/1.x) : il y ajoute Connection: close et laisse
// lire le corps après la réponse (EnableFullDuplex), pour closeGently.
type sizeGuard struct {
	http.ResponseWriter
	tooLarge bool
	wrote    bool
}

func (g *sizeGuard) WriteHeader(code int) {
	if !g.wrote && code == http.StatusRequestEntityTooLarge {
		g.tooLarge = true
		g.ResponseWriter.Header().Set("Connection", "close")
		_ = http.NewResponseController(g.ResponseWriter).EnableFullDuplex()
	}
	g.wrote = true
	g.ResponseWriter.WriteHeader(code)
}

func (g *sizeGuard) Write(b []byte) (int, error) {
	g.wrote = true
	return g.ResponseWriter.Write(b)
}

// Unwrap : ResponseController (Flush, délais) atteint la réponse d'origine.
func (g *sizeGuard) Unwrap() http.ResponseWriter { return g.ResponseWriter }

// closeGently termine un 413 en HTTP/1.x sans couper le client en plein envoi :
// fermer aussitôt, le reste du corps non lu, ferait rejeter la connexion (RST)
// et le client verrait « broken pipe » avant d'avoir lu la réponse (cloisonos#45).
// La réponse complète (Connection: close) part d'abord ; le reste du corps est
// ensuite lu et jeté, au plus jusqu'au plafond absolu MaxRequestBody (octets déjà
// lus compris) et pendant DrainTimeout au plus ; la connexion est fermée ensuite
// par le serveur. Rien de ce qui est lu n'est gardé ni interprété. Un client qui
// attend 100 Continue sans avoir rien envoyé n'enverra pas son corps : rien à lire.
func closeGently(w http.ResponseWriter, r *http.Request, body *countedBody) {
	rc := http.NewResponseController(w)
	_ = rc.Flush()
	if body.n == 0 && strings.EqualFold(r.Header.Get("Expect"), "100-continue") {
		return
	}
	left := MaxRequestBody - body.n
	if left <= 0 {
		return
	}
	_ = rc.SetReadDeadline(time.Now().Add(DrainTimeout))
	_, _ = io.CopyN(io.Discard, body, left)
}

// tooLarge : 413 payload_too_large, avec la limite dépassée.
func tooLarge(limit int64) *problem {
	return &problem{code: apiv0.CodePayloadTooLarge, maxBytes: limit,
		detail: "Corps de requête trop long (" + strconv.FormatInt(limit, 10) + " octets au plus)."}
}

// initialized ferme l'API tant que l'appliance n'est pas initialisée (B29,
// cloisonos#17) : même réponse pour toute route, avant tout traitement.
//
// Seule exception, quand une interface web est branchée : ses fichiers statiques
// restent servis, pour qu'elle dise elle-même que l'appliance n'est pas
// initialisée (cloisonos#22, A37). Ils sont publics, identiques pour tous et sans
// donnée ; les servir n'atteint aucune route de l'API ni cloison-authd.
func (s *Server) initialized(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		static := s.Web != nil && !isAPI(r.URL.Path)
		if s.Ready != nil && !s.Ready() && !static {
			w.Header().Set("Retry-After", "30")
			writeProblem(w, apiv0.CodeNotInitialized,
				"Appliance non initialisée : le compte initial se crée sur la console.")
			return
		}
		h.ServeHTTP(w, r)
	})
}

// apiHeaders : en-têtes communs ; CSP fermée et no-store pour l'API (aucun contenu
// actif, réponses authentifiées), et pour tout chemin sans interface web.
func apiHeaders(h http.Handler, web bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("Strict-Transport-Security", "max-age=31536000")
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("Referrer-Policy", "no-referrer")
		hd.Set("Cross-Origin-Opener-Policy", "same-origin")
		hd.Set("Cross-Origin-Resource-Policy", "same-origin")
		if isAPI(r.URL.Path) || !web {
			hd.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
			hd.Set("Cache-Control", "no-store")
		}
		h.ServeHTTP(w, r)
	})
}

// WebCSP : politique de l'interface web. Tout vient de l'origine même : aucune
// ressource externe, aucun script ni style en ligne, aucun eval. Les formulaires
// ne s'envoient que par script (form-action 'none') : sans script, une phrase de
// passe ne part jamais dans une URL. Le DOM ne reçoit que du texte
// (require-trusted-types-for).
const WebCSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; " +
	"connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'; " +
	"require-trusted-types-for 'script'"

// webHeaders : en-têtes propres à l'interface web, en plus de ceux d'apiHeaders.
func webHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("Content-Security-Policy", WebCSP)
		hd.Set("X-Frame-Options", "DENY")
		hd.Set("Permissions-Policy", "camera=(), geolocation=(), microphone=(), payment=(), usb=()")
		h.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// problem est une erreur à rendre au format RFC 9457 ; son statut est celui de
// son code (apiv0.StatusOf).
type problem struct {
	code     string
	cause    string // raison stable d'un corps refusé, pour l'audit (body.go) ; jamais rendue
	detail   string
	fields   []apiv0.FieldError
	maxBytes int64
}

// Error : un problème est aussi une erreur, que rend une fonction de modification.
func (p *problem) Error() string { return p.code }

func (p *problem) write(w http.ResponseWriter) {
	if c, ok := w.(*changeWriter); ok {
		c.refused = p.code
	}
	st := apiv0.StatusOf(p.code)
	w.Header().Set("Content-Type", apiv0.ProblemType)
	w.WriteHeader(st)
	_ = json.NewEncoder(w).Encode(apiv0.Problem{Type: apiv0.TypeOf(p.code), Title: http.StatusText(st),
		Status: st, Detail: p.detail, Code: p.code, Errors: p.fields, MaxBytes: p.maxBytes})
}

// writeProblem rend une erreur RFC 9457 : code stable (qui fixe le statut),
// explication.
func writeProblem(w http.ResponseWriter, code, detail string, fields ...apiv0.FieldError) {
	(&problem{code: code, detail: detail, fields: fields}).write(w)
}

// origin renvoie l'adresse du client (en-tête PROXY), sans le port.
func origin(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// Transports de la session, champ « transport » de POST /api/v0/session.
const (
	transportBearer = "bearer" // défaut : jeton rendu dans le corps
	transportCookie = "cookie" // interface web : cookie HttpOnly et jeton anti-CSRF
)

// SessionCookie : cookie de session de l'interface web. Le préfixe __Host- impose
// au navigateur Secure, Path=/ et l'absence de Domain.
const SessionCookie = "__Host-cloison-session"

type loginRequest struct {
	User      string `json:"user"`
	Password  string `json:"password"`
	Code      string `json:"code"`
	Transport string `json:"transport"`
}

type loginResponse struct {
	// Token : transport « bearer » seulement ; avec « cookie », le jeton n'est
	// jamais lisible par un script.
	Token             string    `json:"token,omitempty"`
	CSRFToken         string    `json:"csrf_token,omitempty"`
	ExpiresAt         time.Time `json:"expires_at"`
	SecondFactor      string    `json:"second_factor"`
	RecoveryCodesLeft *int      `json:"recovery_codes_left,omitempty"`
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	org := origin(r)
	// Corps déjà analysé et validé (body.go) : un corps mal formé n'arrive jamais ici,
	// ni au compteur d'échecs.
	req := received[loginRequest](r)
	defer func() { req.Password, req.Code = "", "" }()
	if req.Transport == "" {
		req.Transport = transportBearer
	}

	// Compter, puis vérifier (ADR-0018, cloisonos#70) : l'essai est réservé, compté
	// d'avance comme un échec, par origine puis par compte, avant toute
	// vérification. Une rafale simultanée n'obtient pas plus de places que la
	// limite n'en laisse ; les autres essais reçoivent 429 sans atteindre
	// cloison-authd.
	byOrigin, ok, until := s.PerOrigin.Reserve("o:" + org)
	if !ok {
		s.limited(w, org, req.User, "origin", until)
		return
	}
	byUser, ok, until := s.PerUser.Reserve("u:" + req.User)
	if !ok {
		byOrigin.Release()
		s.limited(w, org, req.User, "user", until)
		return
	}

	res := s.Auth.Check(r.Context(), req.User, req.Password, req.Code, org)
	// Délai plancher commun : la durée ne trahit ni le motif ni l'existence du compte.
	if d := s.Floor - time.Since(start); d > 0 {
		s.sleep(r.Context(), d)
	}

	switch res.Outcome {
	case authd.Accepted:
		// Un succès n'est pas un échec : la réservation de l'origine est rendue ;
		// le compteur du compte est effacé.
		byOrigin.Release()
		s.PerUser.Reset("u:" + req.User)
		token, sess := s.Sessions.Create(session.Session{User: req.User, Recovery: res.Recovery,
			RecoveryLeft: res.RecoveryLeft, Origin: org})
		factor := "totp"
		resp := loginResponse{ExpiresAt: sess.Expires.UTC(), SecondFactor: factor}
		if req.Transport == transportCookie {
			setSessionCookie(w, token, int(time.Until(sess.Expires).Seconds()))
			resp.CSRFToken = session.CSRFToken(token)
		} else {
			resp.Token = token
		}
		if res.Recovery {
			factor = "recovery"
			resp.SecondFactor = factor
			n := res.RecoveryLeft
			resp.RecoveryCodesLeft = &n
		}
		s.Audit.Event("session.opened", "user", req.User, "origin", org, "factor", factor,
			"expires", sess.Expires.UTC().Format(time.RFC3339), "transport", req.Transport)
		if res.Recovery {
			s.Audit.Event("recovery_code.used", "user", req.User, "origin", org,
				"left", strconv.Itoa(res.RecoveryLeft))
		}
		writeJSON(w, http.StatusCreated, resp)
	case authd.Failed:
		// Vérification impossible : rien n'est compté.
		byOrigin.Release()
		byUser.Release()
		s.Audit.Event("session.error", "user", req.User, "origin", org, "reason", "authd")
		writeProblem(w, apiv0.CodeAuthUnavailable,
			"Vérification des identifiants indisponible.")
	default: // Refused, Locked : même réponse ; l'échec reste compté (réservation gardée).
		s.Audit.Event("session.refused", "user", req.User, "origin", org, "reason", res.Outcome.String())
		writeProblem(w, apiv0.CodeAuthenticationFailed, "Identifiants refusés.")
	}
}

func (s *Server) limited(w http.ResponseWriter, org, user, key string, until time.Time) {
	secs := int(time.Until(until).Seconds()) + 1
	s.Audit.Event("session.limited", "user", user, "origin", org, "key", key)
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	writeProblem(w, apiv0.CodeTooManyAttempts,
		"Trop d'essais. Réessayez plus tard.")
}

// setSessionCookie pose le cookie de session pour maxAge secondes, ou l'efface si
// maxAge est négatif. Secure, HttpOnly, SameSite=Strict ; durée bornée par celle
// de la session, non renouvelable.
func setSessionCookie(w http.ResponseWriter, token string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: SessionCookie, Value: token, Path: "/", MaxAge: maxAge,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

type authed struct {
	token  string
	sess   session.Session
	cookie bool // session portée par le cookie (interface web)
}

// presented dit si la requête présente une session, valable ou non : en-tête
// Authorization (même vide ou mal formé) ou cookie de session.
func presented(r *http.Request) bool {
	if len(r.Header.Values("Authorization")) > 0 {
		return true
	}
	_, err := r.Cookie(SessionCookie)
	return err == nil
}

// session rend la session présentée : jeton Bearer, sinon cookie de session.
// L'en-tête Authorization, s'il est présent, l'emporte et le cookie est ignoré.
// Session absente, inconnue ou expirée : la réponse 401 est écrite et ok est faux.
func (s *Server) session(w http.ResponseWriter, r *http.Request) (a authed, ok bool) {
	auth := r.Header.Values("Authorization")
	if len(auth) > 0 {
		a.token, ok = strings.CutPrefix(auth[0], "Bearer ")
	} else if c, err := r.Cookie(SessionCookie); err == nil {
		a.token, ok, a.cookie = c.Value, true, true
	}
	if !ok {
		w.Header().Set("WWW-Authenticate", `Bearer realm="cloisonos"`)
		writeProblem(w, apiv0.CodeUnauthenticated, "Session requise.")
		return authed{}, false
	}
	if a.sess, ok = s.Sessions.Get(a.token); !ok {
		if a.cookie {
			setSessionCookie(w, "", -1)
		}
		w.Header().Set("WWW-Authenticate", `Bearer realm="cloisonos", error="invalid_token"`)
		writeProblem(w, apiv0.CodeInvalidToken, "Session inconnue ou expirée.")
		return authed{}, false
	}
	return a, true
}

// withSession exige une session valide. Avec le cookie, que le navigateur joint de
// lui-même, toute méthode qui n'est pas sûre (RFC 9110 § 9.2.1) exige en plus le
// jeton anti-CSRF.
func (s *Server) withSession(h func(http.ResponseWriter, *http.Request, authed)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a, ok := s.session(w, r)
		if !ok {
			return
		}
		if a.cookie && !safeMethod(r.Method) && !session.Equal(r.Header.Get(CSRFHeader), session.CSRFToken(a.token)) {
			s.Audit.Event("session.csrf_refused", "user", a.sess.User, "origin", origin(r),
				"method", r.Method, "path", r.URL.Path)
			writeProblem(w, apiv0.CodeCSRFFailed, "Jeton anti-CSRF absent ou invalide.")
			return
		}
		h(w, r, a)
	}
}

// withOptionalSession sert une route publique dont la réponse change avec une
// session. Une session présentée doit être valable : inconnue, expirée ou mal
// formée, elle reçoit 401, jamais la réponse publique. Un client qui croit être
// authentifié ne prend ainsi pas l'état minimal pour le détail. Méthodes sûres
// seulement : aucun jeton anti-CSRF n'y est contrôlé.
func (s *Server) withOptionalSession(h func(http.ResponseWriter, *http.Request, *authed)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !presented(r) {
			h(w, r, nil)
			return
		}
		if a, ok := s.session(w, r); ok {
			h(w, r, &a)
		}
	}
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request, a authed) {
	s.Sessions.Delete(a.token)
	if a.cookie {
		setSessionCookie(w, "", -1)
	}
	s.Audit.Event("session.closed", "user", a.sess.User, "origin", origin(r))
	w.WriteHeader(http.StatusNoContent)
}

type whoamiResponse struct {
	User              string    `json:"user"`
	SecondFactor      string    `json:"second_factor"`
	RecoveryCodesLeft *int      `json:"recovery_codes_left,omitempty"`
	ExpiresAt         time.Time `json:"expires_at"`
	// CSRFToken : session par cookie seulement, pour qu'une page rechargée le
	// retrouve. Une autre origine ne peut pas lire cette réponse (aucun CORS).
	CSRFToken string `json:"csrf_token,omitempty"`
}

func (s *Server) whoami(w http.ResponseWriter, r *http.Request, a authed) {
	resp := whoamiResponse{User: a.sess.User, SecondFactor: "totp", ExpiresAt: a.sess.Expires.UTC()}
	if a.cookie {
		resp.CSRFToken = session.CSRFToken(a.token)
	}
	if a.sess.Recovery {
		resp.SecondFactor = "recovery"
		n := a.sess.RecoveryLeft
		resp.RecoveryCodesLeft = &n
	}
	writeJSON(w, http.StatusOK, resp)
}

// statusRetryAfter : délai, en secondes, annoncé avec le 503 d'un état unhealthy.
const statusRetryAfter = "30"

// status rend l'état de l'appliance (A38.2) : état minimal sans session, détail
// avec. Tout vient du dernier relevé fait en arrière-plan (paquet status) : une
// requête ne déclenche aucune sonde, n'atteint pas cloison-authd et ne touche
// pas aux compteurs des échecs de connexion.
//
// 503 si l'état est unhealthy (ou StatusUnhealthyCode), avec le corps JSON de
// l'état : application/json et components le distinguent de 503 not_initialized
// (application/problem+json et code) comme du 503 d'une passerelle.
func (s *Server) status(w http.ResponseWriter, r *http.Request, a *authed) {
	if a == nil && s.StatusPrivate {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	var body any
	d := s.Status.Get()
	if body = d; a == nil {
		body = d.Public()
	}
	code := http.StatusOK
	if d.Status == status.Unhealthy && s.StatusUnhealthyCode != http.StatusOK {
		code = http.StatusServiceUnavailable
		w.Header().Set("Retry-After", statusRetryAfter)
	}
	writeJSON(w, code, body)
}

type automaticResponse struct {
	Parents []tunnelapply.Parent `json:"parents"`
	// Rules : règles des Enclaves ; nil si elles ne sont pas connues, ou pour un tunnel.
	Rules []automaticRule `json:"rules,omitzero"`
}

// automaticRule est une règle pf posée par la plateforme (enclavestate.Rule).
type automaticRule struct {
	Enclave   enclaves.EnclaveRef `json:"enclave"`
	Order     int                 `json:"order"`
	Section   string              `json:"section"`
	Origin    string              `json:"origin"`
	Reason    string              `json:"reason"`
	Interface string              `json:"interface,omitempty"`
	Text      string              `json:"text"`
	ReadOnly  bool                `json:"read_only"`
}

// automatic : objets automatiques (alias et règles en lecture seule), regroupés par
// parent. /api/v0/enclaves/automatic : tous ; /api/v0/enclaves/{enclave}/automatic :
// ceux d'une Enclave ; /api/v0/enclaves/{enclave}/tunnels/{tunnel}/automatic : ceux
// d'un tunnel. Enclave et tunnel se désignent par leur nom, leur UUID ou leur
// identifiant numérique (16 bits : ils portent une ancre pf). Lecture seule : ces
// objets ne se modifient que par leur parent. S'y ajoutent, hors d'un tunnel, les règles
// que cloison-enclave publie pour chaque Enclave.
func (s *Server) automatic(w http.ResponseWriter, r *http.Request, a authed) {
	_, ok := query(w, r)
	if !ok {
		return
	}
	var refs [2]naming.Ref
	for i, name := range []string{"enclave", "tunnel"} {
		v := r.PathValue(name)
		if v == "" {
			continue
		}
		if refs[i], ok = ref(w, name, v, naming.MaxAnchorID); !ok {
			return
		}
	}
	resp := automaticResponse{Parents: []tunnelapply.Parent{}}
	found := refs[0].IsZero()
	if s.Automatic != nil {
		resp.Parents, found = s.Automatic.Automatic(refs[0], refs[1])
	}
	if refs[1].IsZero() {
		id := -1 // toutes les Enclaves
		if !refs[0].IsZero() {
			st, _, ok := s.enclaveState(w)
			if !ok {
				return
			}
			e, partial := findEnclave(st, refs[0])
			if e == nil && !found {
				notFound(w, refs[0], partial, "Enclave inconnue.")
				return
			}
			if e != nil {
				id, found = int(e.ID), true
			}
		}
		if found && (id >= 0 || refs[0].IsZero()) {
			if resp.Rules, ok = s.rules(w, id); !ok {
				return
			}
		}
	}
	if !found {
		writeProblem(w, apiv0.CodeNotFound, "Enclave ou tunnel inconnu.")
		return
	}
	if resp.Parents == nil {
		resp.Parents = []tunnelapply.Parent{}
	}
	writeJSON(w, http.StatusOK, resp)
}
