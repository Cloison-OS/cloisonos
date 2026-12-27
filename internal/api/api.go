// SPDX-License-Identifier: BSD-2-Clause

// Package api porte les routes de l'API v0 minimale (squelette v0, cloisonos#19) :
// ouverture et fermeture de session (compte local + TOTP ou code de secours, A15),
// whoami et status en lecture seule, et lecture des objets automatiques par parent
// (ADR-0034, section « Automatiques »). Aucune écriture de configuration.
//
// La session se transporte de deux façons, au choix du client à l'ouverture :
// jeton Bearer (CLI, automates) ou cookie HttpOnly avec jeton anti-CSRF (interface
// web, cloisonos#22). Les fichiers de l'interface web sont servis à la racine.
//
// Un objet se désigne par son identifiant numérique ou par son UUID, au choix
// (ADR-0034, révision du 2026-12-24, § 1) : /v0/enclaves/2/tunnels/42 et
// /v0/enclaves/<uuid>/tunnels/<uuid> sont la même ressource.
//
// Réponses d'échec de connexion identiques quel que soit le motif (compte inconnu,
// hors du groupe cloison-admin, phrase de passe ou code faux, second facteur
// verrouillé), avec un délai plancher commun ; le motif réel ne va qu'à l'audit.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/audit"
	"github.com/Cloison-OS/cloisonos/internal/authd"
	"github.com/Cloison-OS/cloisonos/internal/ratelimit"
	"github.com/Cloison-OS/cloisonos/internal/session"
	"github.com/Cloison-OS/cloisonos/internal/status"
	"github.com/Cloison-OS/cloisonos/internal/tunnelapply"
	"github.com/Cloison-OS/cloisonos/internal/tunnelrules"
)

// AutomaticSource donne les objets automatiques appliqués, regroupés par parent
// (*tunnelapply.Manager le fournit). enclave et tunnel : identifiant numérique ou
// UUID, vides pour tout rendre ; found est faux si l'objet désigné est inconnu.
type AutomaticSource interface {
	Automatic(enclave, tunnel string) (parents []tunnelapply.Parent, found bool)
}

// apiPrefix : préfixe des routes de l'API ; tout autre chemin relève de
// l'interface web. Il passera à « /api/v0/ » (A32.6, cloisonos#46).
const apiPrefix = "/v0/"

// MaxBody borne le corps des requêtes JSON.
const MaxBody = 4096

// Server regroupe les dépendances des routes.
type Server struct {
	Auth      authd.Checker
	Sessions  *session.Store
	PerOrigin *ratelimit.Limiter // échecs par adresse du client
	PerUser   *ratelimit.Limiter // échecs par compte saisi
	Status    *status.Source
	Audit     audit.Logger
	// Automatic : objets automatiques, en lecture seule ; nil : aucun.
	Automatic AutomaticSource
	// Floor : durée minimale d'une réponse à POST /v0/session, succès ou échec.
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
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v0/session", s.login)
	mux.HandleFunc("DELETE /v0/session", s.withSession(s.logout))
	mux.HandleFunc("GET /v0/whoami", s.withSession(s.whoami))
	mux.HandleFunc("GET /v0/status", s.withSession(s.status))
	mux.HandleFunc("GET /v0/automatic", s.withSession(s.automatic))
	// Routes à désignation d'objet : la méthode est contrôlée dans le handler, pour
	// répondre 405 et non 404 à une écriture.
	mux.HandleFunc("/v0/enclaves/{enclave}/automatic", getOnly(s.withSession(s.automatic)))
	mux.HandleFunc("/v0/enclaves/{enclave}/tunnels/{tunnel}/automatic", getOnly(s.withSession(s.automatic)))
	// Route connue avec une autre méthode : 405 et Allow ; sinon 404, en JSON.
	allow := map[string]string{"/v0/session": "POST, DELETE", "/v0/whoami": "GET", "/v0/status": "GET",
		"/v0/automatic": "GET"}
	mux.HandleFunc("/v0/", func(w http.ResponseWriter, r *http.Request) {
		if a, ok := allow[r.URL.Path]; ok {
			w.Header().Set("Allow", a)
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Méthode non admise.")
			return
		}
		writeError(w, http.StatusNotFound, "not_found", "Ressource inconnue.")
	})
	// Sans méthode dans le motif : « GET / » entrerait en conflit avec « /v0/ »
	// (ServeMux). Le paquet webui refuse lui-même ce qui n'est ni GET ni HEAD.
	if s.Web != nil {
		mux.Handle("/", webHeaders(s.Web))
	}
	return apiHeaders(s.initialized(mux))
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
		static := s.Web != nil && !strings.HasPrefix(r.URL.Path, apiPrefix)
		if s.Ready != nil && !s.Ready() && !static {
			w.Header().Set("Retry-After", "30")
			writeError(w, http.StatusServiceUnavailable, "not_initialized",
				"Appliance non initialisée : le compte initial se crée sur la console.")
			return
		}
		h.ServeHTTP(w, r)
	})
}

// apiHeaders : en-têtes communs ; CSP fermée pour l'API (aucun contenu actif).
func apiHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("Strict-Transport-Security", "max-age=31536000")
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("Referrer-Policy", "no-referrer")
		hd.Set("Cross-Origin-Opener-Policy", "same-origin")
		hd.Set("Cross-Origin-Resource-Policy", "same-origin")
		if strings.HasPrefix(r.URL.Path, apiPrefix) {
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

type apiError struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, kind, msg string) {
	writeJSON(w, code, apiError{Error: kind, Message: msg})
}

// origin renvoie l'adresse du client (en-tête PROXY), sans le port.
func origin(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// Transports de la session, champ « transport » de POST /v0/session.
const (
	transportBearer = "bearer" // défaut : jeton rendu dans le corps
	transportCookie = "cookie" // interface web : cookie HttpOnly et jeton anti-CSRF
)

// SessionCookie : cookie de session de l'interface web. Le préfixe __Host- impose
// au navigateur Secure, Path=/ et l'absence de Domain.
const SessionCookie = "__Host-cloison-session"

// CSRFHeader porte le jeton anti-CSRF des requêtes authentifiées par cookie.
const CSRFHeader = "X-CSRF-Token"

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

func decodeJSON(r *http.Request, v any) error {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/json" {
		return errors.New("type")
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, MaxBody+1))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("contenu après l'objet JSON")
	}
	return nil
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	org := origin(r)
	var req loginRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request",
			"Corps attendu : objet JSON {user, password, code}.")
		return
	}
	defer func() { req.Password, req.Code = "", "" }()
	if req.Transport == "" {
		req.Transport = transportBearer
	}
	if req.Transport != transportBearer && req.Transport != transportCookie {
		writeError(w, http.StatusBadRequest, "bad_request",
			"Transport attendu : « bearer » ou « cookie ».")
		return
	}

	if b, until := s.PerOrigin.Blocked("o:" + org); b {
		s.limited(w, org, req.User, "origin", until)
		return
	}
	if b, until := s.PerUser.Blocked("u:" + req.User); b {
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
		s.Audit.Event("session.error", "user", req.User, "origin", org, "reason", "authd")
		writeError(w, http.StatusServiceUnavailable, "unavailable",
			"Vérification des identifiants indisponible.")
	default: // Refused, Locked : même réponse
		s.PerOrigin.Fail("o:" + org)
		s.PerUser.Fail("u:" + req.User)
		s.Audit.Event("session.refused", "user", req.User, "origin", org, "reason", res.Outcome.String())
		writeError(w, http.StatusUnauthorized, "authentication_failed", "Identifiants refusés.")
	}
}

func (s *Server) limited(w http.ResponseWriter, org, user, key string, until time.Time) {
	secs := int(time.Until(until).Seconds()) + 1
	s.Audit.Event("session.limited", "user", user, "origin", org, "key", key)
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	writeError(w, http.StatusTooManyRequests, "too_many_attempts",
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

// withSession exige une session valide : jeton Bearer, sinon cookie de session.
// L'en-tête Authorization, s'il est présent, l'emporte et le cookie est ignoré.
// Avec le cookie, que le navigateur joint de lui-même, toute méthode qui n'est pas
// sûre (RFC 9110 § 9.2.1) exige en plus le jeton anti-CSRF.
func (s *Server) withSession(h func(http.ResponseWriter, *http.Request, authed)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a := authed{}
		tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok && r.Header.Get("Authorization") == "" {
			if c, err := r.Cookie(SessionCookie); err == nil {
				tok, ok, a.cookie = c.Value, true, true
			}
		}
		if !ok {
			w.Header().Set("WWW-Authenticate", `Bearer realm="cloisonos"`)
			writeError(w, http.StatusUnauthorized, "unauthenticated", "Session requise.")
			return
		}
		sess, ok := s.Sessions.Get(tok)
		if !ok {
			if a.cookie {
				setSessionCookie(w, "", -1)
			}
			w.Header().Set("WWW-Authenticate", `Bearer realm="cloisonos", error="invalid_token"`)
			writeError(w, http.StatusUnauthorized, "invalid_token", "Session inconnue ou expirée.")
			return
		}
		safe := r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions
		if a.cookie && !safe && !session.Equal(r.Header.Get(CSRFHeader), session.CSRFToken(tok)) {
			s.Audit.Event("session.csrf_refused", "user", sess.User, "origin", origin(r),
				"method", r.Method, "path", r.URL.Path)
			writeError(w, http.StatusForbidden, "csrf_failed", "Jeton anti-CSRF absent ou invalide.")
			return
		}
		a.token, a.sess = tok, sess
		h(w, r, a)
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

func (s *Server) status(w http.ResponseWriter, r *http.Request, a authed) {
	writeJSON(w, http.StatusOK, s.Status.Get(r.Context()))
}

type automaticResponse struct {
	Parents []tunnelapply.Parent `json:"parents"`
}

// getOnly n'admet que GET (et HEAD) ; le reste reçoit 405 et Allow.
func getOnly(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET")
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Méthode non admise.")
			return
		}
		h(w, r)
	}
}

// automatic : objets automatiques (alias et règles en lecture seule), regroupés par
// parent. Sans désignation : tous ; /v0/enclaves/{enclave}/automatic : ceux d'une
// Enclave ; /v0/enclaves/{enclave}/tunnels/{tunnel}/automatic : ceux d'un tunnel.
// Lecture seule : ces objets ne se modifient que par leur parent.
func (s *Server) automatic(w http.ResponseWriter, r *http.Request, a authed) {
	enclave, tunnel := r.PathValue("enclave"), r.PathValue("tunnel")
	if len(r.URL.Query()) != 0 {
		writeError(w, http.StatusBadRequest, "bad_request", "Aucun paramètre admis.")
		return
	}
	for _, ref := range []string{enclave, tunnel} {
		if _, _, ok := tunnelrules.ParseRef(ref); ref != "" && !ok {
			writeError(w, http.StatusBadRequest, "bad_request",
				"Désignation attendue : identifiant numérique ou UUID.")
			return
		}
	}
	resp := automaticResponse{Parents: []tunnelapply.Parent{}}
	found := enclave == ""
	if s.Automatic != nil {
		resp.Parents, found = s.Automatic.Automatic(enclave, tunnel)
	}
	if !found {
		writeError(w, http.StatusNotFound, "not_found", "Enclave ou tunnel inconnu.")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}
