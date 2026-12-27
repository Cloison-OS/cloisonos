// SPDX-License-Identifier: BSD-2-Clause

// Package api porte les routes de l'API v0 minimale (squelette v0, cloisonos#19) :
// ouverture et fermeture de session (compte local + TOTP ou code de secours, A15),
// whoami et status en lecture seule, et lecture des objets automatiques par parent
// (ADR-0034, section « Automatiques »). Aucune écriture de configuration.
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
	// Web : fichiers statiques de l'interface web (cloisonos#22) ; nil si absent.
	Web http.Handler
	// Ready dit si l'appliance est initialisée (compte initial créé sur la console,
	// B29) ; tant qu'elle ne l'est pas, toute requête reçoit 503 not_initialized,
	// sans atteindre aucune route ni cloison-authd. nil : toujours prête (tests).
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
	if s.Web != nil {
		mux.Handle("GET /", webHeaders(s.Web))
	}
	return apiHeaders(s.initialized(mux))
}

// initialized ferme l'API tant que l'appliance n'est pas initialisée (B29,
// cloisonos#17) : même réponse pour toute route, avant tout traitement.
func (s *Server) initialized(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.Ready != nil && !s.Ready() {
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
		if strings.HasPrefix(r.URL.Path, "/v0/") {
			hd.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
			hd.Set("Cache-Control", "no-store")
		}
		h.ServeHTTP(w, r)
	})
}

// webHeaders : CSP de l'interface web, sans ressource externe ni code en ligne.
func webHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; "+
			"style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; "+
			"base-uri 'none'; frame-ancestors 'none'")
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

type loginRequest struct {
	User     string `json:"user"`
	Password string `json:"password"`
	Code     string `json:"code"`
}

type loginResponse struct {
	Token             string    `json:"token"`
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
		resp := loginResponse{Token: token, ExpiresAt: sess.Expires.UTC(), SecondFactor: factor}
		if res.Recovery {
			factor = "recovery"
			resp.SecondFactor = factor
			n := res.RecoveryLeft
			resp.RecoveryCodesLeft = &n
		}
		s.Audit.Event("session.opened", "user", req.User, "origin", org, "factor", factor,
			"expires", sess.Expires.UTC().Format(time.RFC3339))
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

type authed struct {
	token string
	sess  session.Session
}

// withSession exige un jeton Bearer valide.
func (s *Server) withSession(h func(http.ResponseWriter, *http.Request, authed)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok {
			w.Header().Set("WWW-Authenticate", `Bearer realm="cloisonos"`)
			writeError(w, http.StatusUnauthorized, "unauthenticated", "Session requise.")
			return
		}
		sess, ok := s.Sessions.Get(tok)
		if !ok {
			w.Header().Set("WWW-Authenticate", `Bearer realm="cloisonos", error="invalid_token"`)
			writeError(w, http.StatusUnauthorized, "invalid_token", "Session inconnue ou expirée.")
			return
		}
		h(w, r, authed{token: tok, sess: sess})
	}
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request, a authed) {
	s.Sessions.Delete(a.token)
	s.Audit.Event("session.closed", "user", a.sess.User, "origin", origin(r))
	w.WriteHeader(http.StatusNoContent)
}

type whoamiResponse struct {
	User              string    `json:"user"`
	SecondFactor      string    `json:"second_factor"`
	RecoveryCodesLeft *int      `json:"recovery_codes_left,omitempty"`
	ExpiresAt         time.Time `json:"expires_at"`
}

func (s *Server) whoami(w http.ResponseWriter, r *http.Request, a authed) {
	resp := whoamiResponse{User: a.sess.User, SecondFactor: "totp", ExpiresAt: a.sess.Expires.UTC()}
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
