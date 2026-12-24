// SPDX-License-Identifier: BSD-2-Clause

// Package apiclient est le client de l'API v0 pour la CLI cloison (squelette v0,
// cloisonos#21).
//
// Le TLS se termine dans l'API, pas dans le relais (ADR-0025 § 5). En attendant la
// mini-PKI, le certificat de l'API est vérifié par son empreinte SHA-256, épinglée
// par l'administrateur depuis la console ; sans empreinte, aucune connexion n'est
// tentée. Profil TLS de l'ADR-0009 : TLS 1.3 seulement.
package apiclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// MaxBody borne le corps des réponses lues.
const MaxBody = 64 << 10

// ErrPin signale un certificat dont l'empreinte n'est pas celle épinglée.
var ErrPin = errors.New("empreinte du certificat inattendue")

// ParseFingerprint lit une empreinte SHA-256 en hexadécimal, avec ou sans « : »,
// majuscules ou minuscules (forme affichée par la console).
func ParseFingerprint(s string) ([sha256.Size]byte, error) {
	var fp [sha256.Size]byte
	s = strings.NewReplacer(":", "", " ", "").Replace(strings.TrimSpace(s))
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != sha256.Size {
		return fp, errors.New("empreinte invalide : SHA-256 attendu, 64 chiffres hexadécimaux")
	}
	copy(fp[:], b)
	return fp, nil
}

// FormatFingerprint rend une empreinte sous la forme de la console (AA:BB:…).
func FormatFingerprint(fp [sha256.Size]byte) string {
	h := strings.ToUpper(hex.EncodeToString(fp[:]))
	var b strings.Builder
	for i := 0; i < len(h); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(h[i : i+2])
	}
	return b.String()
}

// PinError précise l'empreinte reçue, pour que l'administrateur la compare à la console.
type PinError struct{ Got [sha256.Size]byte }

func (e *PinError) Error() string {
	return ErrPin.Error() + " (reçue : " + FormatFingerprint(e.Got) + ")"
}
func (e *PinError) Unwrap() error { return ErrPin }

// Error est une réponse d'erreur de l'API.
type Error struct {
	Status     int
	Kind       string // champ « error » : authentication_failed, too_many_attempts, invalid_token…
	Message    string
	RetryAfter time.Duration // 429 seulement
}

func (e *Error) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return "réponse " + strconv.Itoa(e.Status) + " de l'API"
}

// Session est la réponse de POST /v0/session.
type Session struct {
	Token             string    `json:"token"`
	ExpiresAt         time.Time `json:"expires_at"`
	SecondFactor      string    `json:"second_factor"`
	RecoveryCodesLeft *int      `json:"recovery_codes_left,omitempty"`
}

// Whoami est la réponse de GET /v0/whoami.
type Whoami struct {
	User              string    `json:"user"`
	SecondFactor      string    `json:"second_factor"`
	RecoveryCodesLeft *int      `json:"recovery_codes_left,omitempty"`
	ExpiresAt         time.Time `json:"expires_at"`
}

// Status est la réponse de GET /v0/status.
type Status struct {
	Product  string    `json:"product"`
	Version  string    `json:"version"`
	Flavor   string    `json:"flavor"`
	FreeBSD  string    `json:"freebsd"`
	Time     time.Time `json:"time"`
	TimeSync string    `json:"time_sync"`
	DNS      struct {
		State string `json:"state"`
		Probe string `json:"probe"`
	} `json:"dns"`
}

// Client parle à une API par son relais.
type Client struct {
	base string
	hc   *http.Client
}

// New prépare un client pour addr (« hôte » ou « hôte:port », 443 par défaut),
// certificat épinglé par pin.
func New(addr string, pin [sha256.Size]byte, timeout time.Duration) (*Client, error) {
	addr = strings.TrimSpace(addr)
	if addr == "" || strings.ContainsAny(addr, "/@?# ") {
		return nil, errors.New("adresse de l'API invalide : « hôte » ou « hôte:port » attendu")
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(strings.Trim(addr, "[]"), "443")
	}
	tr := &http.Transport{
		// Jamais de mandataire : l'API n'est jointe que par le réseau d'administration.
		Proxy: nil,
		// Une connexion par requête : le relais coupe les connexions inactives.
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		TLSClientConfig:       pinnedTLS(pin),
	}
	return &Client{base: "https://" + addr, hc: &http.Client{
		Transport: tr,
		Timeout:   timeout,
		// Aucune redirection suivie : le jeton ne part que vers l'API épinglée.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// pinnedTLS est le seul endroit où la confiance dans le certificat de l'API se
// décide. Provisoire (ADR-0018, révision du 2026-12-24) : la mini-PKI de
// l'appliance le remplacera par la vérification standard de TLS contre son
// autorité (RootCAs, sans InsecureSkipVerify).
//
// D'ici là, le certificat est auto-signé et l'empreinte SHA-256 épinglée est la
// seule ancre : crypto/tls n'offre alors que InsecureSkipVerify, qui coupe la
// vérification de chaîne, avec VerifyConnection, qui la remplace ici. Toute autre
// empreinte fait échouer la poignée de main, avant l'envoi de la moindre requête.
func pinnedTLS(pin [sha256.Size]byte) *tls.Config {
	return &tls.Config{
		// Profil TLS de l'ADR-0009, indépendant du mode de confiance.
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768, tls.CurveP384, tls.CurveP256},
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return ErrPin
			}
			got := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if subtle.ConstantTimeCompare(got[:], pin[:]) != 1 {
				return &PinError{Got: got}
			}
			return nil
		},
	}
}

// do envoie une requête ; le corps brut de la réponse est renvoyé si elle réussit.
func (c *Client) do(ctx context.Context, method, path, token string, in any, want int) ([]byte, error) {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return nil, err
		}
		defer clear(b)
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return nil, err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxBody+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxBody {
		return nil, errors.New("réponse de l'API trop longue")
	}
	if resp.StatusCode == want {
		return raw, nil
	}
	e := &Error{Status: resp.StatusCode}
	var ae struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if json.Unmarshal(raw, &ae) == nil {
		e.Kind, e.Message = ae.Error, ae.Message
	}
	if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 {
		e.RetryAfter = time.Duration(s) * time.Second
	}
	return nil, e
}

// Login ouvre une session : compte local, phrase de passe, puis TOTP ou code de secours.
func (c *Client) Login(ctx context.Context, user, password, code string) (Session, error) {
	var s Session
	raw, err := c.do(ctx, http.MethodPost, "/v0/session", "",
		map[string]string{"user": user, "password": password, "code": code}, http.StatusCreated)
	if err != nil {
		return s, err
	}
	defer clear(raw)
	if err := json.Unmarshal(raw, &s); err != nil || s.Token == "" {
		return Session{}, errors.New("réponse de connexion illisible")
	}
	return s, nil
}

// Logout ferme la session ; le jeton est détruit côté serveur.
func (c *Client) Logout(ctx context.Context, token string) error {
	_, err := c.do(ctx, http.MethodDelete, "/v0/session", token, nil, http.StatusNoContent)
	return err
}

// Whoami renvoie la réponse décodée et son corps brut (sortie JSON de la CLI).
func (c *Client) Whoami(ctx context.Context, token string) (Whoami, []byte, error) {
	var w Whoami
	raw, err := c.get(ctx, "/v0/whoami", token, &w)
	return w, raw, err
}

// Status renvoie la réponse décodée et son corps brut.
func (c *Client) Status(ctx context.Context, token string) (Status, []byte, error) {
	var s Status
	raw, err := c.get(ctx, "/v0/status", token, &s)
	return s, raw, err
}

func (c *Client) get(ctx context.Context, path, token string, out any) ([]byte, error) {
	raw, err := c.do(ctx, http.MethodGet, path, token, nil, http.StatusOK)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return nil, fmt.Errorf("réponse de %s illisible", path)
	}
	return raw, nil
}
