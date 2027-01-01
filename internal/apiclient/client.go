// SPDX-License-Identifier: BSD-2-Clause

// Package apiclient est le client de l'API v0 pour la CLI cloison (squelette v0,
// cloisonos#21). Chemins et forme des erreurs (RFC 9457) : paquet apiv0, commun
// avec le serveur.
//
// Le TLS se termine dans l'API, pas dans le relais (ADR-0025 § 5). Confiance
// (ADR-0026, révision du 2026-12-25, point 7 ; ADR-0018, révision du 2026-12-26) :
// l'administrateur épingle l'empreinte SHA-256 de la racine de l'appliance,
// affichée à la console, ou fournit la racine elle-même (fichier root.crt,
// profil). Le certificat de l'API est ensuite vérifié par la vérification
// standard de crypto/tls : chaîne jusqu'à cette racine seule, et nom d'hôte. Sans
// ancre, aucune connexion n'est tentée. Profil TLS de l'ADR-0009 : TLS 1.3 seulement.
package apiclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Cloison-OS/cloisonos/internal/apiv0"
)

// MaxBody borne le corps des réponses lues : une page de Perimeters, ou les règles de l'un
// d'eux, peut dépasser 1 Mio.
const MaxBody = 4 << 20

// ErrPin signale une racine dont l'empreinte n'est pas celle épinglée, ou une
// API qui ne présente pas de racine.
var ErrPin = errors.New("racine de l'appliance inattendue")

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

// PinError précise la racine présentée par l'API, pour que l'administrateur
// compare son empreinte à la console. Presented est faux si l'API n'a présenté
// aucune racine.
type PinError struct {
	Got       [sha256.Size]byte
	Presented bool
}

func (e *PinError) Error() string {
	if !e.Presented {
		return ErrPin.Error() + " (aucune racine présentée)"
	}
	return ErrPin.Error() + " (présentée : " + FormatFingerprint(e.Got) + ")"
}
func (e *PinError) Unwrap() error { return ErrPin }

// selfSignedCA : certificat d'autorité auto-signé, seule forme admise pour une racine.
func selfSignedCA(c *x509.Certificate) bool {
	return c.BasicConstraintsValid && c.IsCA && c.KeyUsage&x509.KeyUsageCertSign != 0 &&
		bytes.Equal(c.RawIssuer, c.RawSubject) && c.CheckSignatureFrom(c) == nil
}

// ParseRoot lit une racine en PEM (fichier root.crt de l'appliance, profil) : un
// seul certificat, d'autorité, auto-signé.
func ParseRoot(pemBytes []byte) (*x509.Certificate, error) {
	b, rest := pem.Decode(pemBytes)
	if b == nil || b.Type != "CERTIFICATE" {
		return nil, errors.New("racine illisible : certificat PEM attendu")
	}
	if b2, _ := pem.Decode(rest); b2 != nil {
		return nil, errors.New("racine : un seul certificat attendu")
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return nil, fmt.Errorf("racine illisible : %w", err)
	}
	if !selfSignedCA(c) {
		return nil, errors.New("ce certificat n'est pas une racine (autorité auto-signée)")
	}
	return c, nil
}

// RootFingerprint renvoie l'empreinte SHA-256 d'une racine.
func RootFingerprint(c *x509.Certificate) [sha256.Size]byte { return sha256.Sum256(c.Raw) }

// Trust est l'ancre de confiance d'un client : l'empreinte de la racine, la racine
// elle-même, ou les deux (elles doivent alors concorder).
type Trust struct {
	Pin    *[sha256.Size]byte // empreinte de la racine, lue à la console
	Root   *x509.Certificate  // racine fournie (root.crt, profil)
	Server string             // nom vérifié dans le certificat ; vide : hôte de l'adresse
}

// Error est une réponse d'erreur de l'API, au format RFC 9457.
type Error struct {
	Status int
	// Kind : code stable (membre « code ») : authentication_failed,
	// too_many_attempts, invalid_token, not_initialized… (apiv0.Code*).
	Kind       string
	Message    string             // membre « detail », à défaut « title »
	Fields     []apiv0.FieldError // champs ou paramètres fautifs
	RetryAfter time.Duration      // 429, 503
}

// NotInitialized dit si l'appliance n'est pas encore initialisée (503
// not_initialized, B29) : distinct de cloison-authd indisponible (503
// auth_unavailable).
func (e *Error) NotInitialized() bool { return e.Kind == apiv0.CodeNotInitialized }

func (e *Error) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return "réponse " + strconv.Itoa(e.Status) + " de l'API"
}

// Session est la réponse de POST /api/v0/session.
type Session struct {
	Token             string    `json:"token"`
	ExpiresAt         time.Time `json:"expires_at"`
	SecondFactor      string    `json:"second_factor"`
	RecoveryCodesLeft *int      `json:"recovery_codes_left,omitempty"`
}

// Whoami est la réponse de GET /api/v0/whoami.
type Whoami struct {
	User              string    `json:"user"`
	SecondFactor      string    `json:"second_factor"`
	RecoveryCodesLeft *int      `json:"recovery_codes_left,omitempty"`
	ExpiresAt         time.Time `json:"expires_at"`
}

// Status est la réponse de GET /api/v0/status : état global (healthy, degraded,
// unhealthy), nom court et composants ; le reste avec une session seulement.
type Status struct {
	Status     string            `json:"status"`
	Name       string            `json:"name"`
	Components map[string]string `json:"components"`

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
	MachineID string `json:"machine_id"`
	VMUUID    string `json:"vm_uuid"`
}

// Enclave est un élément de GET /api/v0/enclaves.
type Enclave struct {
	ID     uint32 `json:"id"`
	UUID   string `json:"uuid"` // vide : inconnu de l'API
	Name   string `json:"name"`
	Status struct {
		State      string    `json:"state"` // up, failed, unknown
		Error      string    `json:"error"`
		Interfaces []string  `json:"interfaces"`
		ObservedAt time.Time `json:"observed_at"` // zéro : aucun constat
	} `json:"status"`
}

// Interface est un élément de GET /api/v0/interfaces.
type Interface struct {
	UUID    string `json:"uuid"` // vide : inconnu de l'API
	Name    string `json:"name"`
	Enclave struct {
		ID   uint32 `json:"id"`
		Name string `json:"name"`
	} `json:"enclave"`
	Status struct {
		Up          bool      `json:"up"`
		EnclaveLink bool      `json:"enclave_link"`
		MAC         string    `json:"mac"`
		Addresses   []string  `json:"addresses"`
		Selector    *struct { // un seul champ ; nil : lien, ou inconnu de l'API
			ByOrder   *int   `json:"by_order"`
			ByName    string `json:"by_name"`
			ByMAC     string `json:"by_mac"`
			ByAddress string `json:"by_address"`
		} `json:"selector"`
		Source     string    `json:"source"` // default, declared, console…
		ObservedAt time.Time `json:"observed_at"`

		Application *Application `json:"application"`
		Warnings    []struct {
			Code   string `json:"code"`
			Detail string `json:"detail"`
		} `json:"warnings"`
		FIB        *int     `json:"fib"` // nil comme Spec
		Perimeters []string `json:"perimeters"`
		// Addressing : dernier changement d'adressage ; nil comme Spec.
		Addressing *struct {
			State    string    `json:"state"` // pending, applied, unconfirmed, reverted
			Detail   string    `json:"detail"`
			Deadline time.Time `json:"deadline"`
		} `json:"addressing"`
	} `json:"status"`
	// Spec : cases et adressage ; nil : lien, ou inconnus de l'API.
	Spec *InterfaceSpec `json:"spec"`
}

// InterfaceSpec est ce qui se modifie sur une interface. IPv4 et IPv6 : nil si l'API ne
// connaît pas l'adressage.
type InterfaceSpec struct {
	Public     bool        `json:"block_public_networks"`
	PublicExt  bool        `json:"block_public_networks_extended"`
	Private    bool        `json:"block_private_networks"`
	PrivateExt bool        `json:"block_private_networks_extended"`
	Bogon      bool        `json:"block_bogon_networks"`
	IPv4       *Addressing `json:"ipv4"`
	IPv6       *Addressing `json:"ipv6"`
}

// Addressing est l'adressage d'une interface dans une famille ; DHCP : IPv4 seulement.
type Addressing struct {
	DHCP      bool     `json:"dhcp"`
	Addresses []string `json:"addresses"`
	Gateway   string   `json:"gateway"`
}

// Blocks rend les cases par nom.
func (s *InterfaceSpec) Blocks() map[string]bool {
	return map[string]bool{"block_public_networks": s.Public, "block_public_networks_extended": s.PublicExt,
		"block_private_networks": s.Private, "block_private_networks_extended": s.PrivateExt, "block_bogon_networks": s.Bogon}
}

// Application dit où en est l'application d'une modification : applied, pending, failed
// ou periodic.
type Application struct {
	State  string `json:"state"`
	Detail string `json:"detail"`
}

// Alias est un élément de GET /api/v0/enclaves/{enclave}/aliases.
type Alias struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	ReadOnly    bool   `json:"read_only"`
	Spec        struct {
		Members []string `json:"members"`
	} `json:"spec"`
	Status struct {
		Computed    bool         `json:"computed"`
		Modified    bool         `json:"modified"`
		Application *Application `json:"application"`
	} `json:"status"`
}

// Rule est une règle automatique d'une Enclave.
type Rule struct {
	Order     int    `json:"order"`
	Section   string `json:"section"`
	Origin    string `json:"origin"`
	Reason    string `json:"reason"`
	Interface string `json:"interface"`
	Text      string `json:"text"`
}

// ErrStatusDisabled : état minimal désactivé par l'exploitant (status.public) ;
// l'API répond, sans rien dire sans session.
var ErrStatusDisabled = errors.New("l'API répond, mais ne rend pas son état sans session (status.public désactivé)")

// Endpoint est une API désignée par l'administrateur : adresse et nom vérifié.
type Endpoint struct {
	Base   string // https://hôte:port
	Addr   string // hôte:port
	Server string // nom vérifié dans le certificat
}

// ParseEndpoint lit addr (« hôte » ou « hôte:port », 443 par défaut) et le nom à
// vérifier (vide : l'hôte de addr).
func ParseEndpoint(addr, server string) (Endpoint, error) {
	addr = strings.TrimSpace(addr)
	if addr == "" || strings.ContainsAny(addr, "/@?# ") {
		return Endpoint{}, errors.New("adresse de l'API invalide : « hôte » ou « hôte:port » attendu")
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = strings.Trim(addr, "[]")
		addr = net.JoinHostPort(host, "443")
	}
	e := Endpoint{Base: "https://" + addr, Addr: addr, Server: strings.TrimSpace(server)}
	if e.Server == "" {
		e.Server = host
	}
	if strings.ContainsAny(e.Server, "/@?#:[] ") && net.ParseIP(e.Server) == nil {
		return Endpoint{}, errors.New("nom de l'API invalide")
	}
	return e, nil
}

// Client parle à une API par son relais.
type Client struct {
	base    string // https://hôte:port
	addr    string // hôte:port
	server  string // nom vérifié
	pin     [sha256.Size]byte
	root    *x509.Certificate // nil : à obtenir de l'API (bootstrap)
	timeout time.Duration
	hc      *http.Client
	// verified : au moins une connexion a passé la vérification standard
	// (chaîne jusqu'à root et nom) et reçu une réponse.
	verified bool
	etag     string            // ETag de la dernière réponse
	leaf     *x509.Certificate // certificat de l'API de la dernière connexion vérifiée
}

// New prépare un client pour addr (« hôte » ou « hôte:port », 443 par défaut).
// Aucune connexion n'est ouverte avant la première requête.
func New(addr string, t Trust, timeout time.Duration) (*Client, error) {
	e, err := ParseEndpoint(addr, t.Server)
	if err != nil {
		return nil, err
	}
	c := &Client{base: e.Base, addr: e.Addr, server: e.Server, timeout: timeout}
	switch {
	case t.Root != nil:
		if !selfSignedCA(t.Root) {
			return nil, errors.New("ce certificat n'est pas une racine (autorité auto-signée)")
		}
		fp := RootFingerprint(t.Root)
		if t.Pin != nil && subtle.ConstantTimeCompare(fp[:], t.Pin[:]) != 1 {
			return nil, &PinError{Got: fp, Presented: true}
		}
		c.pin, c.root = fp, t.Root
	case t.Pin != nil:
		c.pin = *t.Pin
	default:
		return nil, errors.New("aucune ancre de confiance : empreinte de la racine ou racine attendue")
	}
	return c, nil
}

// Pin renvoie l'empreinte de la racine de confiance.
func (c *Client) Pin() [sha256.Size]byte { return c.pin }

// Base renvoie l'URL de l'API (https://hôte:port).
func (c *Client) Base() string { return c.base }

// Server renvoie le nom vérifié dans le certificat de l'API.
func (c *Client) Server() string { return c.server }

// Verified indique qu'une connexion a passé la vérification standard jusqu'à la
// racine et reçu une réponse : la racine peut alors être enregistrée.
func (c *Client) Verified() bool { return c.verified }

// Root renvoie la racine de confiance (nil tant qu'elle n'est pas obtenue).
func (c *Client) Root() *x509.Certificate { return c.root }

// Leaf renvoie le certificat de l'API vu sur la dernière connexion vérifiée (nil
// avant) : la CLI en tire le nom de l'appliance.
func (c *Client) Leaf() *x509.Certificate { return c.leaf }

// profile : profil TLS de l'ADR-0009, indépendant de l'ancre.
func profile() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP384, tls.CurveP256},
	}
}

// verifiedTLS est le seul endroit où la confiance dans le certificat de l'API se
// décide : vérification standard de crypto/tls, chaîne jusqu'à la racine de
// l'appliance seule (pas les racines du système) et nom d'hôte.
func verifiedTLS(root *x509.Certificate, server string) *tls.Config {
	pool := x509.NewCertPool()
	pool.AddCert(root)
	cfg := profile()
	cfg.RootCAs = pool
	cfg.ServerName = server
	return cfg
}

// fetchRoot obtient la racine quand seule son empreinte est connue. L'API présente
// sa chaîne complète, racine comprise (RFC 8446 § 4.4.2 l'admet). Une poignée de
// main vérifiée contre un ensemble de racines vide échoue toujours, avant tout
// envoi de données applicatives ; crypto/tls rend alors la chaîne présentée, non
// vérifiée. Seule une autorité auto-signée de l'empreinte épinglée en est
// retenue : la chaîne et le nom d'hôte sont ensuite vérifiés normalement, sur
// une nouvelle connexion, par verifiedTLS.
func (c *Client) fetchRoot(ctx context.Context) (*x509.Certificate, error) {
	cfg := profile()
	cfg.RootCAs = x509.NewCertPool()
	cfg.ServerName = c.server
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: c.timeout}, Config: cfg}
	conn, err := d.DialContext(ctx, "tcp", c.addr)
	if err == nil {
		conn.Close()
		return nil, errors.New("chaîne acceptée sans racine de confiance")
	}
	var ve *tls.CertificateVerificationError
	if !errors.As(err, &ve) {
		return nil, &url.Error{Op: "Connect", URL: c.base, Err: err}
	}
	pe := &PinError{}
	for _, cert := range ve.UnverifiedCertificates {
		if !selfSignedCA(cert) {
			continue
		}
		fp := RootFingerprint(cert)
		if subtle.ConstantTimeCompare(fp[:], c.pin[:]) == 1 {
			return cert, nil
		}
		pe.Got, pe.Presented = fp, true
	}
	return nil, pe
}

// ensure prépare le client HTTP, après avoir obtenu la racine s'il le faut.
func (c *Client) ensure(ctx context.Context) error {
	if c.hc != nil {
		return nil
	}
	if c.root == nil {
		r, err := c.fetchRoot(ctx)
		if err != nil {
			return err
		}
		c.root = r
	}
	tr := &http.Transport{
		// Jamais de mandataire : l'API n'est jointe que par le réseau d'administration.
		Proxy: nil,
		// Une connexion par requête : le relais coupe les connexions inactives.
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   c.timeout,
		ResponseHeaderTimeout: c.timeout,
		TLSClientConfig:       verifiedTLS(c.root, c.server),
	}
	c.hc = &http.Client{
		Transport: tr,
		Timeout:   c.timeout,
		// Aucune redirection suivie : le jeton ne part que vers l'API vérifiée.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return nil
}

// do envoie une requête ; le corps brut de la réponse est renvoyé si son statut est
// l'un de want et si ce n'est pas une erreur RFC 9457.
//
// Un PATCH porte dans If-Match l'ETag de la dernière réponse : celle de la lecture de
// l'objet, qui le précède toujours.
func (c *Client) do(ctx context.Context, method, path, token string, in any, want ...int) ([]byte, error) {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return nil, err
		}
		defer clear(b)
		body = bytes.NewReader(b)
	}
	if err := c.ensure(ctx); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+apiv0.Base+path, body)
	if err != nil {
		return nil, err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if method == http.MethodPatch || (method == http.MethodDelete && path != apiv0.PathSession) {
		req.Header.Set("If-Match", c.etag)
	}
	req.Header.Set("Accept", "application/json, "+apiv0.ProblemType)
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, err
	}
	c.verified, c.etag = true, resp.Header.Get("ETag")
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		c.leaf = resp.TLS.PeerCertificates[0]
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxBody+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxBody {
		return nil, errors.New("réponse de l'API trop longue")
	}
	mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if resp.StatusCode == http.StatusNoContent && slices.Contains(want, resp.StatusCode) {
		return nil, nil
	}
	// Un 503 de status porte l'état (application/json) ou une erreur (not_initialized,
	// passerelle) : hors 2xx, seul un corps application/json est une réponse.
	if slices.Contains(want, resp.StatusCode) && (resp.StatusCode < 300 || mt == "application/json") {
		return raw, nil
	}
	e := &Error{Status: resp.StatusCode}
	var p apiv0.Problem
	if mt == apiv0.ProblemType && json.Unmarshal(raw, &p) == nil {
		e.Kind, e.Message, e.Fields = p.Code, p.Detail, p.Errors
		if e.Message == "" {
			e.Message = p.Title
		}
	}
	if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 {
		e.RetryAfter = time.Duration(s) * time.Second
	}
	return nil, e
}

// Login ouvre une session : compte local, phrase de passe, puis TOTP ou code de secours.
func (c *Client) Login(ctx context.Context, user, password, code string) (Session, error) {
	var s Session
	// encoding/json remplacerait en silence un octet hors UTF-8 (terminal en Latin-1) :
	// l'API recevrait une autre phrase que celle saisie, et répondrait 401.
	if !utf8.ValidString(user) || !utf8.ValidString(password) || !utf8.ValidString(code) {
		return s, errors.New("saisie hors UTF-8 : vérifier l'encodage du terminal")
	}
	raw, err := c.do(ctx, http.MethodPost, apiv0.PathSession, "",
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
	_, err := c.do(ctx, http.MethodDelete, apiv0.PathSession, token, nil, http.StatusNoContent)
	return err
}

// Whoami renvoie la réponse décodée et son corps brut (sortie JSON de la CLI).
func (c *Client) Whoami(ctx context.Context, token string) (Whoami, []byte, error) {
	var w Whoami
	raw, err := c.get(ctx, apiv0.PathWhoami, token, &w)
	return w, raw, err
}

// Status renvoie la réponse décodée et son corps brut : le détail avec un jeton,
// l'état minimal sans (token vide). Un état unhealthy (503 avec l'état dans le corps)
// est une réponse, pas une erreur.
func (c *Client) Status(ctx context.Context, token string) (Status, []byte, error) {
	var s Status
	others := []int{http.StatusServiceUnavailable}
	if token == "" {
		others = append(others, http.StatusNoContent)
	}
	raw, err := c.get(ctx, apiv0.PathStatus, token, &s, others...)
	return s, raw, err
}

// Enclaves rend toutes les Enclaves, et le JSON {"items": […]} de l'ensemble.
func (c *Client) Enclaves(ctx context.Context, token string) ([]Enclave, []byte, error) {
	return list[Enclave](ctx, c, apiv0.PathEnclaves, token)
}

// Enclave rend l'Enclave désignée par ref (nom, UUID ou identifiant).
func (c *Client) Enclave(ctx context.Context, token, ref string) (Enclave, []byte, error) {
	var e Enclave
	raw, err := c.get(ctx, apiv0.PathEnclaves+"/"+url.PathEscape(ref), token, &e)
	return e, raw, err
}

// Interfaces rend toutes les interfaces, et le JSON {"items": […]} de l'ensemble.
func (c *Client) Interfaces(ctx context.Context, token string) ([]Interface, []byte, error) {
	return list[Interface](ctx, c, apiv0.PathInterfaces, token)
}

// Interface rend l'interface désignée par ref.
func (c *Client) Interface(ctx context.Context, token, ref string) (Interface, []byte, error) {
	var i Interface
	raw, err := c.get(ctx, apiv0.PathInterfaces+"/"+url.PathEscape(ref), token, &i)
	return i, raw, err
}

// Aliases rend les alias que voit une Enclave, et le JSON {"items": […]} de l'ensemble.
func (c *Client) Aliases(ctx context.Context, token, enclave string) ([]Alias, []byte, error) {
	return list[Alias](ctx, c, aliasesPath(enclave), token)
}

// Alias rend l'alias name, vu d'une Enclave.
func (c *Client) Alias(ctx context.Context, token, enclave, name string) (Alias, []byte, error) {
	var a Alias
	raw, err := c.get(ctx, aliasesPath(enclave)+"/"+url.PathEscape(name), token, &a)
	return a, raw, err
}

func aliasesPath(enclave string) string {
	return apiv0.PathEnclaves + "/" + url.PathEscape(enclave) + "/aliases"
}

// SetAlias remplace les membres d'un alias de system ; nil : valeurs d'origine. dry : essai,
// rien n'est écrit.
func (c *Client) SetAlias(ctx context.Context, token, name string, members []string, dry bool) (Alias, []byte, error) {
	in := map[string]any{"reset": true}
	if members != nil {
		in = map[string]any{"spec": map[string]any{"members": members}}
	}
	var a Alias
	raw, err := c.patch(ctx, aliasesPath("system")+"/"+url.PathEscape(name), token, in, dry, &a)
	return a, raw, err
}

// SetInterface modifie les champs donnés d'une interface ; les autres restent inchangés.
func (c *Client) SetInterface(ctx context.Context, token, ref string, spec map[string]any, dry bool) (Interface, []byte, error) {
	return c.patchInterface(ctx, token, ref, map[string]any{"spec": spec}, dry)
}

// ConfirmInterface confirme un changement d'adresse à l'essai.
func (c *Client) ConfirmInterface(ctx context.Context, token, ref string) (Interface, []byte, error) {
	return c.patchInterface(ctx, token, ref, map[string]any{"confirm": true}, false)
}

func (c *Client) patchInterface(ctx context.Context, token, ref string, in any, dry bool) (Interface, []byte, error) {
	var i Interface
	raw, err := c.patch(ctx, apiv0.PathInterfaces+"/"+url.PathEscape(ref), token, in, dry, &i)
	return i, raw, err
}

// patch lit l'objet, puis le modifie : une autre modification entre les deux est refusée
// par l'API (412).
func (c *Client) patch(ctx context.Context, path, token string, in any, dry bool, out any) ([]byte, error) {
	return c.write(ctx, http.MethodPatch, path, token, in, dry, out)
}

func (c *Client) write(ctx context.Context, method, path, token string, in any, dry bool, out any) ([]byte, error) {
	if _, err := c.do(ctx, http.MethodGet, path, token, nil, http.StatusOK); err != nil {
		return nil, err
	}
	target := path
	if dry {
		target += "?dry_run=true"
	}
	raw, err := c.do(ctx, method, target, token, in, http.StatusOK, http.StatusNoContent)
	if err != nil || raw == nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return nil, fmt.Errorf("réponse de %s illisible", apiv0.Base+path)
	}
	return raw, nil
}

// Rules rend les règles automatiques d'une Enclave, dans l'ordre d'évaluation ; nil si
// l'API ne les connaît pas.
func (c *Client) Rules(ctx context.Context, token, enclave string) ([]Rule, []byte, error) {
	var a struct {
		Rules []Rule `json:"rules"`
	}
	raw, err := c.get(ctx, apiv0.PathEnclaves+"/"+url.PathEscape(enclave)+"/automatic", token, &a)
	return a.Rules, raw, err
}

// maxPages borne le parcours d'une collection : une API défaillante ne fait pas
// tourner la CLI sans fin.
const maxPages = 1000

// list lit toutes les pages d'une collection (A32.19).
func list[T any](ctx context.Context, c *Client, path, token string) ([]T, []byte, error) {
	all := struct {
		Items []json.RawMessage `json:"items"`
	}{Items: []json.RawMessage{}}
	next := ""
	for range maxPages {
		p := path
		if next != "" {
			p += "?cursor=" + url.QueryEscape(next)
		}
		var page struct {
			Items      []json.RawMessage `json:"items"`
			NextCursor string            `json:"next_cursor"`
		}
		if _, err := c.get(ctx, p, token, &page); err != nil {
			return nil, nil, err
		}
		all.Items = append(all.Items, page.Items...)
		if next = page.NextCursor; next == "" {
			raw, err := json.Marshal(all)
			if err != nil {
				return nil, nil, err
			}
			out := make([]T, len(all.Items))
			for i, it := range all.Items {
				if err := json.Unmarshal(it, &out[i]); err != nil {
					return nil, nil, fmt.Errorf("réponse de %s illisible", apiv0.Base+path)
				}
			}
			return out, raw, nil
		}
	}
	return nil, nil, fmt.Errorf("%s : trop de pages", apiv0.Base+path)
}

// get lit une ressource ; others : statuts admis en plus de 200.
func (c *Client) get(ctx context.Context, path, token string, out any, others ...int) ([]byte, error) {
	raw, err := c.do(ctx, http.MethodGet, path, token, nil, append(others, http.StatusOK)...)
	if err != nil {
		return nil, err
	}
	if raw == nil { // 204
		return nil, ErrStatusDisabled
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return nil, fmt.Errorf("réponse de %s illisible", apiv0.Base+path)
	}
	return raw, nil
}
