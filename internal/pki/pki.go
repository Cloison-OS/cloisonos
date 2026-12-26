// SPDX-License-Identifier: BSD-2-Clause

// Package pki est la mini-PKI de l'appliance (ADR-0026, révision du 2026-12-25,
// A23) : une racine et trois intermédiaires, ECDSA P-384 et SHA-384 seulement
// (ADR-0009).
//
//   - Racine : 10 ans, longueur de chemin 1 ; elle ne signe que les intermédiaires
//     et les listes de révocation.
//   - « services » : certificats serveurs de l'appliance (API, IKEv2, portail) et
//     des nœuds du cluster, sous contraintes de noms critiques (noms et adresses
//     de l'appliance, plus cloison.internal).
//   - « identités » : certificats clients (nomades, automatisation mTLS), clientAuth
//     seulement ; ses contraintes excluent tout nom DNS et toute adresse.
//   - « déverrouillage » : certificat court du point de déverrouillage en mode
//     dégradé (ADR-0015, A4.4), mêmes contraintes de noms que « services ».
//
// Les intermédiaires valent 2 ans et sont renouvelés au dernier tiers de leur vie,
// en gardant leur clé : les certificats émis et la liste de révocation restent
// valables. Les clés privées et l'état (registre des identités, révocations,
// numéro de CRL) sont dans le cache scellé (internal/seal), jamais en clair.
//
// Ce paquet a vocation à passer dans cloison-secretd (A23 § 10) : l'API ne fera
// plus que demander les émissions par le socket.
package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/audit"
	"github.com/Cloison-OS/cloisonos/internal/seal"
)

// Durées de vie (A23 § 2 et § 5).
const (
	ServerValidity        = 90 * 24 * time.Hour
	AutomationMaxValidity = 24 * time.Hour
	// UnlockValidity : point de déverrouillage en mode dégradé. Court, mais assez
	// long pour couvrir un arrêt de l'appliance (proposé).
	UnlockValidity = 30 * 24 * time.Hour
	// CRLValidity : prochaine mise à jour annoncée de la liste de révocation.
	CRLValidity = 7 * 24 * time.Hour
	// skew : antidatage de NotBefore, pour les horloges en léger retard.
	skew = 5 * time.Minute
)

// Années de validité de la racine, des intermédiaires et des nomades.
const (
	rootYears         = 10
	intermediateYears = 2
	nomadYears        = 1
)

// InternalDomain est toujours permis à l'intermédiaire « services ».
const InternalDomain = "cloison.internal"

// stateObject est le nom de l'état dans le cache scellé.
const stateObject = "pki.state"

var (
	// ErrNotFound : aucune PKI dans le cache.
	ErrNotFound = errors.New("pki : aucune autorité initialisée")
	// ErrExists : une PKI existe déjà.
	ErrExists = errors.New("pki : une autorité existe déjà")
	// ErrKeyAlgorithm : clé autre qu'ECDSA P-384.
	ErrKeyAlgorithm = errors.New("pki : seule une clé ECDSA P-384 est admise")
	// ErrUnknownSerial : numéro de série inconnu du registre des identités.
	ErrUnknownSerial = errors.New("pki : numéro de série inconnu")
)

// Profile désigne un type de certificat émis.
type Profile string

const (
	ProfileServer     Profile = "server"
	ProfileUnlock     Profile = "unlock"
	ProfileNomad      Profile = "nomad"
	ProfileAutomation Profile = "automation"
)

// Noms des autorités, pour l'audit et l'état.
const (
	caRoot       = "root"
	caServices   = "services"
	caIdentities = "identities"
	caUnlock     = "unlock"
)

// Options règle l'autorité.
type Options struct {
	// Audit reçoit l'initialisation, chaque émission, renouvellement et révocation.
	Audit audit.Logger
	// Now remplace l'horloge (tests).
	Now func() time.Time
}

// Authority est l'autorité de l'appliance, chargée depuis le cache scellé.
type Authority struct {
	store *seal.Store
	audit audit.Logger
	now   func() time.Time

	mu  sync.Mutex
	st  state
	cas map[string]*ca
}

type ca struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

// state est l'objet scellé : certificats, clés (PKCS #8), noms, registre.
type state struct {
	Version   int                `json:"version"`
	ID        string             `json:"id"` // identifiant de l'autorité (OU des sujets)
	CAs       map[string]caState `json:"cas"`
	Names     []string           `json:"names"` // noms et plages de l'appliance
	CRLNumber uint64             `json:"crl_number"`
	Issued    []issued           `json:"issued"` // certificats « identités » en cours
	Revoked   []revoked          `json:"revoked"`
}

type caState struct {
	Cert []byte `json:"cert"`
	Key  []byte `json:"key"`
}

type issued struct {
	Serial   string    `json:"serial"` // hexadécimal
	Subject  string    `json:"subject"`
	Profile  Profile   `json:"profile"`
	NotAfter time.Time `json:"not_after"`
}

type revoked struct {
	Serial   string    `json:"serial"`
	At       time.Time `json:"at"`
	NotAfter time.Time `json:"not_after"`
}

// Init crée l'autorité dans store : racine, puis les trois intermédiaires, sous
// les contraintes de noms names (noms DNS, adresses IP, plages CIDR).
func Init(store *seal.Store, names []string, o Options) (*Authority, error) {
	if _, err := store.Get(stateObject); err == nil {
		return nil, ErrExists
	} else if !errors.Is(err, seal.ErrNotFound) {
		return nil, err
	}
	canon, err := canonicalNames(names)
	if err != nil {
		return nil, err
	}
	a := newAuthority(store, o)
	id := make([]byte, 8)
	_, _ = rand.Read(id)
	a.st = state{Version: 1, ID: hex.EncodeToString(id), CAs: map[string]caState{}, Names: canon}

	rootKey, err := newKey()
	if err != nil {
		return nil, err
	}
	now := a.now()
	tpl := &x509.Certificate{
		Subject:               a.subject("CloisonOS Root CA"),
		NotBefore:             now.Add(-skew),
		NotAfter:              now.AddDate(rootYears, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	root, err := sign(tpl, &rootKey.PublicKey, nil, rootKey)
	if err != nil {
		return nil, err
	}
	a.cas[caRoot] = &ca{cert: root, key: rootKey}
	for _, n := range []string{caServices, caIdentities, caUnlock} {
		k, err := newKey()
		if err != nil {
			return nil, err
		}
		if err := a.certifyIntermediate(n, k); err != nil {
			return nil, err
		}
	}
	if err := a.save(); err != nil {
		return nil, err
	}
	a.event("pki.initialized", "root_sha256", hexFingerprint(root.Raw), "id", a.st.ID,
		"root_not_after", root.NotAfter.UTC().Format(time.RFC3339))
	a.issuedEvent(caRoot, "root", root)
	for _, n := range []string{caServices, caIdentities, caUnlock} {
		a.issuedEvent(caRoot, "intermediate-"+n, a.cas[n].cert)
	}
	return a, nil
}

// Load charge l'autorité de store ; ErrNotFound si elle n'existe pas.
func Load(store *seal.Store, o Options) (*Authority, error) {
	b, err := store.Get(stateObject)
	if errors.Is(err, seal.ErrNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	defer clear(b)
	a := newAuthority(store, o)
	if err := json.Unmarshal(b, &a.st); err != nil {
		return nil, fmt.Errorf("pki : état illisible : %w", err)
	}
	if a.st.Version != 1 {
		return nil, fmt.Errorf("pki : version d'état %d inconnue", a.st.Version)
	}
	for _, n := range []string{caRoot, caServices, caIdentities, caUnlock} {
		cs, ok := a.st.CAs[n]
		if !ok {
			return nil, fmt.Errorf("pki : autorité %s absente", n)
		}
		c, err := x509.ParseCertificate(cs.Cert)
		if err != nil {
			return nil, err
		}
		k, err := x509.ParsePKCS8PrivateKey(cs.Key)
		if err != nil {
			return nil, err
		}
		ek, ok := k.(*ecdsa.PrivateKey)
		if !ok || ek.Curve != elliptic.P384() || !ek.PublicKey.Equal(c.PublicKey) {
			return nil, fmt.Errorf("pki : clé de %s incohérente", n)
		}
		a.cas[n] = &ca{cert: c, key: ek}
	}
	for _, n := range []string{caServices, caIdentities, caUnlock} {
		if err := a.cas[n].cert.CheckSignatureFrom(a.cas[caRoot].cert); err != nil {
			return nil, fmt.Errorf("pki : intermédiaire %s non signé par la racine : %w", n, err)
		}
	}
	return a, nil
}

func newAuthority(store *seal.Store, o Options) *Authority {
	clock := o.Now
	if clock == nil {
		clock = time.Now
	}
	// En UTC : AddDate ne dépend pas alors des changements d'heure locaux.
	return &Authority{store: store, audit: o.Audit, now: func() time.Time { return clock().UTC() }, cas: map[string]*ca{}}
}

// Root renvoie le certificat racine.
func (a *Authority) Root() *x509.Certificate {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cas[caRoot].cert
}

// RootPEM renvoie la racine en PEM, à distribuer (profil des nomades, CLI).
func (a *Authority) RootPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.Root().Raw})
}

// RootFingerprint renvoie l'empreinte SHA-256 de la racine, affichée à la
// console et épinglée par la CLI (A23 § 7).
func (a *Authority) RootFingerprint() string { return Fingerprint(a.Root().Raw) }

// Intermediate renvoie le certificat courant d'un intermédiaire :
// "services", "identities" ou "unlock".
func (a *Authority) Intermediate(name string) *x509.Certificate {
	a.mu.Lock()
	defer a.mu.Unlock()
	if name == caRoot || a.cas[name] == nil {
		return nil
	}
	return a.cas[name].cert
}

// Names renvoie les noms et plages de l'appliance (contraintes de « services »).
func (a *Authority) Names() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.st.Names)
}

// Fingerprint renvoie l'empreinte SHA-256 d'un certificat DER, en hexadécimal
// majuscule séparé par « : » (forme de openssl x509 -fingerprint -sha256).
func Fingerprint(der []byte) string {
	h := strings.ToUpper(hexFingerprint(der))
	var b strings.Builder
	for i := 0; i < len(h); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(h[i : i+2])
	}
	return b.String()
}

// hexFingerprint : SHA-256 en hexadécimal continu (64 caractères, pour l'audit).
func hexFingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// NeedsRenewal indique qu'un certificat est entré dans le dernier tiers de sa
// vie (ou n'est pas valable à now) et doit être renouvelé.
func NeedsRenewal(c *x509.Certificate, now time.Time) bool {
	if now.Before(c.NotBefore) || !now.Before(c.NotAfter) {
		return true
	}
	life := c.NotAfter.Sub(c.NotBefore)
	return now.After(c.NotBefore.Add(life * 2 / 3))
}

// SetNames remplace les noms et plages de l'appliance. S'ils changent, les
// intermédiaires « services » et « déverrouillage » sont recertifiés (même clé)
// sous les nouvelles contraintes. Renvoie vrai s'il y a eu changement.
func (a *Authority) SetNames(names []string) (bool, error) {
	canon, err := canonicalNames(names)
	if err != nil {
		return false, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if slices.Equal(canon, a.st.Names) {
		return false, nil
	}
	old := a.st.Names
	a.st.Names = canon
	for _, n := range []string{caServices, caUnlock} {
		if err := a.certifyIntermediate(n, a.cas[n].key); err != nil {
			a.st.Names = old
			return false, err
		}
	}
	if err := a.save(); err != nil {
		return false, err
	}
	for _, n := range []string{caServices, caUnlock} {
		a.event("pki.intermediate.renewed", "ca", n, "reason", "names", "serial", serialHex(a.cas[n].cert.SerialNumber),
			"not_after", a.cas[n].cert.NotAfter.UTC().Format(time.RFC3339))
	}
	return true, nil
}

// Maintain renouvelle les intermédiaires entrés dans le dernier tiers de leur vie
// (même clé) et signale une racine à remplacer. Renvoie les intermédiaires
// renouvelés.
func (a *Authority) Maintain() ([]string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	var done []string
	for _, n := range []string{caServices, caIdentities, caUnlock} {
		if !NeedsRenewal(a.cas[n].cert, now) {
			continue
		}
		if err := a.certifyIntermediate(n, a.cas[n].key); err != nil {
			return done, err
		}
		done = append(done, n)
	}
	if len(done) > 0 {
		if err := a.save(); err != nil {
			return nil, err
		}
		for _, n := range done {
			a.event("pki.intermediate.renewed", "ca", n, "reason", "expiry", "serial", serialHex(a.cas[n].cert.SerialNumber),
				"not_after", a.cas[n].cert.NotAfter.UTC().Format(time.RFC3339))
		}
	}
	if NeedsRenewal(a.cas[caRoot].cert, now) && a.audit != nil {
		audit.Alert(a.audit, "pki.root.expiring", "not_after", a.cas[caRoot].cert.NotAfter.UTC().Format(time.RFC3339))
	}
	return done, nil
}

// certifyIntermediate (re)certifie l'intermédiaire name, de clé key, par la
// racine. L'état est mis à jour en mémoire ; à l'appelant de le sauver.
func (a *Authority) certifyIntermediate(name string, key *ecdsa.PrivateKey) error {
	root := a.cas[caRoot]
	now := a.now()
	tpl := &x509.Certificate{
		NotBefore:             now.Add(-skew),
		NotAfter:              now.AddDate(intermediateYears, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		// Les contraintes de noms sont critiques (A23 § 4).
		PermittedDNSDomainsCritical: true,
	}
	switch name {
	case caServices, caUnlock:
		tpl.Subject = a.subject(map[string]string{caServices: "CloisonOS Services CA", caUnlock: "CloisonOS Unlock CA"}[name])
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		if name == caServices {
			// clientAuth : certificat d'un nœud présenté à son pair (ADR-0015, A3.6).
			tpl.ExtKeyUsage = append(tpl.ExtKeyUsage, x509.ExtKeyUsageClientAuth)
		}
		dns, nets := constraintsOf(a.st.Names)
		tpl.PermittedDNSDomains = append(dns, InternalDomain)
		if len(nets) > 0 {
			tpl.PermittedIPRanges = nets
		} else {
			tpl.ExcludedIPRanges = allIPs()
		}
		// Ni courriel ni URI dans un certificat serveur de l'appliance.
		tpl.ExcludedEmailAddresses = []string{""}
		tpl.ExcludedURIDomains = []string{""}
	case caIdentities:
		tpl.Subject = a.subject("CloisonOS Identities CA")
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		// Une contrainte vide couvre tous les noms : aucun nom DNS ni adresse.
		tpl.ExcludedDNSDomains = []string{""}
		tpl.ExcludedIPRanges = allIPs()
	default:
		return fmt.Errorf("pki : autorité %s inconnue", name)
	}
	if tpl.NotAfter.After(root.cert.NotAfter) {
		tpl.NotAfter = root.cert.NotAfter
	}
	c, err := sign(tpl, &key.PublicKey, root.cert, root.key)
	if err != nil {
		return err
	}
	pk, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	a.cas[name] = &ca{cert: c, key: key}
	a.st.CAs[name] = caState{Cert: c.Raw, Key: pk}
	return nil
}

func (a *Authority) subject(cn string) pkix.Name {
	return pkix.Name{CommonName: cn, Organization: []string{"CloisonOS"}, OrganizationalUnit: []string{a.st.ID}}
}

// save écrit l'état dans le cache scellé.
func (a *Authority) save() error {
	root := a.cas[caRoot]
	pk, err := x509.MarshalPKCS8PrivateKey(root.key)
	if err != nil {
		return err
	}
	a.st.CAs[caRoot] = caState{Cert: root.cert.Raw, Key: pk}
	b, err := json.Marshal(&a.st)
	if err != nil {
		return err
	}
	defer clear(b)
	return a.store.Put(stateObject, b)
}

func (a *Authority) event(name string, kv ...string) {
	if a.audit != nil {
		a.audit.Event(name, kv...)
	}
}

func (a *Authority) issuedEvent(issuer, profile string, c *x509.Certificate) {
	a.event("pki.issued", "ca", issuer, "profile", profile, "serial", serialHex(c.SerialNumber),
		"subject", c.Subject.CommonName, "not_after", c.NotAfter.UTC().Format(time.RFC3339))
}

// sign signe tpl pour pub par parent (nil : autosigné), en ECDSA P-384 et
// SHA-384, avec un numéro de série aléatoire et un SKID SHA-256 (RFC 7093).
func sign(tpl *x509.Certificate, pub *ecdsa.PublicKey, parent *x509.Certificate, key *ecdsa.PrivateKey) (*x509.Certificate, error) {
	if pub.Curve != elliptic.P384() || key.Curve != elliptic.P384() {
		return nil, ErrKeyAlgorithm
	}
	sn, err := serial()
	if err != nil {
		return nil, err
	}
	tpl.SerialNumber = sn
	tpl.SignatureAlgorithm = x509.ECDSAWithSHA384
	skid, err := subjectKeyID(pub)
	if err != nil {
		return nil, err
	}
	tpl.SubjectKeyId = skid
	if parent == nil {
		parent = tpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, pub, key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// serial tire un numéro de série de 128 bits aléatoires, précédé d'un octet 0x01
// pour une longueur fixe et un entier positif (RFC 5280 § 4.1.2.2).
func serial() (*big.Int, error) {
	b := make([]byte, 17)
	if _, err := rand.Read(b[1:]); err != nil {
		return nil, err
	}
	b[0] = 1
	return new(big.Int).SetBytes(b), nil
}

func serialHex(n *big.Int) string { return hex.EncodeToString(n.Bytes()) }

// subjectKeyID : 160 bits de tête du SHA-256 de la clé publique (RFC 7093 § 2,
// méthode 1) ; SHA-1 est exclu (ADR-0009).
func subjectKeyID(pub *ecdsa.PublicKey) ([]byte, error) {
	b, err := pub.Bytes()
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	return sum[:20], nil
}

func newKey() (*ecdsa.PrivateKey, error) { return ecdsa.GenerateKey(elliptic.P384(), rand.Reader) }

func allIPs() []*net.IPNet {
	return []*net.IPNet{
		{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)},
		{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)},
	}
}
