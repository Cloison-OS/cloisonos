// SPDX-License-Identifier: BSD-2-Clause

package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"time"
)

// ParseCSR lit une demande de certificat (DER), vérifie sa signature et n'admet
// qu'une clé ECDSA P-384 signée en ECDSA-SHA384 (ADR-0009).
func ParseCSR(der []byte) (*ecdsa.PublicKey, error) {
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, fmt.Errorf("pki : demande illisible : %w", err)
	}
	pub, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P384() {
		return nil, ErrKeyAlgorithm
	}
	if csr.SignatureAlgorithm != x509.ECDSAWithSHA384 {
		return nil, fmt.Errorf("pki : demande signée en %v, ECDSA-SHA384 attendu", csr.SignatureAlgorithm)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("pki : signature de la demande invalide : %w", err)
	}
	return pub, nil
}

// GenerateServer génère une paire P-384 sur l'appliance et émet, par
// l'intermédiaire « services », son certificat serveur de 90 jours pour names.
// La chaîne servie est la feuille puis l'intermédiaire.
func (a *Authority) GenerateServer(names []string) (tls.Certificate, error) {
	return a.generate(caServices, ProfileServer, names)
}

// GenerateUnlock fait de même pour le point de déverrouillage en mode dégradé,
// par l'intermédiaire « déverrouillage » (ADR-0015, A4.4), pour UnlockValidity.
func (a *Authority) GenerateUnlock(names []string) (tls.Certificate, error) {
	return a.generate(caUnlock, ProfileUnlock, names)
}

func (a *Authority) generate(issuer string, p Profile, names []string) (tls.Certificate, error) {
	key, err := newKey()
	if err != nil {
		return tls.Certificate{}, err
	}
	chain, err := a.issueServer(issuer, p, names, &key.PublicKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, _ := x509.ParseCertificate(chain[0])
	return tls.Certificate{Certificate: chain, PrivateKey: key, Leaf: leaf}, nil
}

// IssueServerCSR émet un certificat serveur de l'appliance pour une demande
// (DER) ; les noms sont ceux de l'appelant, jamais ceux de la demande.
func (a *Authority) IssueServerCSR(csr []byte, names []string) ([][]byte, error) {
	pub, err := ParseCSR(csr)
	if err != nil {
		return nil, err
	}
	return a.issueServer(caServices, ProfileServer, names, pub)
}

// IssueAPICSR fait de même pour l'API de l'appliance, pour APIValidity.
func (a *Authority) IssueAPICSR(csr []byte, names []string) ([][]byte, error) {
	pub, err := ParseCSR(csr)
	if err != nil {
		return nil, err
	}
	return a.issueServer(caServices, ProfileAPI, names, pub)
}

// issueServer émet un certificat serveur pour pub. issuer est "services" ou
// "unlock". Renvoie la chaîne (feuille, intermédiaire) en DER.
func (a *Authority) issueServer(issuer string, p Profile, names []string, pub *ecdsa.PublicKey) ([][]byte, error) {
	validity := map[Profile]time.Duration{ProfileServer: ServerValidity, ProfileAPI: APIValidity, ProfileUnlock: UnlockValidity}[p]
	if validity == 0 || (issuer != caServices && issuer != caUnlock) || (p == ProfileUnlock) != (issuer == caUnlock) {
		return nil, fmt.Errorf("pki : profil %s par %s refusé", p, issuer)
	}
	dns, ips, err := leafNames(names)
	if err != nil {
		return nil, err
	}
	var cn string
	if len(dns) > 0 {
		cn = dns[0]
	} else {
		cn = ips[0].String()
	}
	eku := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	tpl := &x509.Certificate{
		Subject:     pkix.Name{CommonName: cn, Organization: []string{"CloisonOS"}},
		DNSNames:    dns,
		IPAddresses: ips,
		ExtKeyUsage: eku,
	}
	return a.issue(issuer, p, tpl, pub, validity, eku)
}

// ClientRequest est une demande de certificat client, décidée par un
// Certificates Administrator (A23 § 10).
type ClientRequest struct {
	CSR     []byte  // demande PKCS #10 (DER), clé P-384
	Name    string  // identité (CN), choisie par l'appelant
	Profile Profile // ProfileNomad ou ProfileAutomation
	// Validity : automatisation seulement, AutomationMaxValidity au plus
	// (0 : AutomationMaxValidity). Un nomade vaut toujours 1 an.
	Validity time.Duration
}

// IssueClient émet un certificat client par l'intermédiaire « identités »
// (clientAuth seulement, aucun nom DNS ni adresse). Il est inscrit au registre,
// pour la révocation. Renvoie la chaîne (feuille, intermédiaire) en DER.
func (a *Authority) IssueClient(r ClientRequest) ([][]byte, error) {
	pub, err := ParseCSR(r.CSR)
	if err != nil {
		return nil, err
	}
	if r.Name == "" || len(r.Name) > 64 {
		return nil, errors.New("pki : identité vide ou trop longue")
	}
	var validity time.Duration
	switch r.Profile {
	case ProfileNomad:
		if r.Validity != 0 {
			return nil, errors.New("pki : durée imposée pour un nomade (1 an)")
		}
	case ProfileAutomation:
		validity = r.Validity
		if validity == 0 {
			validity = AutomationMaxValidity
		}
		if validity < 0 || validity > AutomationMaxValidity {
			return nil, fmt.Errorf("pki : automatisation limitée à %s", AutomationMaxValidity)
		}
	default:
		return nil, fmt.Errorf("pki : profil client %q inconnu", r.Profile)
	}
	eku := []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	tpl := &x509.Certificate{
		Subject:     pkix.Name{CommonName: r.Name, Organization: []string{"CloisonOS"}},
		ExtKeyUsage: eku,
	}
	return a.issue(caIdentities, r.Profile, tpl, pub, validity, eku)
}

// issue signe une feuille par l'intermédiaire issuer, puis la vérifie depuis la
// racine seule (contraintes de noms, usages) avant de la rendre.
func (a *Authority) issue(issuer string, p Profile, tpl *x509.Certificate, pub *ecdsa.PublicKey, validity time.Duration, eku []x509.ExtKeyUsage) ([][]byte, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	is := a.cas[issuer]
	now := a.now()
	tpl.NotBefore = now.Add(-skew)
	tpl.NotAfter = tpl.NotBefore.Add(validity)
	if p == ProfileNomad {
		tpl.NotAfter = tpl.NotBefore.AddDate(nomadYears, 0, 0)
	}
	// Une feuille ne dépasse jamais son intermédiaire (troncature).
	if tpl.NotAfter.After(is.cert.NotAfter) {
		tpl.NotAfter = is.cert.NotAfter
	}
	tpl.KeyUsage = x509.KeyUsageDigitalSignature
	tpl.BasicConstraintsValid = true
	leaf, err := sign(tpl, pub, is.cert, is.key)
	if err != nil {
		return nil, err
	}
	if err := a.verify(leaf, is.cert, eku, now); err != nil {
		return nil, fmt.Errorf("pki : certificat refusé : %w", err)
	}
	if issuer == caIdentities {
		a.pruneLocked(now)
		a.st.Issued = append(a.st.Issued, issued{Serial: serialHex(leaf.SerialNumber), Subject: leaf.Subject.CommonName,
			Profile: p, NotAfter: leaf.NotAfter})
		if err := a.save(); err != nil {
			return nil, err
		}
	}
	a.issuedEvent(issuer, string(p), leaf)
	return [][]byte{leaf.Raw, is.cert.Raw}, nil
}

// verify vérifie leaf depuis la racine seule, avec l'intermédiaire inter.
func (a *Authority) verify(leaf, inter *x509.Certificate, eku []x509.ExtKeyUsage, now time.Time) error {
	roots, inters := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(a.cas[caRoot].cert)
	inters.AddCert(inter)
	_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inters, KeyUsages: eku, CurrentTime: now})
	return err
}

// Revoke révoque un certificat « identités » par son numéro de série. La liste
// de révocation suivante (CRL) le porte.
func (a *Authority) Revoke(serialNumber *big.Int) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := serialHex(serialNumber)
	if slices.ContainsFunc(a.st.Revoked, func(r revoked) bool { return r.Serial == s }) {
		return nil
	}
	i := slices.IndexFunc(a.st.Issued, func(e issued) bool { return e.Serial == s })
	if i < 0 {
		return ErrUnknownSerial
	}
	a.st.Revoked = append(a.st.Revoked, revoked{Serial: s, At: a.now().UTC(), NotAfter: a.st.Issued[i].NotAfter})
	if err := a.save(); err != nil {
		a.st.Revoked = a.st.Revoked[:len(a.st.Revoked)-1]
		return err
	}
	a.event("pki.revoked", "ca", caIdentities, "serial", s, "subject", a.st.Issued[i].Subject)
	return nil
}

// CRL signe la liste de révocation de l'intermédiaire « identités », lue par
// charon (A23 § 5). Chaque liste porte un numéro strictement croissant. Renvoie
// le DER.
func (a *Authority) CRL() ([]byte, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	a.pruneLocked(now)
	a.st.CRLNumber++
	if err := a.save(); err != nil {
		a.st.CRLNumber--
		return nil, err
	}
	is := a.cas[caIdentities]
	var entries []x509.RevocationListEntry
	for _, r := range a.st.Revoked {
		n, ok := new(big.Int).SetString(r.Serial, 16)
		if !ok {
			continue
		}
		entries = append(entries, x509.RevocationListEntry{SerialNumber: n, RevocationTime: r.At})
	}
	next := now.Add(CRLValidity)
	if next.After(is.cert.NotAfter) {
		next = is.cert.NotAfter
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		SignatureAlgorithm:        x509.ECDSAWithSHA384,
		Number:                    new(big.Int).SetUint64(a.st.CRLNumber),
		ThisUpdate:                now,
		NextUpdate:                next,
		RevokedCertificateEntries: entries,
	}, is.cert, is.key)
	if err != nil {
		return nil, err
	}
	a.event("pki.crl", "ca", caIdentities, "number", fmt.Sprint(a.st.CRLNumber), "revoked", fmt.Sprint(len(entries)))
	return der, nil
}

// pruneLocked oublie les certificats expirés du registre et de la liste de
// révocation (RFC 5280 § 3.3 : un certificat expiré peut en sortir).
func (a *Authority) pruneLocked(now time.Time) {
	a.st.Issued = slices.DeleteFunc(a.st.Issued, func(e issued) bool { return now.After(e.NotAfter) })
	a.st.Revoked = slices.DeleteFunc(a.st.Revoked, func(r revoked) bool { return now.After(r.NotAfter) })
}
