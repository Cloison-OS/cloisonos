// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/atomicfile"
	"github.com/Cloison-OS/cloisonos/internal/audit"
	"github.com/Cloison-OS/cloisonos/internal/flavor"
	"github.com/Cloison-OS/cloisonos/internal/pki"
	"github.com/Cloison-OS/cloisonos/internal/seal"
)

// Le cache scellé et la PKI sont ouverts ici en attendant cloison-secretd
// (cloisonos#9), qui les reprendra : l'API ne fera plus que lui demander ses
// certificats par le socket (ADR-0026, A23 § 10).

// apiObject est le certificat de l'API (chaîne et clé) dans le cache scellé.
const apiObject = "api.tls"

// DefaultAPIName est le nom du certificat de l'API quand -hosts est vide.
const DefaultAPIName = "api." + pki.InternalDomain

// openSeal ouvre le cache scellé de dir, ou le crée scellé par la KEK locale.
// La KEK locale n'est admise qu'en Flex (ADR-0015, A4.6) ; les autres facteurs
// (opérateur, TPM, pair, Transit) ne sont pas encore câblés au démarrage.
func openSeal(dir, localKEK string, fl flavor.Flavor, aud audit.Logger) (*seal.Store, error) {
	lf, lerr := seal.NewLocalFactor(localKEK, fl)
	if !seal.Exists(dir) {
		if lerr != nil {
			return nil, fmt.Errorf("%w ; aucun autre facteur n'est encore disponible au démarrage", lerr)
		}
		s, err := seal.Create(dir, lf)
		if err != nil {
			return nil, err
		}
		aud.Event("seal.initialized", "factor", seal.KindLocal, "flavor", string(fl), "generation", fmt.Sprint(s.Generation()))
		return s, nil
	}
	kinds, err := seal.Kinds(dir)
	if err != nil {
		return nil, err
	}
	if lerr != nil {
		return nil, fmt.Errorf("cache scellé par %s : %w", strings.Join(kinds, ","), lerr)
	}
	s, err := seal.Open(dir, lf)
	if errors.Is(err, seal.ErrNoFactor) {
		return nil, fmt.Errorf("cache scellé par %s : la KEK locale ne l'ouvre pas (déverrouillage par l'opérateur non encore disponible)", strings.Join(kinds, ","))
	}
	if err != nil {
		return nil, err
	}
	if s.UsedPrevious() {
		// La KEK courante ne s'ouvre plus : on la remplace aussitôt.
		if err := s.Rotate(lf); err != nil {
			s.Close()
			return nil, err
		}
		audit.Alert(aud, "seal.rotated", "reason", "previous-kek", "generation", fmt.Sprint(s.Generation()))
	}
	return s, nil
}

// certSource tient la PKI et le certificat courant de l'API.
type certSource struct {
	store *seal.Store
	ca    *pki.Authority
	names []string // noms du certificat de l'API
	aud   audit.Logger
	cur   atomic.Pointer[tls.Certificate]
}

type storedCert struct {
	Names []string `json:"names"`
	Chain [][]byte `json:"chain"`
	Key   []byte   `json:"key"` // PKCS #8
}

// newCertSource charge la PKI, ou l'initialise : contraintes de noms = hosts,
// plus cloison.internal. Renvoie aussi un indicateur de création.
func newCertSource(store *seal.Store, hosts []string, aud audit.Logger) (*certSource, bool, error) {
	opts := pki.Options{Audit: aud}
	created := false
	a, err := pki.Load(store, opts)
	switch {
	case errors.Is(err, pki.ErrNotFound):
		a, err = pki.Init(store, hosts, opts)
		created = true
	case err == nil:
		if _, err = a.SetNames(hosts); err == nil {
			_, err = a.Maintain()
		}
	}
	if err != nil {
		return nil, false, err
	}
	names := slices.Clone(hosts)
	if len(names) == 0 {
		names = []string{DefaultAPIName}
	}
	slices.Sort(names)
	cs := &certSource{store: store, ca: a, names: names, aud: aud}
	if err := cs.load(); err != nil {
		return nil, false, err
	}
	if err := cs.refresh(); err != nil {
		return nil, false, err
	}
	return cs, created, nil
}

// load reprend le certificat de l'API rangé dans le cache, s'il existe.
func (cs *certSource) load() error {
	b, err := cs.store.Get(apiObject)
	if errors.Is(err, seal.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	defer clear(b)
	var sc storedCert
	if err := json.Unmarshal(b, &sc); err != nil || len(sc.Chain) != 2 || !slices.Equal(sc.Names, cs.names) {
		return nil // illisible ou autres noms : réémis par refresh
	}
	defer clear(sc.Key)
	k, err := x509.ParsePKCS8PrivateKey(sc.Key)
	if err != nil {
		return nil
	}
	leaf, err := x509.ParseCertificate(sc.Chain[0])
	if err != nil {
		return nil
	}
	if ek, ok := k.(*ecdsa.PrivateKey); !ok || !ek.PublicKey.Equal(leaf.PublicKey) {
		return nil
	}
	cs.cur.Store(&tls.Certificate{Certificate: cs.served(sc.Chain), PrivateKey: k, Leaf: leaf})
	return nil
}

// refresh réémet le certificat de l'API s'il manque, s'il est entré dans le
// dernier tiers de sa vie ou si l'intermédiaire « services » a changé.
func (cs *certSource) refresh() error {
	services := cs.ca.Intermediate("services")
	if c := cs.cur.Load(); c != nil && bytes.Equal(c.Certificate[1], services.Raw) && !pki.NeedsRenewal(c.Leaf, time.Now()) {
		return nil
	}
	c, err := cs.ca.GenerateServer(cs.names)
	if err != nil {
		return err
	}
	pk, err := x509.MarshalPKCS8PrivateKey(c.PrivateKey)
	if err != nil {
		return err
	}
	defer clear(pk)
	b, err := json.Marshal(storedCert{Names: cs.names, Chain: c.Certificate, Key: pk})
	if err != nil {
		return err
	}
	defer clear(b)
	if err := cs.store.Put(apiObject, b); err != nil {
		return err
	}
	c.Certificate = cs.served(c.Certificate)
	cs.cur.Store(&c)
	return nil
}

// maintain renouvelle intermédiaires et certificat de l'API (appel périodique).
func (cs *certSource) maintain() error {
	if _, err := cs.ca.Maintain(); err != nil {
		return err
	}
	return cs.refresh()
}

// served renvoie la chaîne servie : feuille, intermédiaire, puis la racine
// (RFC 8446 § 4.4.2 l'admet). La CLI, qui n'en connaît que l'empreinte lue à la
// console, en tire la racine avant de vérifier la chaîne normalement (ADR-0026,
// révision du 2026-12-25, point 7) ; un client qui détient déjà la racine
// l'ignore.
func (cs *certSource) served(chain [][]byte) [][]byte {
	return append(slices.Clip(chain), cs.ca.Root().Raw)
}

// getCertificate sert la chaîne complète (feuille, intermédiaire, racine).
func (cs *certSource) getCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return cs.cur.Load(), nil
}

// writeRoot écrit la racine publique (PEM, 0644), à distribuer à la CLI et aux
// profils, si elle a changé.
func writeRoot(path string, pemBytes []byte) error {
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, pemBytes) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return atomicfile.Write(path, pemBytes, 0o644)
}
