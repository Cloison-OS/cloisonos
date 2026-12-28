// SPDX-License-Identifier: BSD-2-Clause

package server

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/atomicfile"
	"github.com/Cloison-OS/cloisonos/internal/audit"
	"github.com/Cloison-OS/cloisonos/internal/pki"
	"github.com/Cloison-OS/cloisonos/internal/seal"
)

// DefaultAPIName est le nom du certificat de l'API quand aucun n'est donné.
const DefaultAPIName = "api." + pki.InternalDomain

// RootFile est la racine publique, écrite dans le répertoire de données : c'est elle
// que la console affiche, et l'API ne peut pas la changer.
const RootFile = "root.crt"

// Config décrit le coffre à ouvrir.
type Config struct {
	Data *os.Root // répertoire de données du démon (racine publique)
	Seal *os.Root // cache scellé
	// Factors : facteurs de scellement disponibles, au moins un.
	Factors []seal.Factor
	// OSVersion : version de l'OS en cours ; vide si elle est inconnue.
	OSVersion string
	// Hosts : noms, adresses et plages de l'appliance. Ils bornent l'intermédiaire
	// « services » ; hors plages, ils sont les noms du certificat de l'API.
	Hosts []string
	Audit audit.Logger
	Now   func() time.Time // remplace l'horloge (essais)
}

// Store est le coffre ouvert : cache scellé et mini-PKI.
type Store struct {
	cfg   Config
	seal  *seal.Store
	ca    *pki.Authority
	names []string
	// Created : l'autorité vient d'être créée.
	Created bool

	mu      sync.Mutex // rotation et entretien
	rotated bool       // KEK tirée par la version en cours
}

// Open ouvre le coffre, ou le crée s'il n'existe pas, puis fait la rotation de la KEK
// si l'OS a changé de version (ADR-0015, A3.4).
func Open(cfg Config) (*Store, error) {
	if len(cfg.Factors) == 0 {
		return nil, errors.New("aucun facteur de scellement disponible")
	}
	sealed, err := openSeal(cfg)
	if err != nil {
		return nil, fmt.Errorf("cache scellé : %w", err)
	}
	v := &Store{cfg: cfg, seal: sealed}
	v.rotate()
	if err := v.openPKI(); err != nil {
		sealed.Close()
		return nil, fmt.Errorf("PKI : %w", err)
	}
	return v, nil
}

func openSeal(cfg Config) (*seal.Store, error) {
	if seal.Exists(cfg.Seal) {
		s, err := seal.Open(cfg.Seal, cfg.Factors...)
		if errors.Is(err, seal.ErrNoFactor) {
			// Jamais recréé : la racine, que les clients épinglent, serait perdue.
			kinds, _ := seal.Kinds(cfg.Seal)
			return nil, fmt.Errorf("scellé par %s, %w (disponibles : %s)", strings.Join(kinds, ","), err, kindsOf(cfg.Factors))
		}
		return s, err
	}
	// Une clé locale sans cache : création interrompue, ou cache perdu. Dans le second
	// cas l'autorité change : à signaler.
	for _, f := range cfg.Factors {
		if l, ok := f.(*seal.LocalFactor); ok && l.Exists() {
			audit.Alert(cfg.Audit, "seal.cache.missing", "factor", seal.KindLocal)
		}
	}
	s, err := seal.Create(cfg.Seal, cfg.OSVersion, cfg.Factors...)
	if err != nil {
		return nil, err
	}
	cfg.Audit.Event("seal.initialized", "factor", kindsOf(cfg.Factors), "generation", generation(s), "os_version", cfg.OSVersion)
	return s, nil
}

func kindsOf(fs []seal.Factor) string {
	var k []string
	for _, f := range fs {
		k = append(k, f.Kind())
	}
	return strings.Join(k, ",")
}

func generation(s *seal.Store) string { return strconv.FormatUint(s.Generation(), 10) }

// rotate tire une nouvelle KEK si la courante ne s'ouvre plus, ou si elle vient d'une
// autre version de l'OS. Un échec ne ferme pas le coffre, que la KEK en place ouvre
// toujours : il est signalé, et repris à l'entretien suivant.
func (v *Store) rotate() {
	if v.rotated {
		return
	}
	from := v.seal.OSVersion()
	previous := v.seal.UsedPrevious()
	switch {
	case previous:
	case v.cfg.OSVersion == "":
		audit.Alert(v.cfg.Audit, "seal.rotation.skipped", "reason", "os-version-unknown")
		v.rotated = true
		return
	case from == v.cfg.OSVersion:
		v.rotated = true
		return
	}
	if err := v.seal.Rotate(v.cfg.OSVersion, v.cfg.Factors...); err != nil {
		audit.Alert(v.cfg.Audit, "seal.rotation.failed", "reason", err.Error())
		return
	}
	v.rotated = true
	if previous {
		audit.Alert(v.cfg.Audit, "seal.rotated", "reason", "previous-kek", "generation", generation(v.seal))
		return
	}
	v.cfg.Audit.Event("seal.rotated", "reason", "os-version", "from", from, "to", v.cfg.OSVersion, "generation", generation(v.seal))
}

// openPKI charge l'autorité, ou la crée, sous les noms de l'appliance.
func (v *Store) openPKI() error {
	opts := pki.Options{Audit: v.cfg.Audit, Now: v.cfg.Now}
	a, err := pki.Load(v.seal, opts)
	switch {
	case errors.Is(err, pki.ErrNotFound):
		a, err = pki.Init(v.seal, v.cfg.Hosts, opts)
		v.Created = true
	case err == nil:
		if _, err = a.SetNames(v.cfg.Hosts); err == nil {
			_, err = a.Maintain()
		}
	}
	if err != nil {
		return err
	}
	v.ca = a
	// Une plage borne l'intermédiaire, mais n'est pas un nom de certificat.
	for _, h := range v.cfg.Hosts {
		if !strings.Contains(h, "/") {
			v.names = append(v.names, h)
		}
	}
	if len(v.names) == 0 {
		v.names = []string{DefaultAPIName}
	}
	slices.Sort(v.names)
	return v.writeRoot()
}

// writeRoot publie la racine (PEM, 0644) dans le répertoire de données.
func (v *Store) writeRoot() error {
	want := v.ca.RootPEM()
	if old, err := v.cfg.Data.ReadFile(RootFile); err == nil && slices.Equal(old, want) {
		return nil
	}
	return atomicfile.WriteIn(v.cfg.Data, RootFile, want, 0o644)
}

// Maintain renouvelle les intermédiaires et reprend une rotation manquée (appel
// périodique).
func (v *Store) Maintain() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.rotate()
	_, err := v.ca.Maintain()
	return err
}

// RootFingerprint renvoie l'empreinte SHA-256 de la racine.
func (v *Store) RootFingerprint() string { return v.ca.RootFingerprint() }

// Names renvoie les noms du certificat de l'API.
func (v *Store) Names() []string { return slices.Clone(v.names) }

// APIChain renvoie l'intermédiaire « services » courant et la racine.
func (v *Store) APIChain() [][]byte {
	return [][]byte{v.ca.Intermediate("services").Raw, v.ca.Root().Raw}
}

// APICert émet le certificat TLS de l'API pour la clé de csr, sous les noms de
// l'appliance : ni la demande ni l'appelant n'en choisissent.
func (v *Store) APICert(csr []byte) ([][]byte, error) {
	chain, err := v.ca.IssueServerCSR(csr, v.names)
	if err != nil {
		return nil, err
	}
	return append(chain, v.ca.Root().Raw), nil
}

// Close efface la DEK ; le coffre n'est plus utilisable.
func (v *Store) Close() { v.seal.Close() }
