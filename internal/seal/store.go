// SPDX-License-Identifier: BSD-2-Clause

package seal

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/atomicfile"
)

// Format du trousseau sur disque.
const (
	formatName    = "cloison-seal"
	formatVersion = 1
	keystoreFile  = "keystore.json"
	objectsDir    = "objects"
	objectMagic   = "CSO1"
)

var (
	// ErrNotFound : trousseau ou objet absent.
	ErrNotFound = errors.New("seal : absent")
	// ErrExists : un trousseau existe déjà.
	ErrExists = errors.New("seal : un trousseau existe déjà")
	// ErrNoFactor : aucun des facteurs fournis n'ouvre le trousseau.
	ErrNoFactor = errors.New("seal : aucun facteur fourni n'ouvre le trousseau")
)

// keystore est le trousseau : deux emplacements numérotés (0 et 1) pour la KEK.
type keystore struct {
	Format  string   `json:"format"`
	Version int      `json:"version"`
	Current int      `json:"current"` // emplacement de la KEK courante
	Slots   [2]*slot `json:"slots"`   // l'autre emplacement : KEK précédente, ou vide
}

// slot : une génération de KEK, ses formes scellées et la DEK qu'elle chiffre.
type slot struct {
	Generation uint64        `json:"generation"`
	Created    time.Time     `json:"created"`
	Factors    []sealedEntry `json:"factors"`
	DEK        []byte        `json:"dek"` // DEK chiffrée par la KEK
}

type sealedEntry struct {
	Kind   string `json:"kind"`
	Sealed []byte `json:"sealed"`
}

// Store est un cache scellé ouvert. Seule la DEK reste en mémoire ; la KEK est
// effacée dès la DEK déchiffrée ou rechiffrée.
type Store struct {
	dir string

	mu   sync.Mutex
	dek  []byte
	ks   keystore
	prev bool // ouvert par la KEK précédente
}

// Exists indique si dir contient un trousseau.
func Exists(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, keystoreFile))
	return err == nil
}

// Create initialise un cache scellé vide dans dir : DEK et KEK tirées au hasard,
// KEK scellée par chacun des facteurs.
func Create(dir string, factors ...Factor) (*Store, error) {
	if len(factors) == 0 {
		return nil, errors.New("seal : au moins un facteur requis")
	}
	if Exists(dir) {
		return nil, ErrExists
	}
	if err := ensureDir(dir); err != nil {
		return nil, err
	}
	if err := ensureDir(filepath.Join(dir, objectsDir)); err != nil {
		return nil, err
	}
	s := &Store{dir: dir, dek: newKey()}
	s.ks = keystore{Format: formatName, Version: formatVersion}
	sl, err := newSlot(s.dek, 1, factors)
	if err != nil {
		s.Close()
		return nil, err
	}
	s.ks.Slots[0] = sl
	if err := s.writeKeystore(); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

// Open ouvre le cache de dir avec le premier facteur qui descelle la KEK courante ;
// à défaut, la KEK précédente est essayée (UsedPrevious le signale).
func Open(dir string, factors ...Factor) (*Store, error) {
	b, err := readPrivate(filepath.Join(dir, keystoreFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var ks keystore
	if err := json.Unmarshal(b, &ks); err != nil {
		return nil, fmt.Errorf("seal : trousseau illisible : %w", err)
	}
	if ks.Format != formatName || ks.Version != formatVersion || ks.Current < 0 || ks.Current > 1 || ks.Slots[ks.Current] == nil {
		return nil, errors.New("seal : format de trousseau inconnu")
	}
	if err := ensureDir(dir); err != nil {
		return nil, err
	}
	for i, idx := range []int{ks.Current, 1 - ks.Current} {
		sl := ks.Slots[idx]
		if sl == nil {
			continue
		}
		if dek, ok := sl.open(factors); ok {
			return &Store{dir: dir, dek: dek, ks: ks, prev: i == 1}, nil
		}
	}
	return nil, ErrNoFactor
}

// Kinds renvoie les types de facteurs qui scellent la KEK courante d'un
// trousseau, sans l'ouvrir (choix du déverrouillage au démarrage).
func Kinds(dir string) ([]string, error) {
	b, err := readPrivate(filepath.Join(dir, keystoreFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var ks keystore
	if err := json.Unmarshal(b, &ks); err != nil || ks.Current < 0 || ks.Current > 1 || ks.Slots[ks.Current] == nil {
		return nil, errors.New("seal : trousseau illisible")
	}
	var out []string
	for _, e := range ks.Slots[ks.Current].Factors {
		out = append(out, e.Kind)
	}
	return out, nil
}

// UsedPrevious indique que le cache a été ouvert par la KEK précédente : une
// rotation est à faire.
func (s *Store) UsedPrevious() bool { return s.prev }

// Generation renvoie le numéro de la KEK courante.
func (s *Store) Generation() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ks.Slots[s.ks.Current].Generation
}

// Rotate tire une nouvelle KEK, scellée par factors, et y rechiffre la DEK. Elle
// devient courante ; l'ancienne courante devient la précédente, la plus ancienne
// est oubliée. Les objets ne sont pas touchés. À faire à chaque version de l'OS,
// après une restauration ou à la demande d'un Keys Administrator (A3.4).
func (s *Store) Rotate(factors ...Factor) error {
	if len(factors) == 0 {
		return errors.New("seal : au moins un facteur requis")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dek == nil {
		return errors.New("seal : cache fermé")
	}
	var gen uint64
	for _, sl := range s.ks.Slots {
		if sl != nil && sl.Generation > gen {
			gen = sl.Generation
		}
	}
	sl, err := newSlot(s.dek, gen+1, factors)
	if err != nil {
		return err
	}
	old := s.ks
	// Ouvert par la précédente : la courante ne s'ouvre plus, c'est elle qu'on
	// remplace, et la précédente, qui fonctionne, reste en place.
	next := 1 - s.ks.Current
	if s.prev {
		next = s.ks.Current
	}
	s.ks.Slots[next] = sl
	s.ks.Current = next
	if err := s.writeKeystore(); err != nil {
		s.ks = old
		return err
	}
	s.prev = false
	return nil
}

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,63}$`)

// Put chiffre data sous le nom name (lettres minuscules, chiffres, « . », « - »).
func (s *Store) Put(name string, data []byte) error {
	if !nameRE.MatchString(name) {
		return fmt.Errorf("seal : nom d'objet invalide %q", name)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dek == nil {
		return errors.New("seal : cache fermé")
	}
	ad := objectAD(name)
	out, err := encrypt(s.dek, labelData, data, ad)
	if err != nil {
		return err
	}
	dir := filepath.Join(s.dir, objectsDir)
	if err := ensureDir(dir); err != nil {
		return err
	}
	return atomicfile.Write(filepath.Join(dir, name), append([]byte(objectMagic), out...), 0o600)
}

// Get déchiffre l'objet name ; ErrNotFound s'il n'existe pas.
func (s *Store) Get(name string) ([]byte, error) {
	if !nameRE.MatchString(name) {
		return nil, fmt.Errorf("seal : nom d'objet invalide %q", name)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dek == nil {
		return nil, errors.New("seal : cache fermé")
	}
	b, err := readPrivate(filepath.Join(s.dir, objectsDir, name))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if len(b) < len(objectMagic) || string(b[:len(objectMagic)]) != objectMagic {
		return nil, fmt.Errorf("seal : objet %q de format inconnu", name)
	}
	return decrypt(s.dek, labelData, b[len(objectMagic):], objectAD(name))
}

// Close efface la DEK ; le cache n'est plus utilisable.
func (s *Store) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.dek)
	s.dek = nil
}

// objectAD lie le chiffré à son format et à son nom : un objet renommé ou
// recopié sous un autre nom ne se déchiffre pas.
func objectAD(name string) []byte { return []byte(objectMagic + "/" + name) }

// dekAD lie la DEK chiffrée à la génération de la KEK.
func dekAD(gen uint64) []byte {
	return binary.BigEndian.AppendUint64([]byte(formatName+"/dek/"), gen)
}

func newSlot(dek []byte, gen uint64, factors []Factor) (*slot, error) {
	kek := newKey()
	defer clear(kek)
	wrapped, err := encrypt(kek, labelDEKWrap, dek, dekAD(gen))
	if err != nil {
		return nil, err
	}
	sl := &slot{Generation: gen, Created: time.Now().UTC(), DEK: wrapped}
	seen := map[string]bool{}
	for _, f := range factors {
		if seen[f.Kind()] {
			return nil, fmt.Errorf("seal : facteur %s en double", f.Kind())
		}
		seen[f.Kind()] = true
		b, err := f.Seal(kek)
		if err != nil {
			return nil, fmt.Errorf("seal : facteur %s : %w", f.Kind(), err)
		}
		sl.Factors = append(sl.Factors, sealedEntry{Kind: f.Kind(), Sealed: b})
	}
	return sl, nil
}

// open essaie chaque facteur fourni contre les formes scellées de même type.
func (sl *slot) open(factors []Factor) ([]byte, bool) {
	for _, f := range factors {
		for _, e := range sl.Factors {
			if e.Kind != f.Kind() {
				continue
			}
			kek, err := f.Unseal(e.Sealed)
			if err != nil {
				continue
			}
			dek, err := decrypt(kek, labelDEKWrap, sl.DEK, dekAD(sl.Generation))
			clear(kek)
			if err == nil && len(dek) == KeySize {
				return dek, true
			}
		}
	}
	return nil, false
}

func (s *Store) writeKeystore() error {
	b, err := json.MarshalIndent(&s.ks, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(filepath.Join(s.dir, keystoreFile), b, 0o600)
}

// ensureDir crée dir en 0700, ou vérifie qu'il n'est ouvert qu'à son propriétaire.
func ensureDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	fi, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() || fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("seal : %s doit être un répertoire en 0700", dir)
	}
	return nil
}

// readPrivate lit un fichier, refusé s'il est ouvert au groupe ou aux autres.
func readPrivate(path string) ([]byte, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("seal : %s doit être un fichier en 0600", path)
	}
	return os.ReadFile(path)
}
