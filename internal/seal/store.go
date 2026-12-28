// SPDX-License-Identifier: BSD-2-Clause

package seal

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"sync"
	"syscall"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/atomicfile"
	"github.com/Cloison-OS/cloisonos/internal/lockmem"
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
	Generation uint64    `json:"generation"`
	Created    time.Time `json:"created"`
	// OSVersion : version de l'OS qui a tiré cette KEK ; une autre version demande
	// une rotation (A3.4). Indice non authentifié : l'altérer ne fait qu'avancer ou
	// retarder une rotation.
	OSVersion string        `json:"os_version"`
	Factors   []sealedEntry `json:"factors"`
	DEK       []byte        `json:"dek"` // DEK chiffrée par la KEK
}

type sealedEntry struct {
	Kind   string `json:"kind"`
	Sealed []byte `json:"sealed"`
}

// Store est un cache scellé ouvert. Seule la DEK reste en mémoire ; la KEK est
// effacée dès la DEK déchiffrée ou rechiffrée.
type Store struct {
	dir *os.Root

	mu   sync.Mutex
	dek  *lockmem.Key // nil : cache fermé
	ks   keystore
	prev bool // ouvert par la KEK précédente
}

// OpenDir ouvre le répertoire path, créé en 0700 s'il manque ; refusé s'il est
// ouvert à d'autres que son propriétaire.
func OpenDir(path string) (*os.Root, error) {
	if err := os.MkdirAll(path, 0o700); err != nil {
		return nil, err
	}
	r, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	if err := private(r, "."); err != nil {
		r.Close()
		return nil, err
	}
	return r, nil
}

// Exists indique si dir contient un trousseau.
func Exists(dir *os.Root) bool {
	_, err := dir.Lstat(keystoreFile)
	return err == nil
}

// Create initialise un cache scellé vide dans dir : DEK et KEK tirées au hasard,
// KEK scellée par chacun des facteurs. osVersion : version de l'OS en cours. dir
// reste à l'appelant, ouvert tant que le cache sert.
func Create(dir *os.Root, osVersion string, factors ...Factor) (*Store, error) {
	if len(factors) == 0 {
		return nil, errors.New("seal : au moins un facteur requis")
	}
	if Exists(dir) {
		return nil, ErrExists
	}
	if err := ensureDir(dir, objectsDir); err != nil {
		return nil, err
	}
	dek, err := newKey()
	if err != nil {
		return nil, err
	}
	s := &Store{dir: dir, dek: dek}
	s.ks = keystore{Format: formatName, Version: formatVersion}
	sl, err := newSlot(dek.Bytes(), 1, osVersion, factors)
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

// readKeystore lit et contrôle le trousseau de dir.
func readKeystore(dir *os.Root) (keystore, error) {
	var ks keystore
	b, err := readPrivate(dir, keystoreFile)
	if errors.Is(err, fs.ErrNotExist) {
		return ks, ErrNotFound
	}
	if err != nil {
		return ks, err
	}
	if err := json.Unmarshal(b, &ks); err != nil {
		return ks, fmt.Errorf("seal : trousseau illisible : %w", err)
	}
	if ks.Format != formatName || ks.Version != formatVersion || ks.Current < 0 || ks.Current > 1 || ks.Slots[ks.Current] == nil {
		return ks, errors.New("seal : format de trousseau inconnu")
	}
	return ks, nil
}

// Open ouvre le cache de dir avec le premier facteur qui descelle la KEK courante ;
// à défaut, la KEK précédente est essayée (UsedPrevious le signale).
func Open(dir *os.Root, factors ...Factor) (*Store, error) {
	ks, err := readKeystore(dir)
	if err != nil {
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
func Kinds(dir *os.Root) ([]string, error) {
	ks, err := readKeystore(dir)
	if err != nil {
		return nil, err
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

// OSVersion renvoie la version de l'OS qui a tiré la KEK courante.
func (s *Store) OSVersion() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ks.Slots[s.ks.Current].OSVersion
}

// Rotate tire une nouvelle KEK, scellée par factors, et y rechiffre la DEK. Elle
// devient courante ; l'ancienne courante devient la précédente, la plus ancienne
// est oubliée. Les objets ne sont pas touchés. À faire à chaque version de l'OS,
// après une restauration ou à la demande d'un Keys Administrator (A3.4).
func (s *Store) Rotate(osVersion string, factors ...Factor) error {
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
	sl, err := newSlot(s.dek.Bytes(), gen+1, osVersion, factors)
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
	out, err := encrypt(s.dek.Bytes(), labelData, data, ad)
	if err != nil {
		return err
	}
	if err := ensureDir(s.dir, objectsDir); err != nil {
		return err
	}
	return atomicfile.WriteIn(s.dir, path.Join(objectsDir, name), append([]byte(objectMagic), out...), 0o600)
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
	b, err := readPrivate(s.dir, path.Join(objectsDir, name))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if len(b) < len(objectMagic) || string(b[:len(objectMagic)]) != objectMagic {
		return nil, fmt.Errorf("seal : objet %q de format inconnu", name)
	}
	return decrypt(s.dek.Bytes(), labelData, b[len(objectMagic):], objectAD(name))
}

// Close efface la DEK ; le cache n'est plus utilisable.
func (s *Store) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dek.Destroy()
	s.dek = nil
}

// objectAD lie le chiffré à son format et à son nom : un objet renommé ou
// recopié sous un autre nom ne se déchiffre pas.
func objectAD(name string) []byte { return []byte(objectMagic + "/" + name) }

// dekAD lie la DEK chiffrée à la génération de la KEK.
func dekAD(gen uint64) []byte {
	return binary.BigEndian.AppendUint64([]byte(formatName+"/dek/"), gen)
}

func newSlot(dek []byte, gen uint64, osVersion string, factors []Factor) (*slot, error) {
	kek, err := newKey()
	if err != nil {
		return nil, err
	}
	defer kek.Destroy()
	wrapped, err := encrypt(kek.Bytes(), labelDEKWrap, dek, dekAD(gen))
	if err != nil {
		return nil, err
	}
	sl := &slot{Generation: gen, Created: time.Now().UTC(), OSVersion: osVersion, DEK: wrapped}
	seen := map[string]bool{}
	for _, f := range factors {
		if seen[f.Kind()] {
			return nil, fmt.Errorf("seal : facteur %s en double", f.Kind())
		}
		seen[f.Kind()] = true
		b, err := f.Seal(kek.Bytes())
		if err != nil {
			return nil, fmt.Errorf("seal : facteur %s : %w", f.Kind(), err)
		}
		sl.Factors = append(sl.Factors, sealedEntry{Kind: f.Kind(), Sealed: b})
	}
	return sl, nil
}

// open essaie chaque facteur fourni contre les formes scellées de même type.
func (sl *slot) open(factors []Factor) (*lockmem.Key, bool) {
	for _, f := range factors {
		for _, e := range sl.Factors {
			if e.Kind != f.Kind() {
				continue
			}
			if dek := sl.unwrap(f, e.Sealed); dek != nil {
				return dek, true
			}
		}
	}
	return nil, false
}

// unwrap descelle la KEK par f, puis la DEK ; nil si l'une des deux résiste.
func (sl *slot) unwrap(f Factor, sealed []byte) *lockmem.Key {
	kek, err := lockmem.New()
	if err != nil {
		return nil
	}
	defer kek.Destroy()
	dek, err := lockmem.New()
	if err != nil {
		return nil
	}
	if f.Unseal(sealed, kek.Bytes()) != nil ||
		decryptKey(dek.Bytes(), kek.Bytes(), labelDEKWrap, sl.DEK, dekAD(sl.Generation)) != nil {
		dek.Destroy()
		return nil
	}
	return dek
}

func (s *Store) writeKeystore() error {
	b, err := json.MarshalIndent(&s.ks, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.WriteIn(s.dir, keystoreFile, b, 0o600)
}

// ensureDir crée name en 0700 sous dir, ou vérifie qu'il n'est ouvert qu'à son
// propriétaire.
func ensureDir(dir *os.Root, name string) error {
	if err := dir.Mkdir(name, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	return private(dir, name)
}

// private vérifie que name est un répertoire en 0700, lien symbolique exclu.
func private(dir *os.Root, name string) error {
	fi, err := dir.Lstat(name)
	if err != nil {
		return err
	}
	if !fi.IsDir() || fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("seal : %s doit être un répertoire en 0700", path.Join(dir.Name(), name))
	}
	return nil
}

// openPrivate ouvre un fichier ordinaire, refusé s'il est ouvert au groupe ou aux
// autres. Le contrôle porte sur le fichier ouvert, pas sur son nom.
func openPrivate(dir *os.Root, name string) (*os.File, error) {
	f, err := dir.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err == nil && (!fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0) {
		err = fmt.Errorf("seal : %s doit être un fichier en 0600", path.Join(dir.Name(), name))
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// maxFile borne la lecture d'un fichier du cache.
const maxFile = 16 << 20

func readPrivate(dir *os.Root, name string) ([]byte, error) {
	f, err := openPrivate(dir, name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err == nil && len(b) > maxFile {
		err = fmt.Errorf("seal : %s trop grand", path.Join(dir.Name(), name))
	}
	if err != nil {
		return nil, err
	}
	return b, nil
}
