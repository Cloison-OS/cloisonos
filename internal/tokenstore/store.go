// SPDX-License-Identifier: BSD-2-Clause

// Package tokenstore garde le jeton de session de la CLI entre deux commandes
// (ADR-0018, révision du 2026-12-24), la racine de chaque API une fois vérifiée
// (arbitrage du 2026-12-26) et les profils d'appliance (révision du 2026-12-27) :
// des fichiers propres à l'utilisateur, en 0600 dans des répertoires en 0700.
//
// Seuls le jeton et son expiration y sont écrits, jamais de phrase de passe ni de
// code ; un profil ne contient aucun secret. Un fichier ou un répertoire
// accessible à d'autres, ou qui n'appartient pas à l'utilisateur, est refusé :
// rien n'y est lu ni écrit.
package tokenstore

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/atomicfile"
)

// maxFile borne le fichier lu.
const maxFile = 4096

// ErrUnsafe : droits trop larges, mauvais propriétaire ou lien symbolique.
var ErrUnsafe = errors.New("stockage de session refusé")

// Session est le contenu du fichier : rien d'autre n'y figure.
type Session struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Store range les sessions dans Dir. outer : répertoires qui contiennent Dir
// (profils), soumis aux mêmes contrôles.
type Store struct {
	Dir   string
	outer []string
}

// Profile renvoie le rangement du profil name : <Dir>/profiles/<name>, dont les
// répertoires parents sont contrôlés comme lui. name doit être valide
// (ValidProfileName).
func (s Store) Profile(name string) Store {
	parent := filepath.Join(s.Dir, profilesDir)
	return Store{Dir: filepath.Join(parent, name), outer: append(append([]string(nil), s.outer...), s.Dir, parent)}
}

// checkDirs contrôle les répertoires parents puis Dir.
func (s Store) checkDirs() error {
	for _, d := range append(append([]string(nil), s.outer...), s.Dir) {
		if err := checkDir(d); err != nil {
			return err
		}
	}
	return nil
}

// DefaultDir renvoie le répertoire des sessions de l'utilisateur :
//   - Linux, FreeBSD : $XDG_CONFIG_HOME/cloison, à défaut ~/.config/cloison ;
//   - macOS : ~/Library/Application Support/cloison, l'emplacement d'usage des
//     données d'une application, propre à l'utilisateur ;
//   - Windows : %LocalAppData%\cloison, profil local protégé par ses ACL, et non
//     %AppData% : le jeton ne doit pas suivre un profil itinérant vers d'autres postes.
func DefaultDir() (string, error) {
	if runtime.GOOS == "windows" {
		if d := os.Getenv("LocalAppData"); filepath.IsAbs(d) {
			return filepath.Join(d, "cloison"), nil
		}
		return "", errors.New("%LocalAppData% non défini")
	}
	d, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, "cloison"), nil
}

// Path renvoie le fichier de la session de clé key (racine, adresse et nom
// vérifié de l'API) : un jeton n'est ainsi rendu qu'à l'API qui l'a émis.
func (s Store) Path(key [sha256.Size]byte) string {
	return filepath.Join(s.Dir, "session-"+hex.EncodeToString(key[:])+".json")
}

func unsafe(path, why string) error {
	return fmt.Errorf("%w : %s %s", ErrUnsafe, path, why)
}

// read lit path après contrôle des répertoires et du fichier ouvert ; ok est faux
// si l'un ou l'autre manque.
func (s Store) read(path string) (raw []byte, ok bool, err error) {
	return s.readMax(path, maxFile)
}

func (s Store) readMax(path string, max int) (raw []byte, ok bool, err error) {
	if err := s.checkDirs(); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	f, err := openNoFollow(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, unsafe(path, "ne s'ouvre pas comme un fichier ordinaire")
	}
	defer f.Close()
	// Contrôle sur le descripteur ouvert : le fichier lu est celui qui a été contrôlé.
	fi, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	if err := checkFile(path, fi); err != nil {
		return nil, false, err
	}
	raw, err = io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil {
		return nil, false, err
	}
	return raw, true, nil
}

// Load renvoie la session gardée pour key, si elle existe et n'a pas expiré. Un
// fichier expiré ou illisible comme session est supprimé.
func (s Store) Load(key [sha256.Size]byte, now time.Time) (Session, bool, error) {
	path := s.Path(key)
	raw, ok, err := s.read(path)
	if !ok || err != nil {
		return Session{}, false, err
	}
	defer clear(raw)
	var sess Session
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if len(raw) > maxFile || dec.Decode(&sess) != nil || sess.Token == "" || !sess.ExpiresAt.After(now) {
		_ = os.Remove(path)
		return Session{}, false, nil
	}
	return sess, true, nil
}

// Save écrit la session de key, de façon atomique (fichier temporaire en 0600,
// puis renommage). Le répertoire est créé en 0700 s'il manque.
func (s Store) Save(key [sha256.Size]byte, sess Session) error {
	data, err := json.Marshal(sess)
	if err != nil {
		return err
	}
	defer clear(data)
	return s.write(s.Path(key), append(data, '\n'))
}

// write écrit path de façon atomique (internal/atomicfile), en 0600, dans les
// répertoires contrôlés, créés en 0700 s'ils manquent.
func (s Store) write(path string, data []byte) error {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	if err := s.checkDirs(); err != nil {
		return err
	}
	return atomicfile.Write(path, data, 0o600)
}

// RootPath renvoie le fichier de la racine enregistrée pour l'API de clé key
// (adresse et nom vérifié).
func (s Store) RootPath(key [sha256.Size]byte) string {
	return filepath.Join(s.Dir, "root-"+hex.EncodeToString(key[:])+".pem")
}

// LoadRoot renvoie la racine enregistrée pour key (PEM), mêmes contrôles que
// pour une session. Son contenu n'est pas interprété ici.
func (s Store) LoadRoot(key [sha256.Size]byte) ([]byte, bool, error) {
	raw, ok, err := s.read(s.RootPath(key))
	if ok && len(raw) > maxFile {
		return nil, false, unsafe(s.RootPath(key), "est trop long")
	}
	return raw, ok, err
}

// SaveRoot enregistre la racine (PEM) de key, de façon atomique, en 0600.
func (s Store) SaveRoot(key [sha256.Size]byte, pemBytes []byte) error {
	return s.write(s.RootPath(key), pemBytes)
}

// DeleteRoot oublie la racine de key ; son absence n'est pas une erreur.
func (s Store) DeleteRoot(key [sha256.Size]byte) error {
	if err := os.Remove(s.RootPath(key)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// Delete supprime la session de key ; son absence n'est pas une erreur.
func (s Store) Delete(key [sha256.Size]byte) error {
	if err := os.Remove(s.Path(key)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// Move déplace les fichiers de session et de racine de key et rootKey vers dst
// (reprise dans un profil de ce qui était rangé par adresse). Chaque fichier est
// contrôlé avant d'être déplacé ; un fichier absent est ignoré. moved indique
// qu'au moins un fichier a été repris.
func (s Store) Move(dst Store, key, rootKey [sha256.Size]byte) (moved bool, err error) {
	for _, p := range [][2]string{{s.Path(key), dst.Path(key)}, {s.RootPath(rootKey), dst.RootPath(rootKey)}} {
		raw, ok, err := s.readMax(p[0], maxFile)
		clear(raw)
		if err != nil {
			return moved, err
		}
		if !ok {
			continue
		}
		if err := os.MkdirAll(dst.Dir, 0o700); err != nil {
			return moved, err
		}
		if err := dst.checkDirs(); err != nil {
			return moved, err
		}
		if err := os.Rename(p[0], p[1]); err != nil {
			return moved, err
		}
		moved = true
	}
	return moved, nil
}

// Clear supprime les fichiers de session, de racine et les temporaires de Dir,
// puis Dir lui-même s'il est alors vide (suppression d'un profil). Les
// répertoires sont contrôlés d'abord ; leur absence n'est pas une erreur.
func (s Store) Clear() error {
	if err := s.checkDirs(); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	entries, err := os.ReadDir(s.Dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		n := e.Name()
		ours := strings.HasPrefix(n, "session-") && strings.HasSuffix(n, ".json") ||
			strings.HasPrefix(n, "root-") && strings.HasSuffix(n, ".pem") || strings.HasPrefix(n, ".tmp-")
		if ours && e.Type().IsRegular() {
			if err := os.Remove(filepath.Join(s.Dir, n)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	if err := os.Remove(s.Dir); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("répertoire du profil non supprimé : %w", err)
	}
	return nil
}
