// SPDX-License-Identifier: BSD-2-Clause

package seal

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/Cloison-OS/cloisonos/internal/atomicfile"
	"github.com/Cloison-OS/cloisonos/internal/flavor"
)

// ErrLocalRefused : la KEK locale seule est refusée en Locked (ADR-0015, A4.6).
var ErrLocalRefused = errors.New("seal : KEK locale refusée en Locked (pair, Transit, TPM ou opérateur requis)")

// LocalFactor scelle la KEK par une clé locale de 32 octets, tirée au hasard et
// gardée dans un fichier 0600 (répertoire 0700). Réservé à Flex : il ne résiste
// pas à une copie complète du disque (A4.7). Le fichier est destiné à un dataset
// dédié, lisible par le seul uid de cloison-secretd (A4.6).
type LocalFactor struct{ path string }

// NewLocalFactor renvoie le facteur KEK locale dont la clé est dans path. Il
// refuse en Locked, quelle que soit la flavor passée si le binaire est Locked.
func NewLocalFactor(path string, f flavor.Flavor) (*LocalFactor, error) {
	if f != flavor.Flex || flavor.Compiled == flavor.Locked {
		return nil, ErrLocalRefused
	}
	return &LocalFactor{path: path}, nil
}

func (*LocalFactor) Kind() string { return KindLocal }

// Seal crée la clé locale si elle n'existe pas, puis scelle kek.
func (l *LocalFactor) Seal(kek []byte) ([]byte, error) {
	k, err := l.read()
	if errors.Is(err, fs.ErrNotExist) {
		k = newKey()
		if err = os.MkdirAll(filepath.Dir(l.path), 0o700); err == nil {
			err = atomicfile.Write(l.path, k, 0o600)
		}
	}
	if err != nil {
		clear(k)
		return nil, err
	}
	defer clear(k)
	out, err := encrypt(k, labelLocalFactor, kek, []byte(labelLocalFactor))
	if err != nil {
		return nil, err
	}
	return append([]byte{1}, out...), nil
}

// Unseal rend la KEK.
func (l *LocalFactor) Unseal(sealed []byte) ([]byte, error) {
	if len(sealed) < 1 || sealed[0] != 1 {
		return nil, errors.New("seal : forme scellée locale inconnue")
	}
	k, err := l.read()
	if err != nil {
		return nil, err
	}
	defer clear(k)
	return decrypt(k, labelLocalFactor, sealed[1:], []byte(labelLocalFactor))
}

func (l *LocalFactor) read() ([]byte, error) {
	fi, err := os.Stat(l.path)
	if err != nil {
		return nil, err
	}
	if fi.Mode().Perm()&0o077 != 0 || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("seal : %s doit être un fichier en 0600", l.path)
	}
	k, err := os.ReadFile(l.path)
	if err != nil {
		return nil, err
	}
	if len(k) != KeySize {
		clear(k)
		return nil, fmt.Errorf("seal : clé locale de taille inattendue (%s)", l.path)
	}
	return k, nil
}
