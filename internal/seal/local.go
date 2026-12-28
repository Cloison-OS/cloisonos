// SPDX-License-Identifier: BSD-2-Clause

package seal

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"

	"github.com/Cloison-OS/cloisonos/internal/atomicfile"
	"github.com/Cloison-OS/cloisonos/internal/flavor"
	"github.com/Cloison-OS/cloisonos/internal/lockmem"
)

// ErrLocalRefused : la KEK locale seule est refusée en Locked (ADR-0015, A4.6).
var ErrLocalRefused = errors.New("seal : KEK locale refusée en Locked (pair, Transit, TPM ou opérateur requis)")

// LocalKeyFile est le nom de la clé locale dans son répertoire.
const LocalKeyFile = "kek"

// LocalFactor scelle la KEK par une clé locale de 32 octets, tirée au hasard et
// gardée dans un fichier 0600 (répertoire 0700). Réservé à Flex : il ne résiste
// pas à une copie complète du disque (A4.7). Le répertoire est un dataset dédié,
// lisible par le seul uid de cloison-secretd (A4.6).
type LocalFactor struct{ dir *os.Root }

// NewLocalFactor renvoie le facteur KEK locale dont la clé est dans dir (OpenDir).
// Il refuse en Locked, quelle que soit la flavor passée si le binaire est Locked.
func NewLocalFactor(dir *os.Root, f flavor.Flavor) (*LocalFactor, error) {
	if f != flavor.Flex || flavor.Compiled == flavor.Locked {
		return nil, ErrLocalRefused
	}
	return &LocalFactor{dir: dir}, nil
}

func (*LocalFactor) Kind() string { return KindLocal }

// Exists indique si la clé locale a déjà été tirée.
func (l *LocalFactor) Exists() bool {
	_, err := l.dir.Lstat(LocalKeyFile)
	return err == nil
}

// Seal crée la clé locale si elle n'existe pas, puis scelle kek.
func (l *LocalFactor) Seal(kek []byte) ([]byte, error) {
	k, err := l.read()
	if errors.Is(err, fs.ErrNotExist) {
		if k, err = newKey(); err == nil {
			err = atomicfile.WriteIn(l.dir, LocalKeyFile, k.Bytes(), 0o600)
		}
	}
	defer k.Destroy()
	if err != nil {
		return nil, err
	}
	out, err := encrypt(k.Bytes(), labelLocalFactor, kek, []byte(labelLocalFactor))
	if err != nil {
		return nil, err
	}
	return append([]byte{1}, out...), nil
}

// Unseal écrit la KEK dans kek.
func (l *LocalFactor) Unseal(sealed, kek []byte) error {
	if len(sealed) < 1 || sealed[0] != 1 {
		return errors.New("seal : forme scellée locale inconnue")
	}
	k, err := l.read()
	if err != nil {
		return err
	}
	defer k.Destroy()
	return decryptKey(kek, k.Bytes(), labelLocalFactor, sealed[1:], []byte(labelLocalFactor))
}

// read lit la clé locale droit en mémoire verrouillée.
func (l *LocalFactor) read() (*lockmem.Key, error) {
	f, err := openPrivate(l.dir, LocalKeyFile)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || fi.Size() != KeySize {
		return nil, fmt.Errorf("seal : clé locale de taille inattendue (%s)", f.Name())
	}
	k, err := lockmem.New()
	if err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(f, k.Bytes()); err != nil {
		k.Destroy()
		return nil, err
	}
	return k, nil
}
