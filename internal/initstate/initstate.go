// SPDX-License-Identifier: BSD-2-Clause

// Package initstate dit si l'appliance est initialisée, c'est-à-dire si le
// compte initial a été créé sur la console (B29, cloisonos#17). La seule source
// est le marqueur /var/db/cloison-console/initialized, écrit en dernier par le
// parcours du premier démarrage (cloison-console), d'un seul coup.
//
// Tant qu'il manque, l'appliance est « non initialisée » : la console déroule le
// parcours de création du compte initial et l'API refuse de servir. Tout doute
// (fichier illisible, lien symbolique, qui n'appartient pas à root, que d'autres
// peuvent écrire, contenu invalide) vaut « non initialisée » : l'API reste
// fermée. La console, elle, ne rejoue le parcours que si le marqueur est absent.
//
// Remise usine : effacer le marqueur suffit à rejouer le parcours au démarrage
// suivant ; cloison-console retire d'abord le compte initial resté en place, sa
// graine TOTP et ses codes de secours.
package initstate

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/atomicfile"
)

const (
	// Dir : répertoire d'état de la console (root, 0755 : l'API, sans privilège,
	// doit pouvoir lire le marqueur).
	Dir = "/var/db/cloison-console"
	// DefaultMarker : marqueur de l'appliance initialisée (root, 0644).
	DefaultMarker = Dir + "/initialized"
	// Version du format du marqueur.
	Version = 1
)

// Marker est le contenu du marqueur. Aucun secret : le nom du compte initial et
// la date de l'initialisation.
type Marker struct {
	Version       int       `json:"version"`
	Account       string    `json:"account"`
	InitializedAt time.Time `json:"initialized_at"`
}

// Motifs rendus par Read quand l'appliance n'est pas tenue pour initialisée.
const (
	ReasonAbsent     = "absent"     // marqueur absent : parcours du premier démarrage
	ReasonUnreadable = "unreadable" // illisible, lien symbolique, fichier spécial
	ReasonUntrusted  = "untrusted"  // n'appartient pas à root, ou d'autres peuvent l'écrire
	ReasonInvalid    = "invalid"    // contenu invalide
)

// ErrNotInitialized : l'appliance n'est pas initialisée.
var ErrNotInitialized = errors.New("appliance non initialisée")

// Read lit le marqueur. reason est vide si l'appliance est initialisée.
func Read(path string) (m Marker, reason string) {
	fd, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Marker{}, ReasonAbsent
		}
		return Marker{}, ReasonUnreadable
	}
	defer fd.Close()
	fi, err := fd.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return Marker{}, ReasonUnreadable
	}
	if !trustedOwner(fi) || fi.Mode().Perm()&0o022 != 0 {
		return Marker{}, ReasonUntrusted
	}
	b, err := io.ReadAll(io.LimitReader(fd, 4097))
	if err != nil || len(b) > 4096 {
		return Marker{}, ReasonInvalid
	}
	if json.Unmarshal(b, &m) != nil || m.Version != Version || m.Account == "" || m.InitializedAt.IsZero() {
		return Marker{}, ReasonInvalid
	}
	return m, ""
}

// Initialized dit si l'appliance est initialisée.
func Initialized(path string) bool {
	_, reason := Read(path)
	return reason == ""
}

// Absent dit si le marqueur est absent : seul cas où la console rejoue le
// parcours du premier démarrage. Un marqueur présent mais douteux ne le rejoue
// pas (l'API reste fermée, la console reste à l'invite de connexion).
func Absent(path string) bool {
	_, err := os.Lstat(path)
	return errors.Is(err, os.ErrNotExist)
}

// Write pose le marqueur d'un seul coup (root, 0644), après la création complète
// du compte initial. Le répertoire est créé au besoin (0755).
func Write(path string, m Marker) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return atomicfile.Write(path, append(b, '\n'), 0o644)
}

// trustedOwner : root, ou l'utilisateur courant quand le binaire ne tourne pas en
// root sur un fichier à lui (essais).
func trustedOwner(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	return st.Uid == 0 || int(st.Uid) == os.Geteuid()
}

// Gate ferme l'API tant que l'appliance n'est pas initialisée. Une fois ouverte,
// elle le reste jusqu'au redémarrage du processus : la remise usine passe par un
// redémarrage.
type Gate struct {
	// Path : marqueur (DefaultMarker si vide).
	Path string
	// Opened est appelée une fois, à l'ouverture (journal d'audit).
	Opened func(Marker)

	open atomic.Bool
}

// Open dit si l'API peut servir ; elle relit le marqueur tant qu'elle est fermée.
func (g *Gate) Open() bool {
	if g.open.Load() {
		return true
	}
	p := g.Path
	if p == "" {
		p = DefaultMarker
	}
	m, reason := Read(p)
	if reason != "" {
		return false
	}
	if g.open.CompareAndSwap(false, true) && g.Opened != nil {
		g.Opened(m)
	}
	return true
}
