// SPDX-License-Identifier: BSD-2-Clause

package cinit

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/Cloison-OS/cloisonos/internal/cinit/ifsel"
	"github.com/Cloison-OS/cloisonos/internal/cinit/plan"
)

// Fichiers du répertoire d'état (/var/db/cloison-init, 0700, root).
const (
	stateFile      = "state.json"           // instance traitée
	interfacesFile = "interfaces.json"      // attribution des interfaces aux Enclaves
	pendingFile    = "cloison-pending.json" // déclaration cloison: en attente de l'API
	appliedFile    = "cloison-applied.json" // déclaration appliquée par l'API
	finalFile      = "final.json"           // commandes de l'étape finale (runcmd)
	journalFile    = "audit.pending"        // événements en attente de syslog
	mountDir       = "mnt"                  // point de montage du datasource
)

// State est l'état conservé entre deux démarrages.
type State struct {
	Version    int    `json:"version"`
	InstanceID string `json:"instance_id"`
	Datasource string `json:"datasource"`
	Flavor     string `json:"flavor"`
	// LocalDone, FinalDone : heure de fin de chaque étape pour cette instance.
	LocalDone string `json:"local_done,omitempty"`
	FinalDone string `json:"final_done,omitempty"`
}

// AssignmentFile est le fichier d'attribution des interfaces aux Enclaves,
// interfaces.json. Son format est stable (champ version) : le jalon Enclaves le
// lit pour déplacer chaque interface dans sa jail VNET.
type AssignmentFile struct {
	Version    int    `json:"version"` // 1
	InstanceID string `json:"instance_id"`
	// Mode : none, single, dual ou declared (ifsel) ; refused si la déclaration
	// a été refusée (aucune interface n'est alors rattachée).
	Mode string `json:"mode"`
	// Refused : code du refus, si Mode vaut refused.
	Refused    string             `json:"refused,omitempty"`
	Interfaces []ifsel.Assignment `json:"interfaces"`
	// Unassigned : interfaces physiques sans Enclave, laissées inactives.
	Unassigned []ifsel.Interface `json:"unassigned"`
}

// ModeRefused : la déclaration d'interfaces a été refusée.
const ModeRefused = "refused"

// PendingDeclaration est la déclaration cloison: validée, gardée en attente
// (0600) tant que l'API ne l'a pas appliquée.
type PendingDeclaration struct {
	Version     int               `json:"version"` // 1
	InstanceID  string            `json:"instance_id"`
	Received    string            `json:"received"`
	Declaration *plan.Declaration `json:"declaration"`
}

// finalPlan : ce que l'étape finale doit exécuter pour l'instance.
type finalPlan struct {
	InstanceID string         `json:"instance_id"`
	RunCmd     []plan.Command `json:"runcmd"`
}

// writeAtomic écrit un fichier par un fichier temporaire du même répertoire puis
// un renommage : jamais de fichier à moitié écrit, et un lien symbolique placé à
// la destination est remplacé, pas suivi.
func writeAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	fail := func(err error) error {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return fail(err)
	}
	if err := tmp.Chmod(mode); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		os.Remove(name)
		return err
	}
	return nil
}

func writeJSON(path string, v any, mode os.FileMode) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(path, append(b, '\n'), mode)
}

// readJSON lit un fichier d'état : fichier ordinaire, sans lien symbolique, borné.
// Un fichier absent rend os.ErrNotExist.
func readJSON(path string, v any) error {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return errors.New("fichier d'état invalide")
	}
	b, err := io.ReadAll(io.LimitReader(f, 16<<20))
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// loadState lit l'état ; un état absent ou illisible est un état vide (l'instance
// sera traitée de nouveau).
func loadState(dir string) State {
	var st State
	if err := readJSON(filepath.Join(dir, stateFile), &st); err != nil || st.Version != 1 {
		return State{Version: 1}
	}
	return st
}

func saveState(dir string, st State) error {
	st.Version = 1
	return writeJSON(filepath.Join(dir, stateFile), st, 0o600)
}

// ensureStateDir crée le répertoire d'état en 0700 et refuse un répertoire que
// d'autres peuvent lire ou écrire.
func ensureStateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return errors.New("répertoire d'état : ce n'est pas un répertoire")
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return os.Chmod(dir, 0o700)
	}
	return nil
}
