// SPDX-License-Identifier: BSD-2-Clause

package cinit

import (
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"

	"github.com/Cloison-OS/cloisonos/internal/atomicfile"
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

// State est l'état conservé entre deux démarrages, dans state.json. Ce fichier est
// le marqueur d'initialisation : tant qu'il porte une instance et LocalDone,
// l'appliance est initialisée et cloison-init n'applique plus rien, même si le
// datasource change (voir Initialized).
type State struct {
	Version    int    `json:"version"`
	InstanceID string `json:"instance_id"`
	Datasource string `json:"datasource"`
	Flavor     string `json:"flavor"`
	// Result : ok, ou partial si une partie du plan a été refusée ou a échoué.
	Result string `json:"result,omitempty"`
	// LocalDone, FinalDone : heure de fin de chaque étape pour cette instance.
	LocalDone string `json:"local_done,omitempty"`
	FinalDone string `json:"final_done,omitempty"`
}

func (st State) initialized() bool { return st.InstanceID != "" && st.LocalDone != "" }

// Initialized dit si l'appliance a déjà été initialisée par cloison-init : un plan
// a été appliqué, en entier ou en partie. cloison-init n'intervient qu'à ce
// démarrage initial ; ensuite il ne rejoue rien.
//
// Point d'entrée de la réinitialisation (retour aux paramètres d'usine, demandée
// depuis la console) : elle efface les disques, donc le répertoire d'état, et le
// démarrage suivant redevient un démarrage initial. Effacer state.json suffit à
// ce que cloison-init rejoue le datasource ; rien d'autre ne le fait. La
// réinitialisation elle-même n'appartient pas à cloison-init, pas plus que le
// redémarrage sur une configuration antérieure.
func Initialized(stateDir string) bool { return loadState(stateDir).initialized() }

// AssignmentFile est le fichier d'attribution des interfaces aux Enclaves,
// interfaces.json. Son format est stable (champ version) : le jalon Enclaves le
// lit pour déplacer chaque interface dans sa jail VNET et poser la route par
// défaut de chaque Enclave.
//
// cloison-init l'écrit une fois, à l'initialisation, puis le relit à chaque
// usage (LoadAssignments) sans supposer qu'il est resté tel quel : un autre outil
// peut le réécrire, par exemple la console pour réattribuer les interfaces. Cet
// outil remplace le fichier d'un seul coup (fichier temporaire puis renommage),
// garde version et le format, et peut ajouter des champs, qui sont ignorés ici.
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
	// Enclaves : route par défaut de chaque Enclave.
	Enclaves []EnclaveRoute `json:"enclaves"`
	// Network : adressage de chaque interface rattachée, appliqué par cloison-enclave
	// dans la jail. Absent (nil) : fichier écrit par une version antérieure.
	Network []InterfaceNetwork `json:"network"`
}

// InterfaceNetwork est l'adressage d'une interface rattachée à une Enclave. Les
// adresses refusées (hors des plages privées sur mgmt) n'y sont pas.
type InterfaceNetwork struct {
	Name      string         `json:"name"`
	DHCP4     bool           `json:"dhcp4,omitempty"`
	Addresses []netip.Prefix `json:"addresses"`
	MTU       int            `json:"mtu,omitempty"`
	Routes    []Route        `json:"routes,omitempty"`
}

// Route est une route statique.
type Route struct {
	To  netip.Prefix `json:"to"`
	Via netip.Addr   `json:"via"`
}

// Routes par défaut d'une Enclave (EnclaveRoute.DefaultRoute).
const (
	RouteNone    = "none"    // aucune route par défaut (system, ou Enclave sans passerelle)
	RouteGateway = "gateway" // passerelle de sa propre interface (mgmt, edge)
	RouteEdge    = "edge"    // par l'Enclave edge (toute Enclave autre que system, mgmt et edge)
)

// EnclaveRoute décrit la route par défaut d'une Enclave :
//   - system n'a aucune route : il n'émet ni ne reçoit aucun trafic ;
//   - mgmt sort par la passerelle du réseau d'administration, celle de son interface ;
//   - edge sort par la passerelle de son interface (WAN) ;
//   - toute autre Enclave sort par edge.
//
// Pour gateway : Gateway4 et Gateway6 sont les passerelles statiques déclarées ;
// DHCP4 dit que la passerelle IPv4 vient du bail DHCP de Interface.
//
// cloison-enclave les applique. Sans Enclaves dans l'image (chemin de compatibilité),
// l'hôte porte tout le réseau et n'a qu'une route par défaut par famille, celle de
// edge d'abord.
type EnclaveRoute struct {
	Name         string `json:"name"`
	DefaultRoute string `json:"default_route"`
	Interface    string `json:"interface,omitempty"`
	Gateway4     string `json:"gateway4,omitempty"`
	Gateway6     string `json:"gateway6,omitempty"`
	DHCP4        bool   `json:"dhcp4,omitempty"`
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

// writeAtomic écrit un fichier d'un seul coup (paquet atomicfile) : jamais de
// fichier à moitié écrit, et un lien symbolique placé à la destination est
// remplacé, pas suivi.
func writeAtomic(path string, data []byte, mode os.FileMode) error {
	return atomicfile.Write(path, data, mode)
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

// LoadAssignments lit interfaces.json tel qu'il est au moment de l'appel, qu'il
// ait été écrit par cloison-init ou réécrit depuis par un autre outil. Les champs
// inconnus sont ignorés ; version, noms d'interface et noms d'Enclave sont contrôlés.
func LoadAssignments(stateDir string) (*AssignmentFile, error) {
	var af AssignmentFile
	if err := readJSON(filepath.Join(stateDir, interfacesFile), &af); err != nil {
		return nil, err
	}
	if af.Version != 1 {
		return nil, errors.New("interfaces.json : version inconnue")
	}
	seen := make(map[string]bool)
	for _, a := range af.Interfaces {
		if !ifsel.ValidName(a.Name) || !plan.ValidEnclaveName(a.Enclave) || a.Enclave == ifsel.System {
			return nil, errors.New("interfaces.json : attribution invalide")
		}
		if seen[a.Name] {
			return nil, errors.New("interfaces.json : interface attribuée deux fois")
		}
		seen[a.Name] = true
	}
	configured := make(map[string]bool)
	for _, n := range af.Network {
		if !seen[n.Name] || configured[n.Name] {
			return nil, errors.New("interfaces.json : adressage d'une interface non attribuée, ou en double")
		}
		configured[n.Name] = true
		if n.MTU < 0 || n.MTU > 65535 {
			return nil, errors.New("interfaces.json : MTU invalide")
		}
		for _, a := range n.Addresses {
			if !a.IsValid() {
				return nil, errors.New("interfaces.json : adresse invalide")
			}
		}
		for _, r := range n.Routes {
			if !r.To.IsValid() || !r.Via.IsValid() || r.To.Addr().Is4() != r.Via.Is4() {
				return nil, errors.New("interfaces.json : route invalide")
			}
		}
	}
	return &af, nil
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
