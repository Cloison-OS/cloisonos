// SPDX-License-Identifier: BSD-2-Clause

// Package enclavestate définit le fichier d'état des Enclaves : ce que l'outil de
// création constate dans chaque jail, écrit pour les services de system qui n'ont
// pas le droit d'y entrer (API, cloison-secretd, console).
//
// L'attribution voulue reste dans interfaces.json (cinit.AssignmentFile) ; ce
// fichier-ci dit l'état réel. Il est écrit par root, d'un seul coup, dans un
// répertoire de l'hôte qu'aucune jail ne voit.
package enclavestate

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"regexp"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/atomicfile"
	"github.com/Cloison-OS/cloisonos/internal/cinit/ifsel"
	"github.com/Cloison-OS/cloisonos/internal/naming"
)

// Path est l'emplacement du fichier : root:cloisonapi, 0640.
const Path = "/var/run/cloison/enclaves/state.json"

// Version du format.
const Version = 1

// Noms des Enclaves par défaut, jamais supprimables (ADR-0025).
const (
	System = "system" // ID 0, l'hôte
	Mgmt   = "mgmt"   // ID 1
	Edge   = "edge"   // ID 2
)

// États d'une Enclave.
const (
	Up     = "up"     // jail créée, interfaces en place, pf actif
	Failed = "failed" // création incomplète : Error en donne la cause
)

const (
	maxSize       = 256 << 10
	maxEnclaves   = 64
	maxInterfaces = 256
	maxAddresses  = 64
	maxError      = 512
)

// Champs facultatifs : absents, ils sont inconnus ; présents, Check les contrôle.
var (
	bootID = regexp.MustCompile(`^[0-9a-f]{32}$`)
	source = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,30}$`)
)

// File est le contenu du fichier.
type File struct {
	Version   int       `json:"version"`
	UpdatedAt time.Time `json:"updated_at"`
	// BootID : démarrage du noyau où l'état a été relevé (kern.boot_id, 16 octets en
	// hexadécimal minuscule). Différent de celui du noyau courant : état périmé.
	BootID   string    `json:"boot_id,omitempty"`
	Enclaves []Enclave `json:"enclaves"`
}

// Enclave décrit l'état constaté d'une Enclave.
type Enclave struct {
	ID uint32 `json:"id"`
	// UUID : version 7, forme longue minuscule, stable d'un démarrage à l'autre.
	UUID       string      `json:"uuid,omitempty"`
	Name       string      `json:"name"`
	Status     string      `json:"status"`
	Error      string      `json:"error,omitempty"`
	Interfaces []Interface `json:"interfaces"`
}

// Interface décrit une interface de l'Enclave. EnclaveLink distingue le lien
// inter-Enclave, créé par la plateforme, des interfaces rattachées.
type Interface struct {
	// UUID : comme celui d'une Enclave ; il suit le nom de l'interface.
	UUID        string         `json:"uuid,omitempty"`
	Name        string         `json:"name"`
	MAC         string         `json:"mac,omitempty"`
	Up          bool           `json:"up"`
	EnclaveLink bool           `json:"enclave_link,omitempty"`
	Addresses   []netip.Prefix `json:"addresses"`
	// Selector et Source : ce qui a rattaché l'interface à l'Enclave, repris
	// d'interfaces.json (ifsel.Assignment). Absents du lien.
	Selector *ifsel.Selector `json:"selector,omitempty"`
	Source   string          `json:"source,omitempty"`
}

// Find rend l'Enclave de ce nom.
func (f *File) Find(name string) (Enclave, bool) {
	for _, e := range f.Enclaves {
		if e.Name == name {
			return e, true
		}
	}
	return Enclave{}, false
}

// Check contrôle le contenu.
func (f *File) Check() error {
	if f.Version != Version {
		return fmt.Errorf("version %d inconnue", f.Version)
	}
	if f.UpdatedAt.IsZero() {
		return errors.New("updated_at absent")
	}
	if len(f.Enclaves) > maxEnclaves {
		return errors.New("trop d'Enclaves")
	}
	if f.BootID != "" && !bootID.MatchString(f.BootID) {
		return errors.New("boot_id invalide")
	}
	ids, names, ifs, uuids := map[uint32]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, e := range f.Enclaves {
		if e.UUID != "" && (!ValidUUID(e.UUID) || uuids[e.UUID]) {
			return fmt.Errorf("Enclave %q : UUID invalide ou en double", e.Name)
		}
		uuids[e.UUID] = true
		if e.Name == "" || names[e.Name] || ids[e.ID] {
			return fmt.Errorf("Enclave %d (%q) : nom vide, nom ou identifiant en double", e.ID, e.Name)
		}
		names[e.Name], ids[e.ID] = true, true
		if e.Status != Up && e.Status != Failed {
			return fmt.Errorf("Enclave %q : état %q inconnu", e.Name, e.Status)
		}
		if len(e.Error) > maxError || (e.Status == Failed) != (e.Error != "") {
			return fmt.Errorf("Enclave %q : cause d'échec absente, inattendue ou trop longue", e.Name)
		}
		if len(e.Interfaces) > maxInterfaces {
			return fmt.Errorf("Enclave %q : trop d'interfaces", e.Name)
		}
		for _, i := range e.Interfaces {
			if i.Name == "" || ifs[i.Name] {
				return fmt.Errorf("Enclave %q : interface sans nom ou en double (%q)", e.Name, i.Name)
			}
			ifs[i.Name] = true
			if i.UUID != "" && (!ValidUUID(i.UUID) || uuids[i.UUID]) {
				return fmt.Errorf("interface %q : UUID invalide ou en double", i.Name)
			}
			uuids[i.UUID] = true
			if i.EnclaveLink && (i.Selector != nil || i.Source != "") {
				return fmt.Errorf("interface %q : sélecteur ou origine sur le lien", i.Name)
			}
			if i.Selector != nil {
				if err := i.Selector.Validate(); err != nil {
					return fmt.Errorf("interface %q : %w", i.Name, err)
				}
			}
			if i.Source != "" && !ValidSource(i.Source) {
				return fmt.Errorf("interface %q : origine invalide", i.Name)
			}
			if i.MAC != "" {
				if _, err := net.ParseMAC(i.MAC); err != nil {
					return fmt.Errorf("interface %q : adresse MAC invalide", i.Name)
				}
			}
			if len(i.Addresses) > maxAddresses {
				return fmt.Errorf("interface %q : trop d'adresses", i.Name)
			}
			for _, a := range i.Addresses {
				if !a.IsValid() {
					return fmt.Errorf("interface %q : adresse invalide", i.Name)
				}
			}
		}
	}
	return nil
}

// ValidUUID dit si s est un UUID version 7 (RFC 9562), en forme longue minuscule.
func ValidUUID(s string) bool {
	c, ok := naming.CanonicalUUID(s)
	return ok && c == s && s[14] == '7' && (s[19] == '8' || s[19] == '9' || s[19] == 'a' || s[19] == 'b')
}

// ValidSource dit si s a la forme d'une origine d'attribution (« default »…).
func ValidSource(s string) bool { return source.MatchString(s) }

// Load lit et contrôle le fichier. L'erreur satisfait os.ErrNotExist s'il est absent.
func Load(path string) (*File, error) {
	h, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer h.Close()
	b, err := io.ReadAll(io.LimitReader(h, maxSize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxSize {
		return nil, errors.New("état des Enclaves : fichier trop gros")
	}
	var f File
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("état des Enclaves : %w", err)
	}
	if err := f.Check(); err != nil {
		return nil, fmt.Errorf("état des Enclaves : %w", err)
	}
	return &f, nil
}

// Write contrôle le contenu, puis remplace le fichier d'un seul coup. Le groupe
// est celui du répertoire (règle de FreeBSD) : root:cloisonapi, 0750.
func Write(path string, f *File) error {
	if err := f.Check(); err != nil {
		return fmt.Errorf("état des Enclaves : %w", err)
	}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(path, append(b, '\n'), 0o640)
}
