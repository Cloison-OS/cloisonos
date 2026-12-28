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
	"time"

	"github.com/Cloison-OS/cloisonos/internal/atomicfile"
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

// File est le contenu du fichier.
type File struct {
	Version   int       `json:"version"`
	UpdatedAt time.Time `json:"updated_at"`
	Enclaves  []Enclave `json:"enclaves"`
}

// Enclave décrit l'état constaté d'une Enclave.
type Enclave struct {
	ID         uint32      `json:"id"`
	Name       string      `json:"name"`
	Status     string      `json:"status"`
	Error      string      `json:"error,omitempty"`
	Interfaces []Interface `json:"interfaces"`
}

// Interface décrit une interface de l'Enclave. Link distingue le lien
// inter-Enclave, créé par la plateforme, des interfaces rattachées.
type Interface struct {
	Name      string         `json:"name"`
	MAC       string         `json:"mac,omitempty"`
	Up        bool           `json:"up"`
	Link      bool           `json:"link,omitempty"`
	Addresses []netip.Prefix `json:"addresses"`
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
	ids, names, ifs := map[uint32]bool{}, map[string]bool{}, map[string]bool{}
	for _, e := range f.Enclaves {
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
