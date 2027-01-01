// SPDX-License-Identifier: BSD-2-Clause

package enclavestate

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/atomicfile"
	"github.com/Cloison-OS/cloisonos/internal/netclass"
)

// NetworkPath : ce que cloison-enclave publie du filtrage, pour l'API, qui ne peut lire
// ni l'attribution des interfaces ni pf. À côté de l'état, mêmes droits.
const NetworkPath = "/var/run/cloison/enclaves/network.json"

const maxNetwork = 4 << 20

// Network est le contenu de ce fichier. Il vient de l'attribution et de la configuration
// enregistrée, jamais d'une jail.
type Network struct {
	Version   int       `json:"version"`
	UpdatedAt time.Time `json:"updated_at"`
	BootID    string    `json:"boot_id,omitempty"` // comme File.BootID
	// Applied : configuration en vigueur au dernier contrôle, donc la dernière valide si
	// celle de l'API est refusée.
	Applied    netclass.Config    `json:"applied"`
	Interfaces []NetworkInterface `json:"interfaces"`
	// Rules : jeu principal de chaque Enclave en place, dans l'ordre d'évaluation.
	Rules []Rule `json:"rules"`
	// Tunnels : ceux que les Perimeters peuvent citer.
	Tunnels []netclass.Tunnel `json:"tunnels,omitempty"`
	// Perimeters : ce qui est en place, default de chaque Enclave compris.
	Perimeters []Perimeter `json:"perimeters,omitempty"`
}

// États d'un Perimeter.
const (
	PerimeterApplied = "applied"
	PerimeterFailed  = "failed" // rien n'en est en place ; cause dans Detail
)

// Perimeter dit quelle version d'un Perimeter est en place.
type Perimeter struct {
	Enclave uint32 `json:"enclave"`
	ID      uint32 `json:"id"`
	UUID    string `json:"uuid,omitempty"`
	Version int    `json:"version,omitempty"`
	State   string `json:"state"`
	Detail  string `json:"detail,omitempty"`
	// Refused : paquets refusés depuis l'application ; Connections : connexions en cours.
	Refused     uint64 `json:"refused_packets"`
	Connections uint64 `json:"connections"`
}

// Site rend ce que l'adressage en vigueur d'une Enclave offre à ses Perimeters.
func (n *Network) Site(enclave uint32) *netclass.Site {
	s := &netclass.Site{Enclave: enclave}
	for _, t := range n.Tunnels {
		if t.Enclave == enclave {
			s.Tunnels = append(s.Tunnels, t)
		}
	}
	for _, i := range n.Interfaces {
		if i.Enclave != enclave {
			continue
		}
		l := netclass.LAN{UUID: i.UUID, Name: i.Name, FIB: i.FIB}
		if i.Addressing != nil {
			l.Networks = i.Addressing.InForce.Prefixes()
			for _, p := range l.Networks {
				s.Addresses = append(s.Addresses, p.Addr())
			}
		}
		s.LANs = append(s.LANs, l)
		for _, p := range i.Addresses {
			if !slices.Contains(s.Addresses, p.Addr()) {
				s.Addresses = append(s.Addresses, p.Addr())
			}
		}
	}
	return s
}

// NetworkInterface porte les cases que déclare l'attribution d'une interface, et son
// adressage.
type NetworkInterface struct {
	UUID     string          `json:"uuid,omitempty"`
	Name     string          `json:"name"`
	Enclave  uint32          `json:"enclave"`
	Declared netclass.Blocks `json:"declared"`
	// Addresses : adresses constatées, bail compris.
	Addresses []netip.Prefix `json:"addresses,omitempty"`
	// FIB : table de routage que lui donne l'adressage en vigueur ; 0 : celle de l'Enclave.
	FIB int `json:"fib,omitempty"`
	// Addressing : nil si l'outil ne sait pas le modifier (attribution d'une version
	// antérieure).
	Addressing *Addressing `json:"addressing,omitempty"`
}

// États du dernier changement d'adressage traité.
const (
	AddressingApplied     = "applied"     // en vigueur
	AddressingUnconfirmed = "unconfirmed" // en vigueur à l'essai, jusqu'à Deadline
	AddressingReverted    = "reverted"    // rejeté ou annulé (Detail)
)

// Addressing dit quel adressage est en vigueur, et ce qu'est devenu le dernier changement
// demandé.
type Addressing struct {
	InForce netclass.Addressing `json:"in_force"`
	Change  string              `json:"change,omitempty"` // dernier changement traité
	State   string              `json:"state"`
	Detail  string              `json:"detail,omitempty"`
	// AppliedAt et Deadline : essai en cours seulement.
	AppliedAt time.Time `json:"applied_at,omitzero"`
	Deadline  time.Time `json:"deadline,omitzero"`
}

// Rule est une règle pf posée par la plateforme.
type Rule struct {
	Enclave   uint32 `json:"enclave"`
	Section   string `json:"section"`
	Origin    string `json:"origin"`
	Reason    string `json:"reason"`
	Interface string `json:"interface,omitempty"`
	Text      string `json:"text"`
}

// Find rend une interface par son nom.
func (n *Network) Find(name string) (NetworkInterface, bool) {
	for _, i := range n.Interfaces {
		if i.Name == name {
			return i, true
		}
	}
	return NetworkInterface{}, false
}

// LoadNetwork lit et contrôle le fichier. L'erreur satisfait os.ErrNotExist s'il est absent.
func LoadNetwork(path string) (*Network, error) {
	h, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer h.Close()
	b, err := io.ReadAll(io.LimitReader(h, maxNetwork+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxNetwork {
		return nil, errors.New("filtrage publié : fichier trop gros")
	}
	var n Network
	if err := json.Unmarshal(b, &n); err != nil {
		return nil, fmt.Errorf("filtrage publié : %w", err)
	}
	if n.Version != Version {
		return nil, fmt.Errorf("filtrage publié : version %d inconnue", n.Version)
	}
	return &n, nil
}

// WriteNetwork remplace le fichier d'un seul coup ; droits comme Write.
func WriteNetwork(path string, n *Network) error {
	b, err := json.Marshal(n)
	if err != nil {
		return err
	}
	return atomicfile.Write(path, append(b, '\n'), 0o640)
}
