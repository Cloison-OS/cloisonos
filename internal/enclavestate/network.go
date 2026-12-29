// SPDX-License-Identifier: BSD-2-Clause

package enclavestate

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/atomicfile"
	"github.com/Cloison-OS/cloisonos/internal/netclass"
)

// NetworkPath : ce que cloison-enclave publie du filtrage, pour l'API, qui ne peut lire
// ni l'attribution des interfaces ni pf. À côté de l'état, mêmes droits.
const NetworkPath = "/var/run/cloison/enclaves/network.json"

const maxNetwork = 1 << 20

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
}

// NetworkInterface porte les cases que déclare l'attribution d'une interface.
type NetworkInterface struct {
	Name     string          `json:"name"`
	Enclave  uint32          `json:"enclave"`
	Declared netclass.Blocks `json:"declared"`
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
