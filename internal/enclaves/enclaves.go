// SPDX-License-Identifier: BSD-2-Clause

// Package enclaves porte les ressources en lecture seule /enclaves et /interfaces
// de l'API (référentiel des routes, § 8 ; ADR-0025, A46, cloisonos#38), tirées du
// fichier d'état qu'écrit l'outil de création (paquet enclavestate).
//
// Une partie de ce fichier vient des jails (noms et adresses des interfaces, texte
// des échecs) : elle n'est pas fiable. Tout ce qui sort d'ici est contrôlé, au-delà
// du contrôle du contrat : noms désignables dans une URL, identifiants à leur place,
// aucun caractère de contrôle. Un fichier hors de ces règles est refusé en entier :
// rien n'en est rendu, et rien n'y est corrigé en silence.
package enclaves

import (
	"cmp"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/Cloison-OS/cloisonos/internal/cinit/ifsel"
	"github.com/Cloison-OS/cloisonos/internal/enclavestate"
	"github.com/Cloison-OS/cloisonos/internal/naming"
)

// États d'une Enclave rendus par l'API : ceux du contrat, et Unknown quand le
// fichier d'état ne dit rien d'elle.
const (
	Up      = enclavestate.Up
	Failed  = enclavestate.Failed
	Unknown = "unknown"
)

// Defaults : Enclaves créées d'office, jamais supprimables (ADR-0025 § 1) ;
// l'indice est l'identifiant.
var Defaults = []string{enclavestate.System, enclavestate.Mgmt, enclavestate.Edge}

// maxIfName : longueur maximale d'un nom d'interface de FreeBSD (IFNAMSIZ moins le
// NUL final).
const maxIfName = 15

// ErrStale : le fichier d'état a été relevé pendant un autre démarrage du noyau. Il ne
// dit rien de celui-ci : les jails, leurs interfaces et leurs adresses ont disparu.
var ErrStale = errors.New("état des Enclaves : relevé d'un autre démarrage")

// Enclave est une Enclave telle que l'API la rend. UUID : vide si l'état ne le donne pas.
type Enclave struct {
	ID     uint32        `json:"id"`
	UUID   string        `json:"uuid,omitempty"`
	Name   string        `json:"name"`
	Status EnclaveStatus `json:"status"`
}

// EnclaveStatus est l'état constaté d'une Enclave. État inconnu : ni interfaces ni
// date, plutôt qu'une liste vide qui affirmerait qu'elle n'en a pas.
type EnclaveStatus struct {
	State      string    `json:"state"`
	Error      string    `json:"error,omitempty"`
	Interfaces []string  `json:"interfaces,omitzero"`
	ObservedAt time.Time `json:"observed_at,omitzero"`
}

// Interface est une interface réseau telle que l'API la rend.
type Interface struct {
	UUID    string     `json:"uuid,omitempty"`
	Name    string     `json:"name"`
	Enclave EnclaveRef `json:"enclave"`
	// Spec : cases en vigueur ; nil pour un lien, ou si elles ne sont pas connues. L'état
	// des Enclaves ne les donne pas : l'API les ajoute (paquet netapply).
	Spec   *InterfaceSpec  `json:"spec,omitempty"`
	Status InterfaceStatus `json:"status"`
}

// InterfaceSpec porte les cases d'une interface (ADR-0037), défauts compris, et son
// adressage ; IPv4 et IPv6 : nil si l'outil de création ne l'a pas publié.
type InterfaceSpec struct {
	Public     bool `json:"block_public_networks"`
	PublicExt  bool `json:"block_public_networks_extended"`
	Private    bool `json:"block_private_networks"`
	PrivateExt bool `json:"block_private_networks_extended"`
	Bogon      bool `json:"block_bogon_networks"`

	IPv4 *InterfaceIPv4 `json:"ipv4,omitempty"`
	IPv6 *InterfaceIPv6 `json:"ipv6,omitempty"`
}

// InterfaceIPv4 est l'adressage IPv4 d'une interface.
type InterfaceIPv4 struct {
	DHCP      bool     `json:"dhcp"`
	Addresses []string `json:"addresses"`
	Gateway   string   `json:"gateway,omitempty"`
}

// InterfaceIPv6 est l'adressage IPv6 d'une interface.
type InterfaceIPv6 struct {
	Addresses []string `json:"addresses"`
	Gateway   string   `json:"gateway,omitempty"`
}

// AddressingStatus dit où en est le dernier changement d'adressage.
type AddressingStatus struct {
	State    string    `json:"state"`
	Detail   string    `json:"detail,omitempty"`
	Deadline time.Time `json:"deadline,omitzero"`
}

// Application dit où en est l'application d'une configuration (paquet netapply).
type Application struct {
	State  string `json:"state"`
	Detail string `json:"detail,omitempty"`
}

// Warning signale une configuration admise, mais sans doute pas voulue.
type Warning struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

// Avertissements sur les cases (ADR-0037) et l'adressage d'une interface.
const (
	WarnPrivateSources   = "public_address_private_sources"
	WarnPublicAndPrivate = "public_and_private_refused"
	WarnNetworksOverlap  = "networks_overlap"
)

// EnclaveRef désigne l'Enclave qui porte une interface.
type EnclaveRef struct {
	ID   uint32 `json:"id"`
	Name string `json:"name"`
}

// InterfaceStatus est l'état constaté d'une interface. Selector et Source : ce qui l'a
// rattachée à l'Enclave ; absents du lien, et si l'état ne les donne pas.
type InterfaceStatus struct {
	Up          bool      `json:"up"`
	EnclaveLink bool      `json:"enclave_link"`
	MAC         string    `json:"mac,omitempty"`
	Addresses   []string  `json:"addresses"`
	Selector    *Selector `json:"selector,omitempty"`
	Source      string    `json:"source,omitempty"`
	ObservedAt  time.Time `json:"observed_at"`
	// Application et Warnings : comme Interface.Spec.
	Application *Application `json:"application,omitempty"`
	Warnings    []Warning    `json:"warnings,omitempty"`
	// FIB : table de routage ; nil comme Addressing.
	FIB *int `json:"fib,omitempty"`
	// Perimeters : noms de ceux qui l'exposent ; absent s'il n'y en a pas.
	Perimeters []string `json:"perimeters,omitempty"`
	// Addressing : comme Interface.Spec.
	Addressing *AddressingStatus `json:"addressing,omitempty"`
}

// Selector est le sélecteur appliqué : un seul champ, comme dans le namespace cloison:.
type Selector struct {
	ByOrder   *int   `json:"by_order,omitempty"` // 0 est un rang
	ByName    string `json:"by_name,omitempty"`
	ByMAC     string `json:"by_mac,omitempty"`
	ByAddress string `json:"by_address,omitempty"`
}

// State est l'état lu : Enclaves triées par identifiant, interfaces par nom.
type State struct {
	Enclaves   []Enclave
	Interfaces []Interface
}

// Absent rend l'état d'une appliance sans fichier d'état : les Enclaves par défaut,
// dans un état inconnu.
func Absent() *State {
	st := &State{}
	for id := range Defaults {
		st.Enclaves = append(st.Enclaves, unknown(id))
	}
	return st
}

func unknown(id int) Enclave {
	return Enclave{ID: uint32(id), Name: Defaults[id], Status: EnclaveStatus{State: Unknown}}
}

// Read lit et contrôle le fichier d'état. L'erreur satisfait os.ErrNotExist s'il est
// absent, ErrStale s'il vient d'un autre démarrage que boot (kern.boot_id) ; toute autre
// erreur : fichier illisible ou invalide. Un fichier sans identifiant de démarrage, ou un
// boot vide (noyau qui n'en donne pas), ne permet pas de comparer : il est lu tel quel.
func Read(path, boot string) (*State, error) {
	f, err := enclavestate.Load(path)
	if err != nil {
		return nil, err
	}
	st, err := build(f)
	if err == nil && boot != "" && f.BootID != "" && f.BootID != boot {
		return nil, ErrStale
	}
	return st, err
}

func build(f *enclavestate.File) (*State, error) {
	at := f.UpdatedAt.UTC()
	if at.Year() < 1 || at.Year() > 9999 { // hors de RFC 3339 une fois en UTC
		return nil, errors.New("état des Enclaves : date hors bornes")
	}
	st := &State{Enclaves: []Enclave{}, Interfaces: []Interface{}}
	var seen [3]bool
	for _, e := range f.Enclaves {
		if err := naming.CheckName(e.Name); err != nil || e.ID > naming.MaxAnchorID {
			return nil, fmt.Errorf("état des Enclaves : Enclave %d (%q) : nom ou identifiant invalide", e.ID, e.Name)
		}
		// Un nom par défaut et son identifiant vont ensemble, dans les deux sens.
		if id := slices.Index(Defaults, e.Name); id >= 0 || int(e.ID) < len(Defaults) {
			if id != int(e.ID) {
				return nil, fmt.Errorf("état des Enclaves : identifiant %d inattendu pour %q", e.ID, e.Name)
			}
			seen[id] = true
		}
		out := Enclave{ID: e.ID, UUID: e.UUID, Name: e.Name, Status: EnclaveStatus{State: e.Status, Error: printable(e.Error),
			Interfaces: []string{}, ObservedAt: at}}
		for _, i := range e.Interfaces {
			n, err := iface(i)
			if err != nil {
				return nil, fmt.Errorf("état des Enclaves : Enclave %q : %w", e.Name, err)
			}
			n.Enclave, n.Status.ObservedAt = EnclaveRef{ID: e.ID, Name: e.Name}, at
			st.Interfaces = append(st.Interfaces, n)
			out.Status.Interfaces = append(out.Status.Interfaces, n.Name)
		}
		slices.Sort(out.Status.Interfaces)
		st.Enclaves = append(st.Enclaves, out)
	}
	for id, ok := range seen {
		if !ok {
			st.Enclaves = append(st.Enclaves, unknown(id))
		}
	}
	slices.SortFunc(st.Enclaves, func(a, b Enclave) int { return cmp.Compare(a.ID, b.ID) })
	slices.SortFunc(st.Interfaces, func(a, b Interface) int { return cmp.Compare(a.Name, b.Name) })
	return st, nil
}

func iface(i enclavestate.Interface) (Interface, error) {
	out := Interface{UUID: i.UUID, Name: i.Name, Status: InterfaceStatus{Up: i.Up, EnclaveLink: i.EnclaveLink, Addresses: []string{},
		Selector: selector(i.Selector), Source: i.Source}}
	if naming.CheckName(i.Name) != nil || len(i.Name) > maxIfName {
		return out, fmt.Errorf("nom d'interface %q invalide", i.Name)
	}
	if i.MAC != "" {
		hw, err := net.ParseMAC(i.MAC)
		if err != nil || len(hw) != 6 {
			return out, fmt.Errorf("interface %q : adresse MAC invalide", i.Name)
		}
		out.Status.MAC = hw.String()
	}
	for _, a := range i.Addresses {
		out.Status.Addresses = append(out.Status.Addresses, a.String())
	}
	return out, nil
}

// selector rend le sélecteur, déjà contrôlé par le contrat (enclavestate.File.Check).
func selector(s *ifsel.Selector) *Selector {
	if s == nil {
		return nil
	}
	if s.Kind == ifsel.ByOrder {
		return &Selector{ByOrder: &s.Order}
	}
	return &Selector{ByName: s.Name, ByMAC: s.MAC, ByAddress: s.Address}
}

// printable remplace par « ? » ce qui ne s'affiche pas : caractères de contrôle,
// séparateurs de ligne, marques de sens d'écriture.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return '?'
		}
		return r
	}, s)
}

// Condition résume l'état des Enclaves pour la route d'état.
type Condition int

const (
	Unmeasured Condition = iota // aucun fichier : image sans Enclaves
	Healthy                     // Enclaves par défaut toutes en place, aucune en échec
	Stale                       // fichier d'un autre démarrage : aucun constat pour celui-ci
	Doubtful                    // fichier illisible ou invalide, ou Enclave par défaut absente du fichier
	Broken                      // au moins une Enclave en échec
)

// Probe lit path et le résume (boot : comme Read) ; cause : ce qui ne va pas, vide sinon.
func Probe(path, boot string) (c Condition, cause string) {
	if path == "" {
		return Unmeasured, ""
	}
	st, err := Read(path, boot)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return Unmeasured, ""
	case errors.Is(err, ErrStale):
		return Stale, "stale"
	case err != nil:
		return Doubtful, printable(err.Error())
	}
	var failed, missing []string
	for _, e := range st.Enclaves {
		switch e.Status.State {
		case Failed:
			failed = append(failed, e.Name)
		case Unknown:
			missing = append(missing, e.Name)
		}
	}
	switch {
	case failed != nil:
		return Broken, "failed: " + strings.Join(failed, ",")
	case missing != nil:
		return Doubtful, "unknown: " + strings.Join(missing, ",")
	}
	return Healthy, ""
}
