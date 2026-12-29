// SPDX-License-Identifier: BSD-2-Clause

// Package ifsel rattache les interfaces réseau aux Enclaves (ADR-0025 § 3) :
// sélecteurs byOrder, byName, byMAC et byAddress, attribution par défaut,
// refus à la déclaration. Il ne fait que calculer ; il ne configure rien.
package ifsel

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/Cloison-OS/cloisonos/internal/netclass"
)

// Enclaves créées d'office (ADR-0025 § 1).
const (
	System = "system"
	Mgmt   = "mgmt"
	Edge   = "edge"
)

// Sortes de sélecteur.
const (
	ByOrder   = "byOrder"
	ByName    = "byName"
	ByMAC     = "byMAC"
	ByAddress = "byAddress"
)

// MaxOrder borne le rang d'un sélecteur byOrder.
const MaxOrder = 255

// Interface est une interface physique candidate.
type Interface struct {
	Name   string `json:"name"`
	Driver string `json:"driver"`
	Unit   int    `json:"unit"`
	MAC    string `json:"mac"`
}

// Selector désigne exactement une interface. Un seul champ est renseigné, selon Kind.
// En JSON, il s'écrit comme dans le namespace cloison: : un objet à une seule clé,
// {"byOrder": 0}, {"byName": "vtnet1"}, {"byMAC": "52:54:00:12:34:56"} ou
// {"byAddress": "172.16.0.0/12"}.
type Selector struct {
	Kind    string
	Order   int
	Name    string
	MAC     string
	Address string
}

// MarshalJSON écrit le sélecteur sous sa forme à une clé.
func (s Selector) MarshalJSON() ([]byte, error) {
	switch s.Kind {
	case ByOrder:
		return json.Marshal(map[string]int{ByOrder: s.Order})
	case ByName:
		return json.Marshal(map[string]string{ByName: s.Name})
	case ByMAC:
		return json.Marshal(map[string]string{ByMAC: s.MAC})
	case ByAddress:
		return json.Marshal(map[string]string{ByAddress: s.Address})
	}
	if s == (Selector{}) {
		return []byte("null"), nil
	}
	return nil, errors.New("sélecteur invalide")
}

// UnmarshalJSON lit la forme à une clé ; la valeur est contrôlée par Validate.
// null donne un sélecteur vide : une attribution faite par un autre outil que
// cloison-init (console) peut ne pas en porter.
func (s *Selector) UnmarshalJSON(b []byte) error {
	if string(b) == "null" {
		*s = Selector{}
		return nil
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil || len(m) != 1 {
		return errors.New("sélecteur invalide")
	}
	for k, v := range m {
		*s = Selector{Kind: k}
		var err error
		switch k {
		case ByOrder:
			err = json.Unmarshal(v, &s.Order)
		case ByName:
			err = json.Unmarshal(v, &s.Name)
		case ByMAC:
			err = json.Unmarshal(v, &s.MAC)
		case ByAddress:
			err = json.Unmarshal(v, &s.Address)
		default:
			err = errors.New("sélecteur invalide")
		}
		if err != nil {
			return errors.New("sélecteur invalide")
		}
	}
	return s.Validate()
}

// String rend le sélecteur sous la forme « sorte:valeur » (audit).
func (s Selector) String() string {
	switch s.Kind {
	case ByOrder:
		return ByOrder + ":" + strconv.Itoa(s.Order)
	case ByName:
		return ByName + ":" + s.Name
	case ByMAC:
		return ByMAC + ":" + s.MAC
	case ByAddress:
		return ByAddress + ":" + s.Address
	}
	return "invalide"
}

// Validate contrôle la forme du sélecteur, sans regarder les interfaces.
func (s Selector) Validate() error {
	switch s.Kind {
	case ByOrder:
		if s.Order < 0 || s.Order > MaxOrder || s.Name != "" || s.MAC != "" || s.Address != "" {
			return errors.New("selector_order_invalid")
		}
	case ByName:
		if !ValidName(s.Name) || s.Order != 0 || s.MAC != "" || s.Address != "" {
			return errors.New("selector_name_invalid")
		}
	case ByMAC:
		if m, ok := NormalizeMAC(s.MAC); !ok || m != s.MAC || s.Order != 0 || s.Name != "" || s.Address != "" {
			return errors.New("selector_mac_invalid")
		}
	case ByAddress:
		p, err := netip.ParsePrefix(s.Address)
		if err != nil || p.Masked() != p || s.Order != 0 || s.Name != "" || s.MAC != "" {
			return errors.New("selector_address_invalid")
		}
	default:
		return errors.New("selector_kind_invalid")
	}
	return nil
}

// Request demande une interface pour une Enclave.
type Request struct {
	Enclave  string
	Selector Selector
	Blocks   netclass.Blocks
}

// Assignment est une interface rattachée à une Enclave.
type Assignment struct {
	Interface
	Enclave  string   `json:"enclave"`
	Selector Selector `json:"selector"`
	// Source : « default » (aucune déclaration) ou « declared » (namespace cloison:)
	// quand cloison-init écrit l'attribution ; un autre outil y met son propre nom
	// (« console » pour une réattribution depuis la console).
	Source string `json:"source"`
	// Cases block_… de la déclaration (ADR-0037) ; absentes, celles par défaut. La
	// configuration enregistrée par l'API l'emporte.
	netclass.Blocks
}

// Modes d'attribution.
const (
	ModeNone     = "none"     // aucune interface
	ModeSingle   = "single"   // une seule interface : mgmt (ADR-0025 § 2)
	ModeDual     = "dual"     // rang 0 : edge, rang 1 : mgmt
	ModeDeclared = "declared" // déclaration du namespace cloison:
)

// Error est un refus de l'attribution ; Code est stable et sans contenu libre.
type Error struct {
	Code   string
	Detail string
}

func (e *Error) Error() string {
	if e.Detail == "" {
		return e.Code
	}
	return e.Code + " (" + e.Detail + ")"
}

func refuse(code, format string, a ...any) error {
	return &Error{Code: code, Detail: fmt.Sprintf(format, a...)}
}

// ValidName dit si s a la forme d'un nom d'interface FreeBSD (pilote puis numéro d'unité).
func ValidName(s string) bool {
	_, _, ok := splitName(s)
	return ok
}

// splitName sépare le pilote du numéro d'unité : « vtnet1 » donne vtnet et 1.
func splitName(s string) (driver string, unit int, ok bool) {
	if len(s) < 2 || len(s) > 15 {
		return "", 0, false
	}
	i := len(s)
	for i > 0 && s[i-1] >= '0' && s[i-1] <= '9' {
		i--
	}
	if i == 0 || i == len(s) || len(s)-i > 5 {
		return "", 0, false
	}
	for j := 0; j < i; j++ {
		c := s[j]
		switch {
		case c >= 'a' && c <= 'z':
		case j > 0 && (c >= '0' && c <= '9' || c == '_'):
		default:
			return "", 0, false
		}
	}
	unit, err := strconv.Atoi(s[i:])
	if err != nil {
		return "", 0, false
	}
	return s[:i], unit, true
}

// NormalizeMAC rend une adresse MAC Ethernet en minuscules, séparée par des deux-points.
func NormalizeMAC(s string) (string, bool) {
	if len(s) != 17 {
		return "", false
	}
	hw, err := net.ParseMAC(s)
	if err != nil || len(hw) != 6 {
		return "", false
	}
	return hw.String(), true
}

// pseudo liste les pilotes d'interfaces clonées ou virtuelles, jamais candidates.
var pseudo = map[string]bool{
	"lo": true, "bridge": true, "epair": true, "vlan": true, "lagg": true, "tap": true,
	"tun": true, "gif": true, "gre": true, "wg": true, "pflog": true, "pfsync": true,
	"enc": true, "ipfw": true, "vxlan": true, "ovpn": true, "stf": true, "vmnet": true,
	"me": true, "ng": true, "ppp": true, "ipsec": true, "disc": true, "edsc": true,
	"faith": true, "geneve": true, "rtw": true, "wlan": true, "usbus": true,
}

// Candidate construit une interface candidate d'après son nom et son adresse MAC.
// Les interfaces de bouclage, clonées, virtuelles ou sans adresse Ethernet sont écartées.
func Candidate(name string, hw net.HardwareAddr) (Interface, bool) {
	driver, unit, ok := splitName(name)
	if !ok || pseudo[driver] || len(hw) != 6 {
		return Interface{}, false
	}
	zero := true
	for _, b := range hw {
		if b != 0 {
			zero = false
		}
	}
	if zero {
		return Interface{}, false
	}
	return Interface{Name: name, Driver: driver, Unit: unit, MAC: hw.String()}, true
}

// SystemInterfaces énumère les interfaces physiques candidates de l'hôte.
func SystemInterfaces() ([]Interface, error) {
	all, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []Interface
	for _, i := range all {
		if i.Flags&net.FlagLoopback != 0 {
			continue
		}
		if c, ok := Candidate(i.Name, i.HardwareAddr); ok {
			out = append(out, c)
		}
	}
	sortByName(out)
	return out, nil
}

func sortByName(ifs []Interface) {
	sort.Slice(ifs, func(a, b int) bool {
		if ifs[a].Driver != ifs[b].Driver {
			return ifs[a].Driver < ifs[b].Driver
		}
		return ifs[a].Unit < ifs[b].Unit
	})
}

// ordered rend les interfaces dans l'ordre d'énumération du pilote. Si les pilotes
// diffèrent, l'ordre n'est pas fiable d'un fournisseur à l'autre : refus (B15).
func ordered(ifs []Interface) ([]Interface, error) {
	out := append([]Interface(nil), ifs...)
	sortByName(out)
	for _, i := range out[1:] {
		if i.Driver != out[0].Driver {
			return nil, refuse("byorder_mixed_drivers",
				"pilotes %s et %s : utiliser byMAC ou byName", out[0].Driver, i.Driver)
		}
	}
	return out, nil
}

// Default attribue les interfaces sans déclaration (ADR-0025 § 3) : une seule
// interface va à mgmt ; sinon le rang 0 va à edge et le rang 1 à mgmt. Les
// interfaces de rang supérieur restent sans Enclave.
func Default(ifs []Interface) (assigned []Assignment, mode string, err error) {
	switch len(ifs) {
	case 0:
		return nil, ModeNone, nil
	case 1:
		return []Assignment{{Interface: ifs[0], Enclave: Mgmt, Selector: Selector{Kind: ByOrder, Order: 0}, Source: "default"}}, ModeSingle, nil
	}
	o, err := ordered(ifs)
	if err != nil {
		return nil, "", err
	}
	return []Assignment{
		{Interface: o[0], Enclave: Edge, Selector: Selector{Kind: ByOrder, Order: 0}, Source: "default"},
		{Interface: o[1], Enclave: Mgmt, Selector: Selector{Kind: ByOrder, Order: 1}, Source: "default"},
	}, ModeDual, nil
}

// Resolve applique une déclaration. Chaque sélecteur doit désigner exactement une
// interface, et une interface ne va qu'à une Enclave ; sinon tout est refusé.
func Resolve(ifs []Interface, reqs []Request) ([]Assignment, error) {
	var out []Assignment
	taken := make(map[string]string)
	for _, r := range reqs {
		if r.Enclave == System {
			return nil, refuse("system_has_no_interface", "l'Enclave system ne porte aucune interface")
		}
		if err := r.Selector.Validate(); err != nil {
			return nil, &Error{Code: err.Error(), Detail: "Enclave " + r.Enclave}
		}
		var match []Interface
		switch r.Selector.Kind {
		case ByOrder:
			o, err := ordered(ifs)
			if err != nil {
				return nil, err
			}
			if r.Selector.Order < len(o) {
				match = o[r.Selector.Order : r.Selector.Order+1]
			}
		case ByName:
			for _, i := range ifs {
				if i.Name == r.Selector.Name {
					match = append(match, i)
				}
			}
		case ByMAC:
			for _, i := range ifs {
				if strings.EqualFold(i.MAC, r.Selector.MAC) {
					match = append(match, i)
				}
			}
		case ByAddress:
			// Découverte DHCP dans une jail VNET transitoire (B14) : lot suivant.
			return nil, refuse("byaddress_unsupported", "byAddress exige les Enclaves : utiliser byMAC, byName ou byOrder")
		}
		switch {
		case len(match) == 0:
			return nil, refuse("selector_no_match", "%s pour l'Enclave %s", r.Selector, r.Enclave)
		case len(match) > 1:
			return nil, refuse("selector_ambiguous", "%s pour l'Enclave %s", r.Selector, r.Enclave)
		}
		if prev, dup := taken[match[0].Name]; dup {
			return nil, refuse("interface_claimed_twice", "%s demandée par %s et %s", match[0].Name, prev, r.Enclave)
		}
		taken[match[0].Name] = r.Enclave
		out = append(out, Assignment{Interface: match[0], Enclave: r.Enclave, Selector: r.Selector, Source: "declared", Blocks: r.Blocks})
	}
	return out, nil
}
