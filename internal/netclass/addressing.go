// SPDX-License-Identifier: BSD-2-Clause

package netclass

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"

	"github.com/Cloison-OS/cloisonos/internal/mgmtnet"
	"github.com/Cloison-OS/cloisonos/internal/schema"
)

// MaxAddresses borne les adresses statiques d'une interface, par famille.
const MaxAddresses = 16

// Addressing est l'adressage voulu d'une interface. Enregistré par l'API, il l'emporte sur
// celui de l'initialisation. L'API et cloison-enclave font les mêmes contrôles (Check).
type Addressing struct {
	// Change désigne ce changement : tiré par l'API, il ne resert jamais. Vide : adressage
	// de l'initialisation.
	Change string `json:"change,omitempty"`
	// Confirmed : confirmé par la nouvelle adresse (interface d'administration).
	Confirmed bool `json:"confirmed,omitempty"`
	IPv4      IPv4 `json:"ipv4"`
	IPv6      IPv6 `json:"ipv6"`
}

// IPv4 : bail DHCP, adresses statiques, ou les deux. Gateway vide : celle du bail, ou aucune.
type IPv4 struct {
	DHCP      bool     `json:"dhcp"`
	Addresses []string `json:"addresses"`
	Gateway   string   `json:"gateway,omitempty"`
}

// IPv6 : statique seulement (ADR-0025). Gateway de lien local : sans zone.
type IPv6 struct {
	Addresses []string `json:"addresses"`
	Gateway   string   `json:"gateway,omitempty"`
}

var addressItem = &schema.Field{MinLength: 1, MaxLength: 43}

func (Addressing) Schema() schema.Object {
	return schema.Object{Name: "Addressing", Description: "Adressage voulu.", Fields: map[string]schema.Field{
		"change":    {Description: "Désignation du changement.", Pattern: `^[0-9a-f]{32}$`},
		"confirmed": {Description: "Changement confirmé."},
		"ipv4":      {Description: "IPv4."},
		"ipv6":      {Description: "IPv6."},
	}}
}

func (IPv4) Schema() schema.Object {
	return schema.Object{Name: "AddressingIPv4", Description: "Adressage IPv4.", Fields: map[string]schema.Field{
		"dhcp":      {Description: "Bail DHCP."},
		"addresses": {Description: "Adresses statiques.", MaxItems: MaxAddresses, Items: addressItem},
		"gateway":   {Description: "Passerelle.", MaxLength: 45},
	}}
}

func (IPv6) Schema() schema.Object {
	return schema.Object{Name: "AddressingIPv6", Description: "Adressage IPv6.", Fields: map[string]schema.Field{
		"addresses": {Description: "Adresses statiques.", MaxItems: MaxAddresses, Items: addressItem},
		"gateway":   {Description: "Passerelle.", MaxLength: 45},
	}}
}

// AddressingRefusal est un refus : Pointer désigne le champ, depuis l'adressage.
type AddressingRefusal struct{ Pointer, Detail string }

func (r *AddressingRefusal) Error() string { return r.Pointer + " : " + r.Detail }

// OwnFIB dit si une interface a sa propre table de routage (ADR-0005, A54) : adressée, hors de
// mgmt et de system, sans passerelle. Un bail peut en donner une, et son réseau n'est pas connu
// d'avance : une interface en DHCP reste dans la table de l'Enclave.
func (a Addressing) OwnFIB(enclave uint32) bool {
	return enclave > mgmtID && !a.IPv4.DHCP && a.IPv4.Gateway == "" && a.IPv6.Gateway == "" &&
		len(a.IPv4.Addresses)+len(a.IPv6.Addresses) > 0
}

// Scope rend la portée d'une interface ainsi adressée.
func (a Addressing) Scope(enclave uint32, name string) Scope {
	if !a.OwnFIB(enclave) {
		name = ""
	}
	return Scope{Enclave: enclave, LAN: name}
}

// Scope est la portée d'un contrôle entre interfaces : une table de routage. Seules les
// fonctions de Scope décident de ce qui est admis entre deux portées.
type Scope struct {
	Enclave uint32
	LAN     string // interface qui a sa propre table ; vide : table de l'Enclave
}

// separate dit si deux interfaces d'une même Enclave ont chacune leur table.
func (s Scope) separate(o Scope) bool {
	return s.Enclave == o.Enclave && s.LAN != "" && o.LAN != "" && s.LAN != o.LAN
}

// overlapRefused dit si deux interfaces ne peuvent pas porter des réseaux qui se recouvrent.
// Entre deux Enclaves, c'est admis avec un avertissement (piles réseau séparées ;
// une appliance peut avoir ses deux cartes sur le même réseau).
func (s Scope) overlapRefused(o Scope) bool { return s.Enclave == o.Enclave && !s.separate(o) }

// sameAddressRefused dit si deux interfaces ne peuvent pas porter la même adresse : jamais
// dans une même appliance, sauf si chacune a sa table dans la même Enclave.
func (s Scope) sameAddressRefused(o Scope) bool { return !s.separate(o) }

// gatewayShared dit si deux interfaces se partagent une passerelle par famille.
func (s Scope) gatewayShared(o Scope) bool { return s.Enclave == o.Enclave }

// Neighbor est une autre interface de l'appliance, telle qu'un contrôle la voit.
type Neighbor struct {
	Name      string
	Scope     Scope
	Addresses []netip.Prefix // statiques et constatées, bail compris
	Gateway4  bool           // passerelle statique
	Gateway6  bool
}

// mgmtID : Enclave d'administration.
const mgmtID = 1

// LinkNetworks : réseaux du lien entre mgmt et edge, présents dans les deux Enclaves.
func LinkNetworks() []netip.Prefix {
	return []netip.Prefix{netip.MustParsePrefix("192.0.0.0/29"), netip.MustParsePrefix("fd6b:3e91:c4d7::/126")}
}

// probe : destination de la sonde des tunnels (tunnelrules.DefaultProbe) ; la porter, ou
// avoir son réseau sur une interface, la détournerait.
var probe = netip.MustParseAddr("203.0.113.254")

// Equal compare deux adressages, sans leur désignation ni leur confirmation.
func (a Addressing) Equal(b Addressing) bool {
	return a.IPv4.DHCP == b.IPv4.DHCP && a.IPv4.Gateway == b.IPv4.Gateway && a.IPv6.Gateway == b.IPv6.Gateway &&
		slices.Equal(a.IPv4.Addresses, b.IPv4.Addresses) && slices.Equal(a.IPv6.Addresses, b.IPv6.Addresses)
}

// Prefixes rend les adresses statiques lisibles, IPv4 d'abord.
func (a Addressing) Prefixes() []netip.Prefix {
	out := []netip.Prefix{}
	for _, s := range slices.Concat(a.IPv4.Addresses, a.IPv6.Addresses) {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p)
		}
	}
	return out
}

func (a Addressing) clone() Addressing {
	a.IPv4.Addresses = append([]string{}, a.IPv4.Addresses...)
	a.IPv6.Addresses = append([]string{}, a.IPv6.Addresses...)
	return a
}

// Valid contrôle l'adressage pour lui-même : forme, plages interdites, passerelles.
func (a Addressing) Valid() error {
	for _, f := range []struct {
		name  string
		v6    bool
		addrs []string
		gw    string
	}{{"/ipv4", false, a.IPv4.Addresses, a.IPv4.Gateway}, {"/ipv6", true, a.IPv6.Addresses, a.IPv6.Gateway}} {
		if len(f.addrs) > MaxAddresses {
			return &AddressingRefusal{f.name + "/addresses", "trop d'adresses"}
		}
		var nets []netip.Prefix
		for n, s := range f.addrs {
			p, err := netip.ParsePrefix(s)
			why := ""
			if err != nil || p.String() != s || p.Addr().Is6() != f.v6 {
				why = "adresse et longueur de préfixe attendues, en notation CIDR canonique"
			} else {
				why = forbidden(p)
			}
			if why == "" && slices.ContainsFunc(nets, func(o netip.Prefix) bool { return o.Addr() == p.Addr() }) {
				why = "adresse donnée deux fois"
			}
			if why != "" {
				return &AddressingRefusal{f.name + "/addresses/" + strconv.Itoa(n), why}
			}
			nets = append(nets, p)
		}
		if f.gw == "" {
			continue
		}
		g, err := netip.ParseAddr(f.gw)
		why := ""
		switch {
		case err != nil || g.String() != f.gw || g.Is6() != f.v6 || g.Is4In6() || g.Zone() != "":
			why = "adresse canonique attendue, sans zone"
		case f.v6 && g.IsLinkLocalUnicast():
			if len(nets) == 0 {
				why = "aucune adresse IPv6 sur l'interface"
			}
		case !slices.ContainsFunc(nets, func(p netip.Prefix) bool { return p.Contains(g) }):
			why = "hors des réseaux statiques de l'interface"
		case slices.ContainsFunc(nets, func(p netip.Prefix) bool { return p.Addr() == g }):
			why = "adresse de l'interface elle-même"
		}
		if why != "" {
			return &AddressingRefusal{f.name + "/gateway", why}
		}
	}
	return nil
}

var reserved4 = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("240.0.0.0/4")}

// forbidden dit pourquoi une adresse ne peut pas être portée ; vide si elle le peut.
func forbidden(p netip.Prefix) string {
	a := p.Addr()
	host := a.BitLen() - p.Bits()
	switch {
	case a.Is4In6():
		return "adresse IPv4 dans une adresse IPv6"
	case a.IsLoopback(), a.IsUnspecified(), slices.ContainsFunc(reserved4, func(r netip.Prefix) bool { return r.Contains(a) }):
		return "adresse réservée"
	case a.IsMulticast():
		return "adresse multicast"
	case a.IsLinkLocalUnicast():
		return "adresse de lien local"
	case p.Bits() < 8:
		return "réseau trop grand"
	case p.Contains(probe):
		return "réseau qui contient l'adresse de sonde de la plateforme"
	case slices.ContainsFunc(LinkNetworks(), p.Overlaps):
		return "réseau du lien entre Enclaves"
	case host > 1 && a == p.Masked().Addr():
		return "adresse du réseau, pas d'une machine"
	case a.Is4() && host > 1 && a == last4(p):
		return "adresse de diffusion"
	}
	return ""
}

func last4(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	for i := p.Bits(); i < 32; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	return netip.AddrFrom4(b)
}

// Check ajoute à Valid ce qui dépend de l'appliance : l'Enclave de l'interface name et les
// autres interfaces.
func (a Addressing) Check(enclave uint32, name string, others []Neighbor) error {
	if err := a.Valid(); err != nil {
		return err
	}
	scope := a.Scope(enclave, name)
	if scope.Enclave == mgmtID && !a.IPv4.DHCP && len(a.IPv4.Addresses)+len(a.IPv6.Addresses) == 0 {
		return &AddressingRefusal{"/ipv4", "interface d'administration sans aucune adresse"}
	}
	for n, p := range a.Prefixes() {
		at := "/ipv4/addresses/" + strconv.Itoa(n)
		if p.Addr().Is6() {
			at = "/ipv6/addresses/" + strconv.Itoa(n-len(a.IPv4.Addresses))
		}
		if scope.Enclave == mgmtID && !mgmtnet.Allowed(p.Addr()) {
			return &AddressingRefusal{at, "hors des plages d'administration"}
		}
		for _, o := range others {
			for _, q := range o.Addresses {
				switch {
				case q.Addr().IsLinkLocalUnicast():
				case scope.sameAddressRefused(o.Scope) && q.Addr() == p.Addr():
					return &AddressingRefusal{at, "adresse déjà portée par " + o.Name}
				case scope.overlapRefused(o.Scope) && q.Overlaps(p):
					return &AddressingRefusal{at, "réseau qui recouvre celui de " + o.Name}
				}
			}
		}
	}
	for _, o := range others {
		if !scope.gatewayShared(o.Scope) {
			continue
		}
		if a.IPv4.Gateway != "" && o.Gateway4 {
			return &AddressingRefusal{"/ipv4/gateway", "l'Enclave a déjà une passerelle IPv4, sur " + o.Name}
		}
		if a.IPv6.Gateway != "" && o.Gateway6 {
			return &AddressingRefusal{"/ipv6/gateway", "l'Enclave a déjà une passerelle IPv6, sur " + o.Name}
		}
	}
	return nil
}

// Overlapping rend les interfaces d'une autre Enclave dont un réseau recouvre l'un des siens.
func Overlapping(self Neighbor, others []Neighbor) []string {
	var out []string
	for _, o := range others {
		if self.Scope.Enclave != o.Scope.Enclave && slices.ContainsFunc(self.Addresses, func(p netip.Prefix) bool {
			return !p.Addr().IsLinkLocalUnicast() && slices.ContainsFunc(o.Addresses, p.Overlaps)
		}) {
			out = append(out, o.Name)
		}
	}
	return out
}

// SetAddressing enregistre l'adressage voulu d'une interface.
func (c *Config) SetAddressing(name string, a Addressing) {
	a = a.clone()
	i := slices.IndexFunc(c.Interfaces, func(i InterfaceConfig) bool { return i.Name == name })
	if i < 0 {
		c.Interfaces = append(c.Interfaces, InterfaceConfig{Name: name, Addressing: &a})
		return
	}
	c.Interfaces[i].Addressing = &a
}

// Addressing rend l'adressage enregistré d'une interface ; faux s'il n'y en a pas.
func (p *Policy) Addressing(name string) (Addressing, bool) {
	for _, i := range p.config.Interfaces {
		if i.Name == name && i.Addressing != nil {
			return i.Addressing.clone(), true
		}
	}
	return Addressing{}, false
}

func (i InterfaceConfig) checkAddressing() error {
	if i.Addressing == nil {
		return nil
	}
	if i.Addressing.Change == "" {
		return fmt.Errorf("interface %.15q : changement sans désignation", i.Name)
	}
	if err := i.Addressing.Valid(); err != nil {
		return fmt.Errorf("interface %.15q : %w", i.Name, err)
	}
	return nil
}
