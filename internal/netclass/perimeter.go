// SPDX-License-Identifier: BSD-2-Clause

package netclass

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/Cloison-OS/cloisonos/internal/naming"
	"github.com/Cloison-OS/cloisonos/internal/schema"
)

// Perimeters (ADR-0005, révision du 2026-12-31). Un Perimeter est une population : d'où elle
// vient (Bindings), ce qu'elle peut joindre (Exposures), par quels services (Policies). L'API
// enregistre ; cloison-enclave refait tous les contrôles (Site.Check) et applique.

// Bornes d'un Perimeter.
const (
	MaxPerimeters     = 32   // par Enclave
	MaxPerimeterRules = 2000 // règles pf d'un Perimeter
	MaxBindings       = 8
	MaxRemotes        = 32 // par binding
	MaxExposures      = 32
	MaxPolicies       = 16
	MaxServices       = 16 // par règle
	MaxPorts          = 16 // par service
	MaxDescription    = 255
)

// DefaultPerimeter : nom du Perimeter 0 de toute Enclave, en lecture seule et vide.
const DefaultPerimeter = "default"

// Extrémités d'une règle, protocoles et mode d'un binding.
const (
	EndRemote    = "remote"
	EndExposures = "exposures"
	ProtoTCP     = "tcp"
	ProtoUDP     = "udp"
	ProtoICMP    = "icmp" // demande d'écho, IPv4 et IPv6
	ProtoAny     = "any"
	ModeShared   = "shared"
)

// Perimeter est un Perimeter enregistré. Tunnels et interfaces y sont désignés par leur UUID :
// un renommage n'y change rien.
type Perimeter struct {
	Enclave     uint32     `json:"enclave"`
	ID          uint32     `json:"id"`
	UUID        string     `json:"uuid"`
	Name        string     `json:"name"`
	Description string     `json:"description,omitempty"`
	Bindings    []Binding  `json:"bindings"`
	Exposures   []Exposure `json:"exposures"`
	Policies    []Allow    `json:"policies"`
	Version     int        `json:"version"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

// Binding est une source : un tunnel, et les réseaux distants admis par lui seul.
type Binding struct {
	Tunnel string `json:"tunnel"`
	Mode   string `json:"mode,omitempty"`
	// RemotePrefixes : absent pour un tunnel nomade, dont le pool en tient lieu.
	RemotePrefixes []string `json:"remote_prefixes,omitempty"`
}

// Exposure est un réseau local joignable. Binat : son identité vue par le pair, un pour un ;
// vide : Local.
type Exposure struct {
	Interface string `json:"interface"`
	Local     string `json:"local"`
	Binat     string `json:"binat,omitempty"`
}

// Allow autorise des services d'une extrémité vers l'autre. Rien d'autre ne passe.
type Allow struct {
	From     string    `json:"from"`
	To       string    `json:"to"`
	Services []Service `json:"services"`
}

// Service : Ports vides, tous.
type Service struct {
	Protocol string   `json:"protocol"`
	Ports    []string `json:"ports,omitempty"`
}

// Champs communs à l'enregistrement et aux corps de l'API.
var (
	PerimeterSpecFields = map[string]schema.Field{
		"description": {Description: "Description.", MaxLength: MaxDescription},
		"bindings":    {Description: "Sources de la population, 1 à 8 : un tunnel chacune.", MaxItems: MaxBindings},
		"exposures":   {Description: "Ce que la population peut joindre, 1 à 32.", MaxItems: MaxExposures},
		"policies":    {Description: "Services autorisés, seuls à passer ; vide : rien ne passe.", MaxItems: MaxPolicies},
	}
	BindingFields = map[string]schema.Field{
		"tunnel": {Description: "Tunnel de l'Enclave.", MinLength: 1, MaxLength: 36},
		"mode":   {Description: "shared : le tunnel peut servir d'autres Perimeters.", Enum: []string{ModeShared}},
		"remote_prefixes": {Description: "Réseaux distants admis par ce tunnel seul, 1 à 32 ; absent pour un tunnel nomade.", MaxItems: MaxRemotes,
			Items: &schema.Field{Description: "Réseau, en notation CIDR canonique.", MinLength: 1, MaxLength: 43}},
	}
	ExposureFields = map[string]schema.Field{
		"interface": {Description: "Interface locale qui a sa table de routage.", MinLength: 1, MaxLength: 36},
		"local":     {Description: "Réseau, en notation CIDR canonique, dans ceux de l'interface.", MinLength: 1, MaxLength: 43},
		"binat":     {Description: "Identité vue par le pair, de même taille ; absente : local.", MaxLength: 43},
	}
	AllowFields = map[string]schema.Field{
		"from":     {Description: "Extrémité qui ouvre la connexion ; remote : toutes les sources.", Enum: []string{EndRemote, EndExposures}},
		"to":       {Description: "L'autre extrémité.", Enum: []string{EndRemote, EndExposures}},
		"services": {Description: "Services, 1 à 16.", MaxItems: MaxServices},
	}
	ServiceFields = map[string]schema.Field{
		"protocol": {Description: "icmp : demande d'écho, IPv4 et IPv6.", Enum: []string{ProtoTCP, ProtoUDP, ProtoICMP, ProtoAny}},
		"ports": {Description: "Ports ou plages, pour tcp et udp seulement ; absent : tous.", MaxItems: MaxPorts,
			Items: &schema.Field{Description: "Port, ou premier et dernier.", Pattern: `^[0-9]{1,5}(-[0-9]{1,5})?$`, MaxLength: 11}},
	}
)

func (Perimeter) Schema() schema.Object {
	f := map[string]schema.Field{
		"enclave": {Description: "Enclave.", Min: schema.Int(0), Max: schema.Int(int64(naming.MaxAnchorID))},
		"id":      {Description: "Identifiant.", Min: schema.Int(1), Max: schema.Int(int64(naming.MaxAnchorID))},
		"uuid":    {Description: "UUID.", Pattern: schema.UUIDPattern, MaxLength: 36}, "name": {Description: "Nom.", MaxLength: naming.MaxNameLen},
		"version": {Description: "Version.", Min: schema.Int(1)}, "created_at": {Description: "Création."}, "updated_at": {Description: "Dernière modification."},
	}
	for name, fl := range PerimeterSpecFields {
		f[name] = fl
	}
	return schema.Object{Name: "Perimeter", Description: "Perimeter enregistré.", Fields: f}
}

func (Binding) Schema() schema.Object {
	return schema.Object{Name: "Binding", Description: "Source.", Fields: BindingFields}
}

func (Exposure) Schema() schema.Object {
	return schema.Object{Name: "Exposure", Description: "Réseau exposé.", Fields: ExposureFields}
}

func (Allow) Schema() schema.Object {
	return schema.Object{Name: "Allow", Description: "Autorisation.", Fields: AllowFields}
}

func (Service) Schema() schema.Object {
	return schema.Object{Name: "Service", Description: "Service.", Fields: ServiceFields}
}

// Tunnel est ce que les Perimeters demandent d'un tunnel. Le lot des tunnels les fournit à
// cloison-enclave (Tool.Tunnels), qui les publie pour l'API.
type Tunnel struct {
	Enclave   uint32 `json:"enclave"`
	ID        uint32 `json:"id"`
	UUID      string `json:"uuid"`
	Name      string `json:"name"`
	Interface string `json:"interface,omitempty"` // if_ipsec ; vide pour un tunnel nomade
	// Pool : adresses des postes d'un tunnel nomade ; vide pour un tunnel de sites.
	Pool []netip.Prefix `json:"pool,omitempty"`
}

// LAN est une interface d'une Enclave, vue des Perimeters.
type LAN struct {
	UUID, Name string
	FIB        int            // 0 : table de l'Enclave, donc pas d'exposure
	Networks   []netip.Prefix // adresses statiques
}

// Site est ce qu'une Enclave offre à ses Perimeters.
type Site struct {
	Enclave uint32
	Tunnels []Tunnel // ceux de l'Enclave
	LANs    []LAN
	// Addresses : toutes les adresses de l'Enclave, bail compris.
	Addresses []netip.Addr
}

func find[T any](list []T, match func(T) bool) *T {
	if i := slices.IndexFunc(list, match); i >= 0 {
		return &list[i]
	}
	return nil
}

// Tunnel rend un tunnel par son UUID ; nil s'il est inconnu.
func (s *Site) Tunnel(uuid string) *Tunnel {
	return find(s.Tunnels, func(t Tunnel) bool { return uuid != "" && t.UUID == uuid })
}

// LAN rend une interface par son UUID ; nil si elle est inconnue.
func (s *Site) LAN(uuid string) *LAN {
	return find(s.LANs, func(l LAN) bool { return uuid != "" && l.UUID == uuid })
}

// Natures d'un refus : le corps est fautif à lui seul, il se heurte à un autre objet, ou il
// dépasse un plafond.
type RefusalKind int

const (
	RefusedField RefusalKind = iota
	RefusedConflict
	RefusedLimit
)

// PerimeterRefusal est un refus : Pointer désigne le champ, depuis spec.
type PerimeterRefusal struct {
	Kind            RefusalKind
	Pointer, Detail string
}

func (r *PerimeterRefusal) Error() string { return r.Pointer + " : " + r.Detail }

func reject(kind RefusalKind, pointer, format string, a ...any) error {
	return &PerimeterRefusal{kind, pointer, fmt.Sprintf(format, a...)}
}

var reservedNetworks = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/3"), netip.MustParsePrefix("::/8"), netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("ff00::/8")}

// network lit un réseau ; why : raison du refus.
func network(s string) (p netip.Prefix, why string) {
	p, err := netip.ParsePrefix(s)
	switch {
	case err != nil || p.String() != s || p != p.Masked():
		return p, "réseau attendu, en notation CIDR canonique"
	case p.Bits() == 0:
		return p, "toutes les adresses"
	case slices.ContainsFunc(reservedNetworks, p.Overlaps):
		return p, "plage réservée"
	case p.Contains(probe):
		return p, "réseau qui contient l'adresse de sonde de la plateforme"
	case slices.ContainsFunc(LinkNetworks(), p.Overlaps):
		return p, "réseau du lien entre Enclaves"
	}
	return p, ""
}

// identity rend ce que le pair voit d'une exposure valide.
func (e Exposure) identity() netip.Prefix {
	if e.Binat != "" {
		return netip.MustParsePrefix(e.Binat)
	}
	return netip.MustParsePrefix(e.Local)
}

// remotes rend les réseaux d'un binding valide : les siens, ou le pool du tunnel nomade.
func (b Binding) remotes(s *Site) []netip.Prefix {
	if len(b.RemotePrefixes) == 0 {
		if t := s.Tunnel(b.Tunnel); t != nil {
			return t.Pool
		}
	}
	var out []netip.Prefix
	for _, r := range b.RemotePrefixes {
		out = append(out, netip.MustParsePrefix(r))
	}
	return out
}

func count(pointer string, n, low, high int) error {
	if n < low || n > high {
		return reject(RefusedField, pointer, "%d à %d éléments attendus", low, high)
	}
	return nil
}

// list contrôle une liste facultative : absente, ou non vide. Une liste vide de ports se lirait
// « aucun » et voudrait dire « tous ».
func list(pointer string, v []string, high int) error {
	if v == nil {
		return nil
	}
	return count(pointer, len(v), 1, high)
}

// Valid contrôle ce qui ne dépend que du Perimeter lui-même.
func (p *Perimeter) Valid() error {
	if err := count("/bindings", len(p.Bindings), 1, MaxBindings); err != nil {
		return err
	}
	if len(p.Description) > MaxDescription || strings.ContainsFunc(p.Description, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return reject(RefusedField, "/description", "%d octets au plus, sans caractère de contrôle", MaxDescription)
	}
	var seen []netip.Prefix
	for n, b := range p.Bindings {
		at := "/bindings/" + strconv.Itoa(n)
		if slices.ContainsFunc(p.Bindings[:n], func(o Binding) bool { return o.Tunnel == b.Tunnel }) {
			return reject(RefusedField, at+"/tunnel", "tunnel donné deux fois")
		}
		if b.Mode != "" && b.Mode != ModeShared {
			return reject(RefusedField, at+"/mode", "mode inconnu")
		}
		if err := list(at+"/remote_prefixes", b.RemotePrefixes, MaxRemotes); err != nil {
			return err
		}
		for i, s := range b.RemotePrefixes {
			at := at + "/remote_prefixes/" + strconv.Itoa(i)
			r, why := network(s)
			if why != "" {
				return reject(RefusedField, at, "%s", why)
			}
			if slices.ContainsFunc(seen, r.Overlaps) {
				return reject(RefusedField, at, "recouvre un autre réseau distant du Perimeter")
			}
			seen = append(seen, r)
		}
	}
	if err := count("/exposures", len(p.Exposures), 1, MaxExposures); err != nil {
		return err
	}
	for n, e := range p.Exposures {
		at := "/exposures/" + strconv.Itoa(n)
		local, why := network(e.Local)
		if why != "" {
			return reject(RefusedField, at+"/local", "%s", why)
		}
		field := "/local"
		if e.Binat != "" {
			field = "/binat"
			id, why := network(e.Binat)
			if why == "" && (id.Bits() != local.Bits() || id.Addr().Is4() != local.Addr().Is4()) {
				why = "même famille et même taille que local attendues"
			}
			if why != "" {
				return reject(RefusedField, at+"/binat", "%s", why)
			}
		}
		for _, o := range p.Exposures[:n] {
			if o.Interface == e.Interface && netip.MustParsePrefix(o.Local).Overlaps(local) {
				return reject(RefusedField, at+"/local", "recouvre une autre exposure de la même interface")
			}
			if o.identity().Overlaps(e.identity()) {
				return reject(RefusedField, at+field, "recouvre l'identité d'une autre exposure")
			}
		}
	}
	if err := count("/policies", len(p.Policies), 0, MaxPolicies); err != nil {
		return err
	}
	for n, a := range p.Policies {
		at := "/policies/" + strconv.Itoa(n)
		ends := []string{EndRemote, EndExposures}
		if !slices.Contains(ends, a.From) {
			return reject(RefusedField, at+"/from", "remote ou exposures attendu")
		}
		if !slices.Contains(ends, a.To) || a.From == a.To {
			return reject(RefusedField, at+"/to", "l'autre extrémité que from attendue")
		}
		if err := count(at+"/services", len(a.Services), 1, MaxServices); err != nil {
			return err
		}
		for i, s := range a.Services {
			if err := s.valid(at + "/services/" + strconv.Itoa(i)); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s Service) valid(at string) error {
	switch s.Protocol {
	case ProtoTCP, ProtoUDP:
	case ProtoICMP, ProtoAny:
		if len(s.Ports) > 0 {
			return reject(RefusedField, at+"/ports", "pour tcp et udp seulement")
		}
	default:
		return reject(RefusedField, at+"/protocol", "protocole inconnu")
	}
	if err := list(at+"/ports", s.Ports, MaxPorts); err != nil {
		return err
	}
	for n, p := range s.Ports {
		lo, hi, ranged := strings.Cut(p, "-")
		a, b := portNumber(lo), portNumber(lo)
		if ranged {
			b = portNumber(hi)
		}
		if a == 0 || b == 0 || a > b || (ranged && a == b) {
			return reject(RefusedField, at+"/ports/"+strconv.Itoa(n), "port de 1 à 65535, ou plage croissante, attendu")
		}
	}
	return nil
}

// portNumber rend 0 pour un port invalide.
func portNumber(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != s {
		return 0
	}
	return n
}

// Check contrôle un Perimeter en entier : lui-même, les objets qu'il cite et les autres
// Perimeters de l'Enclave. others peut le contenir.
func (s *Site) Check(p *Perimeter, others []Perimeter) error {
	if err := p.Valid(); err != nil {
		return err
	}
	others = slices.DeleteFunc(slices.Clone(others), func(o Perimeter) bool { return o.ID == p.ID || o.Enclave != p.Enclave })
	for n, b := range p.Bindings {
		at := "/bindings/" + strconv.Itoa(n)
		t := s.Tunnel(b.Tunnel)
		switch {
		case t == nil:
			return reject(RefusedField, at+"/tunnel", "tunnel inconnu dans l'Enclave")
		case len(t.Pool) == 0 && len(b.RemotePrefixes) == 0:
			return reject(RefusedField, at+"/remote_prefixes", "obligatoire pour un tunnel de sites")
		case len(t.Pool) > 0 && len(b.RemotePrefixes) > 0:
			return reject(RefusedField, at+"/remote_prefixes", "refusé pour un tunnel nomade : son pool en tient lieu")
		case len(t.Pool) > 0 && len(p.Bindings) > 1:
			return reject(RefusedField, at+"/tunnel", "un tunnel nomade est le seul binding de son Perimeter")
		}
		for _, o := range others {
			if len(t.Pool) > 0 && slices.ContainsFunc(o.Bindings, func(c Binding) bool { return c.Tunnel == b.Tunnel }) {
				return reject(RefusedConflict, at+"/tunnel", "tunnel nomade déjà cité par le Perimeter %s", o.Name)
			}
		}
	}
	for n, e := range p.Exposures {
		at := "/exposures/" + strconv.Itoa(n)
		lan, local := s.LAN(e.Interface), netip.MustParsePrefix(e.Local)
		switch {
		case lan == nil:
			return reject(RefusedField, at+"/interface", "interface inconnue dans l'Enclave")
		case lan.FIB == 0:
			return reject(RefusedConflict, at+"/interface", "interface sans table de routage à elle : adresse statique attendue, sans passerelle ni DHCP")
		case !slices.ContainsFunc(lan.Networks, func(q netip.Prefix) bool { return within(local, q.Masked()) }):
			return reject(RefusedConflict, at+"/local", "hors des réseaux de l'interface %s", lan.Name)
		}
	}
	if err := s.conflicts(p, others); err != nil {
		return err
	}
	if n := len(s.Rules(p)); n > MaxPerimeterRules {
		return reject(RefusedLimit, "", "%d règles générées, %d au plus par Perimeter", n, MaxPerimeterRules)
	}
	return nil
}

func within(p, q netip.Prefix) bool { return p.Bits() >= q.Bits() && q.Contains(p.Addr()) }

// conflicts compare les réseaux distants de p à tout ce qui partage leur chemin.
func (s *Site) conflicts(p *Perimeter, others []Perimeter) error {
	shares := func(a, b *Perimeter) bool {
		return slices.ContainsFunc(a.Exposures, func(e Exposure) bool {
			return slices.ContainsFunc(b.Exposures, func(o Exposure) bool { return o.Interface == e.Interface })
		})
	}
	// Réseaux et identités des interfaces de a, vus d'un réseau distant qui y mène.
	overlapsLAN := func(r netip.Prefix, a, b *Perimeter) bool {
		return slices.ContainsFunc(a.Exposures, func(e Exposure) bool {
			if slices.ContainsFunc(s.LAN(e.Interface).Networks, r.Overlaps) {
				return true
			}
			return slices.ContainsFunc(b.Exposures, func(o Exposure) bool { return o.Interface == e.Interface && o.identity().Overlaps(r) })
		})
	}
	for n, b := range p.Bindings {
		for i, r := range b.remotes(s) {
			at := "/bindings/" + strconv.Itoa(n)
			if len(b.RemotePrefixes) > 0 {
				at += "/remote_prefixes/" + strconv.Itoa(i)
			}
			if overlapsLAN(r, p, p) {
				return reject(RefusedConflict, at, "recouvre un réseau local ou une identité de la même interface")
			}
			for k := range others {
				o := &others[k]
				if overlapsLAN(r, p, o) {
					return reject(RefusedConflict, at, "recouvre une identité du Perimeter %s, sur la même interface", o.Name)
				}
				for _, c := range o.Bindings {
					if !slices.ContainsFunc(c.remotes(s), r.Overlaps) {
						continue
					}
					switch {
					case shares(p, o):
						return reject(RefusedConflict, at, "recouvre un réseau du Perimeter %s, sur la même interface", o.Name)
					case c.Tunnel == b.Tunnel:
						return reject(RefusedConflict, at, "recouvre un réseau du Perimeter %s, par le même tunnel", o.Name)
					}
					for m, e := range p.Exposures {
						if slices.ContainsFunc(o.Exposures, func(x Exposure) bool { return x.identity().Overlaps(e.identity()) }) {
							return reject(RefusedConflict, "/exposures/"+strconv.Itoa(m), "même réseau distant et même identité que dans le Perimeter %s", o.Name)
						}
					}
				}
			}
		}
	}
	for k := range others {
		for _, c := range others[k].Bindings {
			for _, r := range c.remotes(s) {
				for m, e := range p.Exposures {
					if e.identity().Overlaps(r) && slices.ContainsFunc(others[k].Exposures, func(o Exposure) bool { return o.Interface == e.Interface }) {
						return reject(RefusedConflict, "/exposures/"+strconv.Itoa(m), "recouvre un réseau distant du Perimeter %s, sur la même interface", others[k].Name)
					}
				}
			}
		}
	}
	return nil
}

// Cites dit si un Perimeter expose un réseau de cette interface.
func (p *Perimeter) Cites(uuid string) bool {
	return uuid != "" && slices.ContainsFunc(p.Exposures, func(e Exposure) bool { return e.Interface == uuid })
}

// Readdress contrôle un nouvel adressage : les Perimeters qui citent l'interface doivent rester
// admis. Un Perimeter qui ne l'est déjà plus n'empêche rien. Il rend celui qui s'y oppose.
func (s *Site) Readdress(uuid string, a Addressing, all []Perimeter) (string, error) {
	next := *s
	next.LANs = slices.Clone(s.LANs)
	for i := range next.LANs {
		if l := &next.LANs[i]; l.UUID == uuid {
			l.Networks = a.Prefixes()
			if l.FIB = 0; a.OwnFIB(s.Enclave) {
				l.FIB = 1 // laquelle n'importe pas ici
			}
		}
	}
	for i := range all {
		if p := &all[i]; p.Enclave == s.Enclave && p.Cites(uuid) && s.Check(p, all) == nil {
			if err := next.Check(p, all); err != nil {
				return p.Name, err
			}
		}
	}
	return "", nil
}

// Perimeter rend le Perimeter que désigne une référence ; nil s'il est inconnu.
func (c *Config) Perimeter(enclave uint32, ref naming.Ref) *Perimeter {
	return find(c.Perimeters, func(p Perimeter) bool { return p.Enclave == enclave && ref.Matches(p.ID, p.UUID, p.Name) })
}

// EnclavePerimeters rend les Perimeters d'une Enclave, par identifiant, sans default.
func (c *Config) EnclavePerimeters(enclave uint32) []Perimeter {
	out := slices.DeleteFunc(slices.Clone(c.Perimeters), func(p Perimeter) bool { return p.Enclave != enclave })
	slices.SortFunc(out, func(a, b Perimeter) int { return int(a.ID) - int(b.ID) })
	return out
}

// checkPerimeters contrôle ce qui ne dépend que de la configuration.
func (c *Config) checkPerimeters() error {
	n, seen := map[uint32]int{}, map[string]bool{}
	for i := range c.Perimeters {
		p := &c.Perimeters[i]
		if p.Enclave <= mgmtID {
			return errors.New("Perimeter dans une Enclave qui n'en admet pas")
		}
		if n[p.Enclave]++; n[p.Enclave] > MaxPerimeters {
			return errors.New("trop de Perimeters")
		}
		if naming.CheckName(p.Name) != nil || p.Name == DefaultPerimeter {
			return fmt.Errorf("Perimeter %d : nom refusé", p.ID)
		}
		for _, k := range []string{p.UUID, fmt.Sprint(p.Enclave, "#", p.ID), fmt.Sprint(p.Enclave, " ", p.Name)} {
			if seen[k] {
				return fmt.Errorf("Perimeter %s : %w", p.Name, ErrDuplicate)
			}
			seen[k] = true
		}
		if err := p.Valid(); err != nil {
			return fmt.Errorf("Perimeter %s : %w", p.Name, err)
		}
	}
	return nil
}
