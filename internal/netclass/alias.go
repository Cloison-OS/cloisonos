// SPDX-License-Identifier: BSD-2-Clause

// Package netclass porte les classes d'adresses des interfaces (ADR-0037, révision du
// 2026-12-29) : les alias de la plateforme, les cases de chaque interface et leur
// configuration enregistrée.
//
// Chaîne : case → SYS_…_DENY → groupes NET_… → alias RFC_…. NET_… dit ce qu'est une
// classe, SYS_…_DENY ce qu'une case refuse.
//
// Le paquet ne fait que calculer : cloison-enclave en tire les tables pf au démarrage et
// à chaque contrôle ; l'API s'en sert pour valider, afficher et appliquer.
package netclass

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Class est une classe d'adresses sources qu'une interface peut refuser. Sa valeur entre
// dans les noms de table (IF_<CLASSE>_<interface>) et les étiquettes pf.
type Class string

const (
	Public     Class = "PUBLIC"
	Private    Class = "PRIVATE"
	Bogon      Class = "BOGON"
	PublicExt  Class = "PUBLIC_EXT"
	PrivateExt Class = "PRIVATE_EXT"
)

// Classes rend les classes, dans l'ordre d'évaluation des règles.
func Classes() []Class { return []Class{Public, Private, Bogon, PublicExt, PrivateExt} }

// denied donne l'alias que refuse chaque case.
var denied = map[Class]string{
	Public: "SYS_PUBLIC_DENY", PublicExt: "SYS_PUBLIC_DENY_EXT",
	Private: "SYS_PRIVATE_DENY", PrivateExt: "SYS_PRIVATE_DENY_EXT",
	Bogon: "SYS_BOGON_DENY",
}

// Deny rend l'alias refusé quand la case de la classe est cochée.
func (c Class) Deny() string { return denied[c] }

// netPublic est le seul alias calculé.
const netPublic = "NET_PUBLIC"

// MaxMembers borne les membres d'un alias.
const MaxMembers = 1000

// MaxTable borne la table d'une classe, en octets de Lines : le corps d'une requête de
// cloison-pfd.
const MaxTable = 64 << 10

// Alias est un groupe de réseaux de la plateforme.
type Alias struct {
	Name        string
	Description string
	// Members : préfixes ou noms d'alias. Vide pour un alias calculé.
	Members []string
	// Editable : un administrateur peut changer ses membres.
	Editable bool
	// Computed : contenu déduit des autres alias (NET_PUBLIC).
	Computed bool
	// Shared : lisible dans les autres Enclaves, jamais modifiable depuis elles.
	Shared bool
}

func rfc(name, desc string, prefixes ...string) Alias {
	return Alias{Name: name, Description: desc, Members: prefixes, Shared: true}
}

func group(name, desc string, members ...string) Alias {
	return Alias{Name: name, Description: desc, Members: members, Editable: true, Shared: true}
}

// origin : valeurs d'origine (ADR-0037, composition décidée le 2026-12-29).
var origin = func() []Alias {
	out := []Alias{
		rfc("RFC_1918", "Réseaux privés IPv4", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"),
		rfc("RFC_3927", "Lien local IPv4", "169.254.0.0/16"),
		rfc("RFC_4193", "Adresses locales uniques IPv6 (ULA)", "fc00::/7"),
		rfc("RFC_4291_LINK_LOCAL", "Lien local IPv6", "fe80::/10"),

		rfc("RFC_1122", "« Ce réseau » et boucle locale IPv4", "0.0.0.0/8", "127.0.0.0/8"),
		rfc("RFC_6890", "Affectations de protocole de l'IETF", "192.0.0.0/24"),
		rfc("RFC_5737", "Documentation IPv4", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"),
		rfc("RFC_7526", "Ancien relais 6to4", "192.88.99.0/24"),
		rfc("RFC_5771", "Multicast IPv4, jamais une source", "224.0.0.0/4"),
		rfc("RFC_1112", "Classe E, réservée", "240.0.0.0/4"),
		rfc("RFC_919", "Diffusion limitée", "255.255.255.255/32"),
		rfc("RFC_4291_SPECIAL", "Adresses IPv6 non spécifiée, de boucle, IPv4 transportée et multicast",
			"::/128", "::1/128", "::ffff:0.0.0.0/96", "ff00::/8"),
		rfc("RFC_6666", "Préfixe de rejet IPv6", "100::/64"),
		rfc("RFC_3849", "Documentation IPv6", "2001:db8::/32"),
		rfc("RFC_9637", "Documentation IPv6", "3fff::/20"),

		rfc("RFC_7535", "AS112, délégation par DNAME", "192.31.196.0/24", "2001:4:112::/48"),
		rfc("RFC_7534", "AS112, délégation directe", "192.175.48.0/24", "2620:4f:8000::/48"),
		rfc("RFC_3056", "6to4", "2002::/16"),
		rfc("RFC_4380", "Teredo", "2001::/32"),
		rfc("RFC_6052", "NAT64, préfixe commun", "64:ff9b::/96"),

		rfc("RFC_6598", "Espace partagé des opérateurs (CGNAT)", "100.64.0.0/10"),
		rfc("RFC_2544", "Banc d'essai IPv4", "198.18.0.0/15"),
		rfc("RFC_5180", "Banc d'essai IPv6", "2001:2::/48"),
		rfc("RFC_8215", "NAT64 à usage local", "64:ff9b:1::/48"),
	}
	// Tout l'IPv6 hors de 2000::/3 qui n'est dans aucun autre alias.
	var taken []netip.Prefix
	for _, a := range out {
		for _, m := range a.Members {
			taken = append(taken, netip.MustParsePrefix(m))
		}
	}
	taken = append(taken, netip.MustParsePrefix("2000::/3"))
	var rest []string
	for _, p := range subtract(all6, taken) {
		rest = append(rest, p.String())
	}
	return append(out,
		rfc("RFC_4291_RESERVED", "IPv6 hors de 2000::/3 absent de tout autre alias RFC", rest...),

		group("NET_PRIVATE", "Private Networks", "RFC_1918", "RFC_3927", "RFC_4193", "RFC_4291_LINK_LOCAL"),
		group("NET_PRIVATE_EXT", "Extended considered private addresses", "RFC_6598", "RFC_2544", "RFC_5180", "RFC_8215"),
		group("NET_PUBLIC_EXT", "Extended considered public addresses", "RFC_7535", "RFC_7534", "RFC_3056", "RFC_4380", "RFC_6052"),
		group("NET_BOGON", "Bogon Networks", "RFC_1122", "RFC_6890", "RFC_5737", "RFC_7526", "RFC_5771", "RFC_1112", "RFC_919",
			"RFC_4291_SPECIAL", "RFC_6666", "RFC_3849", "RFC_9637", "RFC_4291_RESERVED"),
		Alias{Name: netPublic, Description: "Public Networks", Computed: true, Shared: true},

		group("SYS_PUBLIC_DENY", "Sources refusées par « Block Public Networks »", netPublic),
		group("SYS_PUBLIC_DENY_EXT", "Sources refusées par sa sous-case « étendues »", "NET_PUBLIC_EXT"),
		group("SYS_PRIVATE_DENY", "Sources refusées par « Block Private Networks »", "NET_PRIVATE"),
		group("SYS_PRIVATE_DENY_EXT", "Sources refusées par sa sous-case « étendues »", "NET_PRIVATE_EXT"),
		group("SYS_BOGON_DENY", "Sources refusées par « Block Bogon Networks »", "NET_BOGON"),
	)
}()

// Causes d'un refus, à comparer par errors.Is.
var (
	ErrReserved    = errors.New("nom réservé à la plateforme")
	ErrUnknown     = errors.New("alias inconnu")
	ErrNotEditable = errors.New("alias non modifiable")
	ErrDuplicate   = errors.New("en double")
	ErrMember      = errors.New("membre refusé")
	ErrPrefix      = errors.New("préfixe non canonique")
	ErrTooWide     = errors.New("couvre toute une famille d'adresses")
	ErrLoop        = errors.New("boucle entre groupes")
	ErrTooMany     = errors.New("trop de membres")
	ErrUnspecified = errors.New("adresse non spécifiée seule, que pf n'enregistre pas")
	ErrTooLong     = errors.New("trop de préfixes pour une classe")
)

// Refusal désigne l'alias fautif, et le membre s'il y en a un.
type Refusal struct {
	Alias, Member string
	Err           error
}

func (r *Refusal) Error() string {
	if r.Member == "" {
		return fmt.Sprintf("%.40q : %v", r.Alias, r.Err)
	}
	return fmt.Sprintf("%.40q, membre %.50q : %v", r.Alias, r.Member, r.Err)
}

func (r *Refusal) Unwrap() error { return r.Err }

func refused(alias, member string, err error) error { return &Refusal{alias, member, err} }

// Reserved dit si un nom est réservé à la plateforme : préfixes RFC_, NET_ et SYS_, sans
// tenir compte de la casse, et tout nom sans minuscule.
func Reserved(name string) bool {
	up := strings.ToUpper(name)
	return name == up || tier(up) != 0
}

// tier rend l'étage d'un alias : RFC_ 1, NET_ 2, SYS_ 3 ; 0 sinon.
func tier(name string) int {
	for i, p := range []string{"RFC_", "NET_", "SYS_"} {
		if strings.HasPrefix(name, p) {
			return i + 1
		}
	}
	return 0
}

// Change remplace les membres d'un alias modifiable. Le retour aux valeurs d'origine est
// l'absence de Change.
type Change struct {
	Name    string   `json:"name"`
	Members []string `json:"members"`
}

// Set est un ensemble d'alias validé.
type Set struct {
	list   []Alias
	by     map[string]*Alias
	groups map[string][]netip.Prefix // contenu de chaque alias, sauf ce que NET_PUBLIC y apporte
	named  []netip.Prefix            // tout ce qui est dans un groupe ou un alias RFC
	public map[string]bool           // alias qui contiennent NET_PUBLIC
}

// Origin rend les alias d'origine.
func Origin() *Set {
	s, err := New(nil)
	if err != nil {
		panic(err) // valeurs compilées, contrôlées par les essais
	}
	return s
}

// New rend les alias d'origine avec les changements demandés, ou le refus du premier
// qui n'est pas admis.
func New(changes []Change) (*Set, error) {
	s := &Set{list: slices.Clone(origin), by: map[string]*Alias{}, groups: map[string][]netip.Prefix{}, public: map[string]bool{}}
	for i := range s.list {
		s.by[s.list[i].Name] = &s.list[i]
	}
	seen := map[string]bool{}
	for _, c := range changes {
		a := s.by[c.Name]
		switch {
		case a == nil && Reserved(c.Name):
			return nil, refused(c.Name, "", ErrReserved)
		case a == nil:
			return nil, refused(c.Name, "", ErrUnknown)
		case !a.Editable:
			return nil, refused(c.Name, "", ErrNotEditable)
		case seen[c.Name]:
			return nil, refused(c.Name, "", ErrDuplicate)
		case len(c.Members) > MaxMembers:
			return nil, refused(c.Name, "", ErrTooMany)
		}
		seen[c.Name] = true
		if err := s.checkMembers(c); err != nil {
			return nil, err
		}
		a.Members = slices.Clone(c.Members)
	}
	for _, a := range s.list {
		if err := s.expand(a.Name, nil); err != nil {
			return nil, err
		}
	}
	for _, a := range s.list {
		if tier(a.Name) < 3 {
			s.named = append(s.named, s.groups[a.Name]...)
		}
	}
	s.named = merge(s.named)
	for _, c := range Classes() {
		if len(s.Table(c).Lines()) > MaxTable {
			return nil, refused(c.Deny(), "", ErrTooLong)
		}
	}
	return s, nil
}

// checkMembers contrôle la forme des membres demandés.
func (s *Set) checkMembers(c Change) error {
	seen := map[string]bool{}
	for _, m := range c.Members {
		if seen[m] {
			return refused(c.Name, m, ErrDuplicate)
		}
		seen[m] = true
		if strings.ContainsRune(m, '/') {
			p, err := netip.ParsePrefix(m)
			if err != nil || p.Masked() != p || p.String() != m || p.Addr().Is4In6() {
				return refused(c.Name, m, ErrPrefix)
			}
			if p.Bits() == 0 {
				return refused(c.Name, m, ErrTooWide)
			}
			if unspecified(p) {
				return refused(c.Name, m, ErrUnspecified)
			}
			continue
		}
		switch {
		case s.by[m] == nil:
			return refused(c.Name, m, ErrUnknown)
		case tier(m) > tier(c.Name):
			return refused(c.Name, m, ErrMember) // un étage n'emploie que le sien et ceux du dessous
		}
	}
	return nil
}

// expand calcule le contenu d'un alias ; path : alias en cours de dépliage.
func (s *Set) expand(name string, path []string) error {
	if slices.Contains(path, name) {
		return refused(name, "", ErrLoop)
	}
	if _, done := s.groups[name]; done {
		return nil
	}
	if name == netPublic {
		// Il dépend de tous les groupes NET_… : un groupe qui l'emploie boucle.
		if slices.ContainsFunc(path, func(n string) bool { return tier(n) == 2 }) {
			return refused(name, "", ErrLoop)
		}
		s.public[name], s.groups[name] = true, nil
		return nil
	}
	path = append(path, name)
	var out []netip.Prefix
	for _, m := range s.by[name].Members {
		if strings.ContainsRune(m, '/') {
			out = append(out, netip.MustParsePrefix(m))
			continue
		}
		if err := s.expand(m, path); err != nil {
			return err
		}
		if s.public[m] {
			// Sa table seule admet tout l'espace d'adresses et des exceptions.
			if name != Public.Deny() {
				return refused(name, m, ErrMember)
			}
			s.public[name] = true
		}
		out = append(out, s.groups[m]...)
	}
	out = merge(out)
	if slices.ContainsFunc(out, func(p netip.Prefix) bool { return p.Bits() == 0 }) {
		return refused(name, "", ErrTooWide)
	}
	s.groups[name] = out
	return nil
}

// List rend les alias, dans l'ordre RFC_…, NET_…, SYS_….
func (s *Set) List() []Alias {
	out := slices.Clone(s.list)
	for i := range out {
		out[i].Members = slices.Clone(out[i].Members)
	}
	return out
}

// Get rend un alias par son nom.
func (s *Set) Get(name string) (Alias, bool) {
	a, ok := s.by[name]
	if !ok {
		return Alias{}, false
	}
	c := *a
	c.Members = slices.Clone(a.Members)
	return c, true
}

// Resolve rend le contenu d'un alias, groupes dépliés : préfixes canoniques, triés, sans
// recouvrement ni voisins fusionnables.
func (s *Set) Resolve(name string) ([]netip.Prefix, error) {
	if _, ok := s.by[name]; !ok {
		return nil, refused(name, "", ErrUnknown)
	}
	if !s.public[name] {
		return slices.Clone(s.groups[name]), nil
	}
	except := s.exceptions(name)
	return append(subtract(all4, except), subtract(all6, except)...), nil
}

// exceptions rend ce qu'un alias qui contient NET_PUBLIC ne couvre pas.
func (s *Set) exceptions(name string) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range s.named {
		out = append(out, subtract(p, s.groups[name])...)
	}
	return merge(out)
}

// Public dit si une adresse est publique : dans aucun groupe ni aucun alias RFC.
func (s *Set) Public(a netip.Addr) bool {
	a = a.Unmap().WithZone("")
	return !slices.ContainsFunc(s.named, func(p netip.Prefix) bool { return p.Contains(a) })
}

// unspecified désigne 0.0.0.0/32 et ::/128 : pf les ignore dans une table, sans erreur, et
// le contrôle y verrait un écart permanent. Un préfixe plus large les couvre.
func unspecified(p netip.Prefix) bool { return p.IsSingleIP() && p.Addr().IsUnspecified() }

// Table rend le contenu de la table pf d'une classe cochée. Une exclusion réduite à
// l'adresse non spécifiée est omise : cette source est alors refusée avec les publiques.
func (s *Set) Table(c Class) Table {
	name := c.Deny()
	var out Table
	if !s.public[name] {
		for _, p := range s.groups[name] {
			out = append(out, Entry{Prefix: p})
		}
		return out
	}
	// pf retient le préfixe le plus précis : tout, sauf les exceptions. Beaucoup plus court
	// que la liste des préfixes publics.
	except := s.exceptions(name)
	for _, all := range []netip.Prefix{all4, all6} {
		if slices.Contains(except, all) {
			continue // plus rien de public dans cette famille
		}
		out = append(out, Entry{Prefix: all})
		for _, p := range except {
			if p.Addr().Is4() == all.Addr().Is4() && !unspecified(p) {
				out = append(out, Entry{Prefix: p, Not: true})
			}
		}
	}
	return out
}
