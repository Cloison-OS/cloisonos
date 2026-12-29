// SPDX-License-Identifier: BSD-2-Clause

package netclass

import (
	"cmp"
	"net/netip"
	"slices"
	"strings"
)

var (
	all4 = netip.MustParsePrefix("0.0.0.0/0")
	all6 = netip.MustParsePrefix("::/0")
)

// Entry est une ligne d'une table pf : un préfixe, ou son exclusion.
type Entry struct {
	Prefix netip.Prefix
	Not    bool
}

func (e Entry) String() string {
	if e.Not {
		return "!" + e.Prefix.String()
	}
	return e.Prefix.String()
}

// Table est le contenu d'une table pf.
type Table []Entry

// Lines rend une entrée par ligne, forme qu'attendent « pfctl -T replace -f - » et la
// requête CLASS de cloison-pfd. Vide si la table l'est.
func (t Table) Lines() string {
	var b strings.Builder
	for _, e := range t {
		b.WriteString(e.String())
		b.WriteByte('\n')
	}
	return b.String()
}

// Contains dit si pf y trouverait l'adresse : le préfixe le plus précis décide.
func (t Table) Contains(a netip.Addr) bool {
	in, bits := false, -1
	for _, e := range t {
		if e.Prefix.Bits() > bits && e.Prefix.Contains(a) {
			in, bits = !e.Not, e.Prefix.Bits()
		}
	}
	return in
}

// merge rend la forme la plus courte d'un ensemble de préfixes : triée, sans doublon ni
// recouvrement, moitiés voisines réunies.
func merge(ps []netip.Prefix) []netip.Prefix {
	ps = slices.Clone(ps)
	slices.SortFunc(ps, func(a, b netip.Prefix) int {
		return cmp.Or(a.Addr().Compare(b.Addr()), a.Bits()-b.Bits())
	})
	var out []netip.Prefix
	for _, p := range ps {
		if n := len(out); n > 0 && out[n-1].Overlaps(p) {
			continue // trié : le précédent le contient
		}
		out = append(out, p)
		for n := len(out); n > 1; n = len(out) {
			a, b := out[n-2], out[n-1]
			if a.Bits() != b.Bits() || a.Bits() == 0 || a.Addr().Is4() != b.Addr().Is4() {
				break
			}
			up := netip.PrefixFrom(a.Addr(), a.Bits()-1).Masked()
			if up.Addr() != a.Addr() || !up.Contains(b.Addr()) {
				break
			}
			out = append(out[:n-2], up)
		}
	}
	return out
}

// subtract rend p moins les préfixes de less, dans l'ordre.
func subtract(p netip.Prefix, less []netip.Prefix) []netip.Prefix {
	var in []netip.Prefix
	for _, l := range less {
		if !l.Overlaps(p) {
			continue
		}
		if l.Bits() <= p.Bits() {
			return nil
		}
		in = append(in, l)
	}
	if in == nil {
		return []netip.Prefix{p}
	}
	low := netip.PrefixFrom(p.Addr(), p.Bits()+1)
	high := netip.PrefixFrom(setBit(p.Addr(), p.Bits()), p.Bits()+1)
	return append(subtract(low, in), subtract(high, in)...)
}

// setBit met à 1 le bit de rang i, depuis la gauche.
func setBit(a netip.Addr, i int) netip.Addr {
	b := a.AsSlice()
	b[i/8] |= 0x80 >> (i % 8)
	out, _ := netip.AddrFromSlice(b)
	return out
}
