// SPDX-License-Identifier: BSD-2-Clause

package netclass

import "strings"

// Blocks sont les cases d'une interface : les classes de sources qu'elle refuse en
// entrée. Absente (nil), une case prend la valeur de la source suivante, puis son défaut :
// configuration enregistrée, déclaration cloison:, défaut de la plateforme.
type Blocks struct {
	Public     *bool `json:"block_public_networks,omitempty"`
	PublicExt  *bool `json:"block_public_networks_extended,omitempty"`
	Private    *bool `json:"block_private_networks,omitempty"`
	PrivateExt *bool `json:"block_private_networks_extended,omitempty"`
	Bogon      *bool `json:"block_bogon_networks,omitempty"`
}

// Field rend la case de ce nom de champ, ou nil si le nom n'est pas celui d'une case.
func (b *Blocks) Field(name string) **bool {
	switch name {
	case "block_public_networks":
		return &b.Public
	case "block_public_networks_extended":
		return &b.PublicExt
	case "block_private_networks":
		return &b.Private
	case "block_private_networks_extended":
		return &b.PrivateExt
	case "block_bogon_networks":
		return &b.Bogon
	}
	return nil
}

func (b *Blocks) of(c Class) **bool {
	switch c {
	case Public:
		return &b.Public
	case PublicExt:
		return &b.PublicExt
	case Private:
		return &b.Private
	case PrivateExt:
		return &b.PrivateExt
	}
	return &b.Bogon
}

// Over complète b par next, là où b ne dit rien.
func (b Blocks) Over(next Blocks) Blocks {
	for _, c := range Classes() {
		if p := b.of(c); *p == nil {
			*p = *next.of(c)
		}
	}
	return b
}

// Refuses dit si la classe est refusée, défauts compris : seuls les bogons le sont d'office.
func (b Blocks) Refuses(c Class) bool {
	if p := *b.of(c); p != nil {
		return *p
	}
	return c == Bogon
}

// Effective rend les cinq cases avec leur valeur, défauts compris.
func (b Blocks) Effective() Blocks {
	var out Blocks
	for _, c := range Classes() {
		v := b.Refuses(c)
		*out.of(c) = &v
	}
	return out
}

// Refused rend les classes refusées, séparées par des espaces (audit).
func (b Blocks) Refused() string {
	var out []string
	for _, c := range Classes() {
		if b.Refuses(c) {
			out = append(out, string(c))
		}
	}
	return strings.Join(out, " ")
}
