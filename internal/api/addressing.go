// SPDX-License-Identifier: BSD-2-Clause

package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/apiv0"
	"github.com/Cloison-OS/cloisonos/internal/enclaves"
	"github.com/Cloison-OS/cloisonos/internal/enclavestate"
	"github.com/Cloison-OS/cloisonos/internal/netapply"
	"github.com/Cloison-OS/cloisonos/internal/netclass"
	"github.com/Cloison-OS/cloisonos/internal/schema"
)

// Adressage des interfaces : l'API enregistre un changement ; cloison-enclave, root, le
// contrôle de nouveau et l'applique dans la minute. Sur l'interface d'administration, il
// l'annule si l'API n'a pas enregistré de confirmation avant l'échéance.

// confirmMargin : l'API cesse d'accepter une confirmation un peu avant l'échéance, pour
// qu'elle soit écrite quand cloison-enclave relit la configuration.
const confirmMargin = 5 * time.Second

type interfacePatch struct {
	Spec    *interfacePatchSpec `json:"spec,omitempty"`
	Confirm bool                `json:"confirm,omitempty"`
}

type interfacePatchSpec struct {
	Public     *bool      `json:"block_public_networks,omitempty"`
	PublicExt  *bool      `json:"block_public_networks_extended,omitempty"`
	Private    *bool      `json:"block_private_networks,omitempty"`
	PrivateExt *bool      `json:"block_private_networks_extended,omitempty"`
	Bogon      *bool      `json:"block_bogon_networks,omitempty"`
	IPv4       *ipv4Patch `json:"ipv4,omitempty"`
	IPv6       *ipv6Patch `json:"ipv6,omitempty"`
}

type ipv4Patch struct {
	DHCP      *bool    `json:"dhcp,omitempty"`
	Addresses []string `json:"addresses,omitempty"`
	Gateway   *string  `json:"gateway,omitempty"`
}

type ipv6Patch struct {
	Addresses []string `json:"addresses,omitempty"`
	Gateway   *string  `json:"gateway,omitempty"`
}

type interfacePut struct {
	Spec interfacePutSpec `json:"spec"`
}

type interfacePutSpec struct {
	Public     bool    `json:"block_public_networks"`
	PublicExt  bool    `json:"block_public_networks_extended"`
	Private    bool    `json:"block_private_networks"`
	PrivateExt bool    `json:"block_private_networks_extended"`
	Bogon      bool    `json:"block_bogon_networks"`
	IPv4       ipv4Put `json:"ipv4"`
	IPv6       ipv6Put `json:"ipv6"`
}

type ipv4Put struct {
	DHCP      bool     `json:"dhcp"`
	Addresses []string `json:"addresses"`
	Gateway   string   `json:"gateway,omitempty"`
}

type ipv6Put struct {
	Addresses []string `json:"addresses"`
	Gateway   string   `json:"gateway,omitempty"`
}

func (p interfacePutSpec) patch() *interfacePatchSpec {
	return &interfacePatchSpec{Public: &p.Public, PublicExt: &p.PublicExt, Private: &p.Private, PrivateExt: &p.PrivateExt, Bogon: &p.Bogon,
		IPv4: &ipv4Patch{DHCP: &p.IPv4.DHCP, Addresses: p.IPv4.Addresses, Gateway: &p.IPv4.Gateway},
		IPv6: &ipv6Patch{Addresses: p.IPv6.Addresses, Gateway: &p.IPv6.Gateway}}
}

func (p *interfacePatchSpec) blocks() netclass.Blocks {
	return netclass.Blocks{Public: p.Public, PublicExt: p.PublicExt, Private: p.Private, PrivateExt: p.PrivateExt, Bogon: p.Bogon}
}

// addressing applique la modification à a ; faux si elle n'en dit rien.
func (p *interfacePatchSpec) addressing(a netclass.Addressing) (netclass.Addressing, bool) {
	touched := false
	set := func(gw, to *string, addrs *[]string, now []string) {
		if gw != nil {
			*to, touched = *gw, true
		}
		if now != nil {
			*addrs, touched = now, true
		}
	}
	if p.IPv4 != nil {
		if p.IPv4.DHCP != nil {
			a.IPv4.DHCP, touched = *p.IPv4.DHCP, true
		}
		set(p.IPv4.Gateway, &a.IPv4.Gateway, &a.IPv4.Addresses, p.IPv4.Addresses)
	}
	if p.IPv6 != nil {
		set(p.IPv6.Gateway, &a.IPv6.Gateway, &a.IPv6.Addresses, p.IPv6.Addresses)
	}
	return a, touched
}

// interfaceSpec rend ce qui se modifie sur une interface ; faux si rien n'est publié.
func interfaceSpec(v *netapply.View, name string) (*enclaves.InterfaceSpec, bool) {
	b, ok := v.Blocks(name)
	if !ok {
		return nil, false
	}
	s := toSpec(b)
	if a, ok := v.Addressing(name); ok {
		w := a.Wanted
		s.IPv4 = &enclaves.InterfaceIPv4{DHCP: w.IPv4.DHCP, Addresses: append([]string{}, w.IPv4.Addresses...), Gateway: w.IPv4.Gateway}
		s.IPv6 = &enclaves.InterfaceIPv6{Addresses: append([]string{}, w.IPv6.Addresses...), Gateway: w.IPv6.Gateway}
	}
	return s, true
}

// addressingStatus complète le constat par l'état du dernier changement d'adressage, sauf
// après un essai à blanc, et par le recouvrement des réseaux.
func addressingStatus(v *netapply.View, i *enclaves.Interface, dry bool) {
	a, ok := v.Addressing(i.Name)
	if !ok {
		return
	}
	if n, ok := v.Net.Find(i.Name); ok {
		i.Status.FIB, i.Status.Perimeters = &n.FIB, exposing(v, i.Name)
	}
	if !dry {
		i.Status.Addressing = &enclaves.AddressingStatus{State: a.State, Detail: a.Detail, Deadline: a.Deadline}
	}
	if with := netclass.Overlapping(v.Neighbors(i.Name)); len(with) > 0 {
		i.Status.Warnings = append(i.Status.Warnings, enclaves.Warning{Code: enclaves.WarnNetworksOverlap,
			Detail: "Même réseau que sur " + strings.Join(with, ", ") + ", d'une autre Enclave."})
	}
}

// changeAddressing enregistre un adressage dans c, s'il change ; vide sinon.
func changeAddressing(v *netapply.View, c *netclass.Config, name string, p *interfacePatchSpec) (change string, err error) {
	cur, known := v.Addressing(name)
	next, touched := p.addressing(cur.Wanted)
	if !touched {
		return "", nil
	}
	if !known {
		return "", &problem{code: apiv0.CodeConfigUnavailable, detail: "Adressage de l'interface inconnu : rien de publié depuis le démarrage."}
	}
	if next.Equal(cur.Wanted) {
		return "", nil
	}
	self, others := v.Neighbors(name)
	if err := next.Check(self.Scope.Enclave, name, others); err != nil {
		var no *netclass.AddressingRefusal
		if errors.As(err, &no) {
			return "", invalidField("#/spec"+no.Pointer, no.Detail)
		}
		return "", err
	}
	if err := keeps(v, c, self.Scope.Enclave, name, next); err != nil {
		return "", err
	}
	var id [16]byte
	rand.Read(id[:])
	next.Change, next.Confirmed = hex.EncodeToString(id[:]), false
	c.SetAddressing(name, next)
	return next.Change, nil
}

type connKey struct{}

// ConnContext retient l'heure d'ouverture d'une connexion (http.Server.ConnContext) : une
// confirmation n'est reçue que d'une connexion ouverte après le changement.
func ConnContext(ctx context.Context, _ net.Conn) context.Context {
	return context.WithValue(ctx, connKey{}, time.Now())
}

// confirm enregistre la confirmation d'un changement à l'essai, demandée par la nouvelle
// adresse.
func confirm(r *http.Request, v *netapply.View, c *netclass.Config, name string) error {
	refused := func(why string) error {
		return &problem{code: apiv0.CodeConfirmationRefused, detail: why}
	}
	a, ok := v.Addressing(name)
	switch {
	case !ok || a.State != enclavestate.AddressingUnconfirmed:
		return refused("Aucun changement d'adresse à confirmer.")
	case !time.Now().Before(a.Deadline.Add(-confirmMargin)):
		return refused("Délai de confirmation passé.")
	}
	opened, _ := r.Context().Value(connKey{}).(time.Time)
	local, _ := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if !opened.After(a.AppliedAt) || !reached(v, name, local) {
		return refused("À confirmer par une connexion ouverte à la nouvelle adresse de l'interface.")
	}
	want, saved := v.Policy.Addressing(name)
	if !saved { // configuration de l'API perdue : cloison-enclave applique la dernière valide
		return refused("Aucun changement d'adresse à confirmer.")
	}
	want.Confirmed = true
	c.SetAddressing(name, want)
	return nil
}

// reached dit si le client a joint l'appliance par une adresse que porte l'interface.
func reached(v *netapply.View, name string, local net.Addr) bool {
	if local == nil || v.Net == nil {
		return false
	}
	ap, err := netip.ParseAddrPort(local.String())
	i, ok := v.Net.Find(name)
	return err == nil && ok && slices.ContainsFunc(i.Addresses, func(p netip.Prefix) bool { return p.Addr() == ap.Addr().Unmap().WithZone("") })
}

func (interfacePatch) Schema() schema.Object {
	return schema.Object{Name: "InterfacePatch", Description: "Modification d'une interface : spec, ou confirm à true.", Fields: map[string]schema.Field{
		"spec":    {Description: "Champs à modifier, un au moins ; un champ absent garde sa valeur."},
		"confirm": {Description: "true : confirme le changement d'adresse à l'essai (status.addressing), par une connexion à la nouvelle adresse."},
	}}
}

// blockFields déclare les cases dans une écriture.
func blockFields(extra map[string]schema.Field) map[string]schema.Field {
	for name, f := range (netclass.Blocks{}).Schema().Fields {
		extra[name] = schema.Field{Description: f.Description}
	}
	return extra
}

func (interfacePatchSpec) Schema() schema.Object {
	return schema.Object{Name: "InterfacePatchSpec", Description: "Cases et adressage à modifier.", Fields: blockFields(map[string]schema.Field{
		"ipv4": {Description: "Adressage IPv4 ; un champ absent garde sa valeur, addresses est remplacé en entier."},
		"ipv6": {Description: "Adressage IPv6 ; un champ absent garde sa valeur, addresses est remplacé en entier."},
	})}
}

func (ipv4Patch) Schema() schema.Object {
	return schema.Object{Name: "InterfaceIPv4Patch", Description: "Modification de l'adressage IPv4.", Fields: map[string]schema.Field{
		"dhcp": enclaves.FieldDHCP, "addresses": enclaves.FieldIPv4, "gateway": enclaves.FieldGateway4}}
}

func (ipv6Patch) Schema() schema.Object {
	return schema.Object{Name: "InterfaceIPv6Patch", Description: "Modification de l'adressage IPv6.", Fields: map[string]schema.Field{
		"addresses": enclaves.FieldIPv6, "gateway": enclaves.FieldGateway6}}
}

func (interfacePut) Schema() schema.Object {
	return schema.Object{Name: "InterfacePut", Description: "Remplacement de tout ce qui se modifie sur une interface.",
		Fields: map[string]schema.Field{"spec": {Description: "Cases et adressage, en entier."}}}
}

func (interfacePutSpec) Schema() schema.Object {
	return schema.Object{Name: "InterfacePutSpec", Description: "Cases et adressage, en entier.", Fields: blockFields(map[string]schema.Field{
		"ipv4": {Description: "Adressage IPv4."}, "ipv6": {Description: "Adressage IPv6."}})}
}

func (ipv4Put) Schema() schema.Object {
	return schema.Object{Name: "InterfaceIPv4Put", Description: "Adressage IPv4.", Fields: map[string]schema.Field{
		"dhcp": enclaves.FieldDHCP, "addresses": enclaves.FieldIPv4, "gateway": enclaves.FieldGateway4}}
}

func (ipv6Put) Schema() schema.Object {
	return schema.Object{Name: "InterfaceIPv6Put", Description: "Adressage IPv6.", Fields: map[string]schema.Field{
		"addresses": enclaves.FieldIPv6, "gateway": enclaves.FieldGateway6}}
}
