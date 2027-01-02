// SPDX-License-Identifier: BSD-2-Clause

package enclaves

import (
	"github.com/Cloison-OS/cloisonos/internal/cinit/ifsel"
	"github.com/Cloison-OS/cloisonos/internal/enclavestate"
	"github.com/Cloison-OS/cloisonos/internal/naming"
	"github.com/Cloison-OS/cloisonos/internal/netapply"
	"github.com/Cloison-OS/cloisonos/internal/netclass"
	"github.com/Cloison-OS/cloisonos/internal/schema"
)

var (
	enclaveID   = schema.Field{Description: "Identifiant numérique de l'Enclave.", Min: schema.Int(0), Max: schema.Int(int64(naming.MaxAnchorID))}
	enclaveName = schema.Field{Description: "Nom de l'Enclave.", Pattern: naming.NamePattern, MaxLength: naming.MaxNameLen}
	ifName      = schema.Field{Description: "Nom de l'interface.", Pattern: naming.NamePattern, MaxLength: maxIfName}
	observedAt  = schema.Field{Description: "Date du constat, UTC : celle du dernier relevé de l'outil de création, qui passe chaque minute."}
)

const (
	macPattern  = `^[0-9a-f]{2}(:[0-9a-f]{2}){5}$`
	uuidPattern = `^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`
)

func uuidField(of string) schema.Field {
	return schema.Field{Description: "UUID v7 de " + of + ", stable d'un démarrage à l'autre, forme longue minuscule ; absent si l'API " +
		"ne le connaît pas.", Pattern: uuidPattern}
}

// Schema déclare le schéma d'Enclave (paquet schema, ADR-0041).
func (Enclave) Schema() schema.Object {
	return schema.Object{Name: "Enclave", Description: "Enclave, en lecture seule. system (0), mgmt (1) et edge (2) existent " +
		"toujours et ne se suppriment jamais (ADR-0025).",
		Fields: map[string]schema.Field{
			"id": enclaveID, "name": enclaveName, "uuid": uuidField("l'Enclave"),
			"status": {Description: "État constaté."},
		}}
}

// Schema déclare le schéma d'EnclaveStatus.
func (EnclaveStatus) Schema() schema.Object {
	return schema.Object{Name: "EnclaveStatus", Description: "État constaté d'une Enclave par l'outil qui la crée.",
		Fields: map[string]schema.Field{
			"state": {Description: "up : créée, interfaces en place, pf actif ; failed : création incomplète (error) ; " +
				"unknown : aucun constat (image sans Enclaves, ou création pas encore passée depuis le démarrage).", Enum: []string{Up, Failed, Unknown}},
			"error": {Description: "Cause de l'échec, pour un humain ; présent avec failed seulement."},
			"interfaces": {Description: "Noms des interfaces de l'Enclave, triés ; absent si l'état est unknown.",
				Items: &ifName},
			"observed_at": {Description: observedAt.Description + " Absent si l'état est unknown."},
		}}
}

// Schema déclare le schéma d'Interface.
func (Interface) Schema() schema.Object {
	return schema.Object{Name: "Interface", Description: "Interface réseau. Seul spec se modifie.",
		Fields: map[string]schema.Field{
			"name":    ifName,
			"uuid":    uuidField("l'interface ; il suit le nom de l'interface"),
			"enclave": {Description: "Enclave qui porte l'interface."},
			"spec": {Description: "Cases, défauts compris, et adressage ; absent d'un lien entre Enclaves, et si l'outil de création " +
				"n'a rien publié depuis le démarrage."},
			"status": {Description: "État constaté."},
		}}
}

// Schema déclare le schéma d'EnclaveRef.
func (EnclaveRef) Schema() schema.Object {
	return schema.Object{Name: "InterfaceEnclave", Description: "Enclave d'attribution d'une interface.",
		Fields: map[string]schema.Field{"id": enclaveID, "name": enclaveName}}
}

// Schema déclare le schéma d'InterfaceStatus.
func (InterfaceStatus) Schema() schema.Object {
	return schema.Object{Name: "InterfaceStatus", Description: "État constaté d'une interface.",
		Fields: map[string]schema.Field{
			"up": {Description: "Interface active."},
			"enclave_link": {Description: "Vrai pour un lien entre Enclaves, créé par la plateforme ; faux pour une interface " +
				"rattachée à l'Enclave. Ne dit rien du câble."},
			"mac": {Description: "Adresse MAC ; absente si l'interface n'en a pas.", Pattern: macPattern},
			"addresses": {Description: "Adresses et longueur de préfixe.",
				Items: &schema.Field{Description: "Adresse IPv4 ou IPv6 en notation CIDR."}},
			"selector": {Description: "Sélecteur qui a rattaché l'interface à l'Enclave ; absent du lien, et si l'outil de " +
				"création ne le donne pas."},
			"source": {Description: "Origine du rattachement : default (aucune déclaration), declared (namespace cloison:), ou nom " +
				"de l'outil qui l'a fait (console) ; liste ouverte. Absente comme selector.", Pattern: `^[a-z][a-z0-9_-]{0,30}$`, MaxLength: 31},
			"observed_at": observedAt,
			"application": {Description: "Application des cases ; absent comme spec."},
			"fib": {Description: "Table de routage de l'interface : 0 est celle de l'Enclave. Une interface d'edge adressée, sans DHCP " +
				"ni passerelle, a la sienne : son réseau peut recouvrir celui d'une autre, et ne communique avec aucun autre. " +
				"Absent comme spec."},
			"perimeters": {Description: "Perimeters qui exposent un réseau de l'interface, par nom ; absent s'il n'y en a pas."},
			"addressing": {Description: "Dernier changement d'adressage ; absent comme spec."},
			"warnings":   {Description: "Avertissements, sans blocage ; absent s'il n'y en a pas.", MaxItems: 8},
		}}
}

// Schema déclare le schéma d'InterfaceSpec.
func (InterfaceSpec) Schema() schema.Object {
	f := map[string]schema.Field{}
	for name, fl := range (netclass.Blocks{}).Schema().Fields {
		f[name] = schema.Field{Description: fl.Description}
	}
	f["ipv4"] = schema.Field{Description: "Adressage IPv4 ; absent s'il n'est pas connu."}
	f["ipv6"] = schema.Field{Description: "Adressage IPv6 ; absent s'il n'est pas connu."}
	return schema.Object{Name: "InterfaceSpec", Description: "Classes de sources que l'interface refuse en entrée (ADR-0037), et " +
		"adressage voulu ; après un retour automatique, celui en vigueur.", Fields: f}
}

// Champs d'un adressage, communs à la lecture et aux écritures de l'API.
var (
	FieldDHCP = schema.Field{Description: "Bail DHCP. Avec des adresses statiques, elles s'y ajoutent, et celle du bail est la première."}
	FieldIPv4 = schema.Field{Description: "Adresses statiques, en notation CIDR canonique ; les suivantes sont des alias. Sur edge, le " +
		"trafic de la plateforme (DNS, NTP) sort par la première de l'interface.",
		MaxItems: netclass.MaxAddresses, Items: &schema.Field{Description: "Adresse et longueur de préfixe.", MinLength: 1, MaxLength: 43}}
	FieldIPv6     = FieldIPv4
	FieldGateway4 = schema.Field{Description: "Passerelle statique, dans un réseau de l'interface ; absente : celle du bail, ou aucune. " +
		"Vide dans une écriture : effacée.", MaxLength: 45}
	FieldGateway6 = schema.Field{Description: "Passerelle statique, dans un réseau de l'interface ou de lien local (sans zone) ; absente : " +
		"aucune. Vide dans une écriture : effacée.", MaxLength: 45}
)

// Schema déclare le schéma d'InterfaceIPv4.
func (InterfaceIPv4) Schema() schema.Object {
	return schema.Object{Name: "InterfaceIPv4", Description: "Adressage IPv4 d'une interface.",
		Fields: map[string]schema.Field{"dhcp": FieldDHCP, "addresses": FieldIPv4, "gateway": FieldGateway4}}
}

// Schema déclare le schéma d'InterfaceIPv6.
func (InterfaceIPv6) Schema() schema.Object {
	return schema.Object{Name: "InterfaceIPv6", Description: "Adressage IPv6 d'une interface, statique seulement.",
		Fields: map[string]schema.Field{"addresses": FieldIPv6, "gateway": FieldGateway6}}
}

// Schema déclare le schéma d'AddressingStatus.
func (AddressingStatus) Schema() schema.Object {
	return schema.Object{Name: "InterfaceAddressingStatus", Description: "Dernier changement d'adressage.",
		Fields: map[string]schema.Field{
			"state": {Description: "pending : enregistré, appliqué en quelques secondes, dans la minute au plus tard ; applied : en vigueur ; unconfirmed : interface " +
				"d'administration, en vigueur à l'essai jusqu'à deadline ; reverted : rejeté ou annulé (detail), l'adressage précédent " +
				"est en vigueur.", Enum: []string{netapply.Pending, enclavestate.AddressingApplied, enclavestate.AddressingUnconfirmed, enclavestate.AddressingReverted}},
			"detail":   {Description: "Cause du retour, pour un humain."},
			"deadline": {Description: "Date du retour automatique sans confirmation, UTC ; présente avec unconfirmed seulement."},
		}}
}

// Schema déclare le schéma d'Application.
func (Application) Schema() schema.Object {
	return schema.Object{Name: "NetworkApplication", Description: "Application d'une configuration enregistrée.",
		Fields: map[string]schema.Field{
			"state": {Description: "applied : en vigueur dans edge, connexions refusées coupées ; pending : en cours ; failed : en échec, " +
				"rejouée (detail) ; periodic : interface de mgmt, filtrage posé par cloison-enclave en quelques secondes, dans la minute au plus tard, connexions " +
				"ouvertes non coupées.", Enum: []string{netapply.Applied, netapply.Pending, netapply.Failed, netapply.Periodic}},
			"detail": {Description: "Interface, classe et cause de l'échec, pour un humain."},
		}}
}

// Schema déclare le schéma de Warning.
func (Warning) Schema() schema.Object {
	return schema.Object{Name: "InterfaceWarning", Description: "Avertissement sur les cases ou l'adressage d'une interface.",
		Fields: map[string]schema.Field{
			"code": {Description: "public_address_private_sources : adresse publique, et sources privées acceptées ; " +
				"public_and_private_refused : presque plus aucune source admise ; networks_overlap : même réseau qu'une interface " +
				"d'une autre Enclave.", Enum: []string{WarnPrivateSources, WarnPublicAndPrivate, WarnNetworksOverlap}},
			"detail": {Description: "Explication pour un humain."},
		}}
}

// Schema déclare le schéma de Selector.
func (Selector) Schema() schema.Object {
	return schema.Object{Name: "InterfaceSelector", Description: "Sélecteur d'interface (ADR-0025 § 3) : exactement un champ. " +
		"by_order, by_name, by_mac et by_address sont byOrder, byName, byMAC et byAddress du namespace cloison:.",
		Fields: map[string]schema.Field{
			"by_order":   {Description: "Rang, dans l'ordre du numéro d'unité.", Min: schema.Int(0), Max: schema.Int(ifsel.MaxOrder)},
			"by_name":    {Description: "Nom de l'interface.", MaxLength: maxIfName},
			"by_mac":     {Description: "Adresse MAC.", Pattern: macPattern},
			"by_address": {Description: "Préfixe IPv4 ou IPv6, en notation CIDR, qui contient une adresse de l'interface."},
		}}
}
