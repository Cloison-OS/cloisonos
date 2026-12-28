// SPDX-License-Identifier: BSD-2-Clause

package enclaves

import (
	"github.com/Cloison-OS/cloisonos/internal/naming"
	"github.com/Cloison-OS/cloisonos/internal/schema"
)

var (
	enclaveID   = schema.Field{Description: "Identifiant numérique de l'Enclave.", Min: schema.Int(0), Max: schema.Int(int64(naming.MaxAnchorID))}
	enclaveName = schema.Field{Description: "Nom de l'Enclave.", Pattern: naming.NamePattern, MaxLength: naming.MaxNameLen}
	ifName      = schema.Field{Description: "Nom de l'interface.", Pattern: naming.NamePattern, MaxLength: maxIfName}
	observedAt  = schema.Field{Description: "Date du constat, UTC : celle du dernier passage de l'outil de création, en général le démarrage."}
)

// Schema déclare le schéma d'Enclave (paquet schema, ADR-0041).
func (Enclave) Schema() schema.Object {
	return schema.Object{Name: "Enclave", Description: "Enclave, en lecture seule. system (0), mgmt (1) et edge (2) existent " +
		"toujours et ne se suppriment jamais (ADR-0025).",
		Fields: map[string]schema.Field{
			"id": enclaveID, "name": enclaveName,
			"status": {Description: "État constaté."},
		}}
}

// Schema déclare le schéma d'EnclaveStatus.
func (EnclaveStatus) Schema() schema.Object {
	return schema.Object{Name: "EnclaveStatus", Description: "État constaté d'une Enclave par l'outil qui la crée.",
		Fields: map[string]schema.Field{
			"state": {Description: "up : créée, interfaces en place, pf actif ; failed : création incomplète (error) ; " +
				"unknown : aucun constat (image sans Enclaves, ou création pas encore passée).", Enum: []string{Up, Failed, Unknown}},
			"error": {Description: "Cause de l'échec, pour un humain ; présent avec failed seulement."},
			"interfaces": {Description: "Noms des interfaces de l'Enclave, triés ; absent si l'état est unknown.",
				Items: &ifName},
			"observed_at": {Description: observedAt.Description + " Absent si l'état est unknown."},
		}}
}

// Schema déclare le schéma d'Interface.
func (Interface) Schema() schema.Object {
	return schema.Object{Name: "Interface", Description: "Interface réseau, en lecture seule.",
		Fields: map[string]schema.Field{
			"name":    ifName,
			"enclave": {Description: "Enclave qui porte l'interface."},
			"status":  {Description: "État constaté."},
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
			"link": {Description: "Vrai pour un lien entre Enclaves, créé par la plateforme ; faux pour une interface " +
				"rattachée à l'Enclave."},
			"mac": {Description: "Adresse MAC ; absente si l'interface n'en a pas.", Pattern: `^[0-9a-f]{2}(:[0-9a-f]{2}){5}$`},
			"addresses": {Description: "Adresses et longueur de préfixe.",
				Items: &schema.Field{Description: "Adresse IPv4 ou IPv6 en notation CIDR."}},
			"observed_at": observedAt,
		}}
}
