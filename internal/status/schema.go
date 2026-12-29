// SPDX-License-Identifier: BSD-2-Clause

package status

import (
	"maps"

	"github.com/Cloison-OS/cloisonos/internal/schema"
)

// states : valeurs de l'état global et de celui d'un composant.
var states = []string{Healthy, Degraded, Unhealthy}

// publicFields : champs rendus avec ou sans session.
func publicFields() map[string]schema.Field {
	return map[string]schema.Field{
		"status": {Description: "État global : unhealthy si un composant clé l'est, healthy si tous le sont, degraded sinon. " +
			"Sans session, l'état des Enclaves y compte aussi, sans figurer dans components. " +
			"unhealthy : réponse 503, ou 200 selon le réglage status.unhealthy_code.", Enum: states},
		"name": {Description: "Nom court de l'appliance, jamais le nom complet ; vide si l'hôte n'a pas de nom valide.",
			Pattern: NamePattern, MaxLength: 63},
		"components": {Description: "État des composants."},
	}
}

// Schema déclare le schéma de Public (paquet schema, ADR-0041).
func (Public) Schema() schema.Object {
	return schema.Object{Name: "StatusPublic", Description: "État de santé minimal, rendu sans session (A38.2).",
		Fields: publicFields()}
}

// Schema déclare le schéma de Status.
func (Status) Schema() schema.Object {
	f := map[string]schema.Field{
		"product": {Description: "Nom du produit (os-release NAME) ; vide s'il est illisible."},
		"version": {Description: "Version de l'image (os-release VERSION_ID)."},
		"flavor":  {Description: "Flavor en vigueur : Flex ou Locked (Locked au moindre doute, ADR-0010)."},
		"freebsd": {Description: "Version de FreeBSD (os-release FREEBSD_VERSION)."},
		"time":    {Description: "Heure de l'appliance, UTC, à la seconde."},
		"time_sync": {Description: "Synchronisation de l'horloge par le noyau (ADR-0030).",
			Enum: []string{"synchronized", "unsynchronized", "unknown"}},
		"dns": {Description: "Sonde du résolveur local (ADR-0031)."},
		"machine_id": {Description: "Identifiant de machine (/etc/machine-id), tiré au premier démarrage ; absent s'il est illisible.",
			Pattern: MachineIDPattern},
		"vm_uuid": {Description: "UUID SMBIOS du système : celui de la machine virtuelle chez un hyperviseur ; absent s'il n'est " +
			"pas attribué.", Format: "uuid", Pattern: schema.UUIDPattern},
	}
	maps.Copy(f, publicFields())
	return schema.Object{Name: "Status", Description: "État de l'appliance, en lecture seule, rendu avec une session (A38.2).",
		Fields: f}
}

// Schema déclare le schéma de Components.
func (Components) Schema() schema.Object {
	return schema.Object{Name: "StatusComponents", Description: componentsDescription, Fields: componentFields()}
}

// Schema déclare le schéma de DetailComponents.
func (DetailComponents) Schema() schema.Object {
	f := componentFields()
	f["enclaves"] = schema.Field{Description: "Enclaves : healthy, toutes en place ; degraded, échec récent, ou fichier d'état " +
		"invalide, incomplet ou disparu ; unhealthy, au moins une Enclave en échec depuis 2 min. Absent si l'appliance n'a pas " +
		"d'état des Enclaves (image sans Enclaves).", Enum: states}
	return schema.Object{Name: "StatusDetailComponents", Description: componentsDescription, Fields: f}
}

const componentsDescription = "Composants mesurés, tous clés. unhealthy : défaut du nœud " +
	"lui-même, qui dure depuis 2 min. Une panne extérieure (résolveurs ou serveurs de temps amont, réseau) donne au " +
	"pire degraded, quelle que soit sa durée."

// componentFields : composants rendus avec ou sans session.
func componentFields() map[string]schema.Field {
	return map[string]schema.Field{
		"dns": {Description: "Résolveur local : healthy, réponse validée par DNSSEC ; degraded, réponse non validée, " +
			"résolution en échec ou résolveur muet depuis peu ; unhealthy, résolveur local muet, même sur un nom local, " +
			"depuis 2 min.", Enum: states},
		"ntp": {Description: "Heure : healthy, horloge synchronisée ; degraded, synchronisation absente ou inconnue, ou " +
			"démon de temps arrêté depuis peu ; unhealthy, démon de temps local arrêté depuis 2 min.", Enum: states},
	}
}

// Schema déclare le schéma de DNSResult.
func (DNSResult) Schema() schema.Object {
	return schema.Object{Name: "StatusDNS", Description: "État du résolveur local (ADR-0031).",
		Fields: map[string]schema.Field{
			"state": {Description: "validated : réponse authentifiée DNSSEC ; unvalidated : sans bit AD ; " +
				"failing : résolution en échec (SERVFAIL, refus ou silence), le résolveur local répond ; " +
				"unreachable : le résolveur local ne répond pas.",
				Enum: []string{"validated", "unvalidated", "failing", "unreachable"}},
			"probe": {Description: "Nom résolu par la sonde."},
		}}
}
