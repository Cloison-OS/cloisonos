// SPDX-License-Identifier: BSD-2-Clause

package status

import "github.com/Cloison-OS/cloisonos/internal/schema"

// Schema déclare le schéma de Status (paquet schema, ADR-0041).
func (Status) Schema() schema.Object {
	return schema.Object{Name: "Status", Description: "État de l'appliance, en lecture seule. " +
		"Forme revue par A38.2 (référentiel des routes, § 7 ; cloisonos#57).",
		Fields: map[string]schema.Field{
			"product": {Description: "Nom du produit (os-release NAME) ; vide s'il est illisible."},
			"version": {Description: "Version de l'image (os-release VERSION_ID)."},
			"flavor":  {Description: "Flavor en vigueur : Flex ou Locked (Locked au moindre doute, ADR-0010)."},
			"freebsd": {Description: "Version de FreeBSD (os-release FREEBSD_VERSION)."},
			"time":    {Description: "Heure de l'appliance, UTC, à la seconde."},
			"time_sync": {Description: "Synchronisation de l'horloge par le noyau (ADR-0030).",
				Enum: []string{"synchronized", "unsynchronized", "unknown"}},
			"dns": {Description: "Sonde du résolveur local (ADR-0031)."},
		}}
}

// Schema déclare le schéma de DNSResult.
func (DNSResult) Schema() schema.Object {
	return schema.Object{Name: "StatusDNS", Description: "État du résolveur local (ADR-0031).",
		Fields: map[string]schema.Field{
			"state": {Description: "validated : réponse authentifiée DNSSEC ; unvalidated : sans bit AD ; " +
				"failing : SERVFAIL ou refus ; unreachable : aucune réponse.",
				Enum: []string{"validated", "unvalidated", "failing", "unreachable"}},
			"probe": {Description: "Nom résolu par la sonde."},
		}}
}
