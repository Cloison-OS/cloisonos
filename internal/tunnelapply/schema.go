// SPDX-License-Identifier: BSD-2-Clause

package tunnelapply

import (
	"github.com/Cloison-OS/cloisonos/internal/naming"
	"github.com/Cloison-OS/cloisonos/internal/schema"
)

// Contraintes communes : identifiant d'un objet à ancre pf (16 bits, A32.4) et
// UUID rendu en forme longue minuscule (A32.2).
var (
	anchorID = schema.Field{Min: schema.Int(0), Max: schema.Int(int64(naming.MaxAnchorID))}
	uuidOut  = schema.Field{Format: "uuid", Pattern: schema.UUIDPattern}
)

func with(f schema.Field, description string) schema.Field { f.Description = description; return f }

// Schema déclare le schéma de Parent (paquet schema, ADR-0041).
func (Parent) Schema() schema.Object {
	return schema.Object{Name: "AutomaticParent", Description: "Parent d'objets automatiques (ADR-0034) : un tunnel, " +
		"avec ses alias et ses règles en lecture seule.",
		Fields: map[string]schema.Field{
			"id":      with(anchorID, "Identifiant numérique du tunnel."),
			"uuid":    with(uuidOut, "UUID du tunnel."),
			"kind":    {Description: "Nature du parent.", Enum: []string{"tunnel"}},
			"name":    {Description: "Nom affiché du tunnel."},
			"enclave": {Description: "Enclave du tunnel."},
			"any":     {Description: "Mode ANY (remote « * », ADR-0034)."},
			"peers": {Description: "Pairs désignés par un nom DNS et leur résolution ; absent s'il n'y en a pas.",
				MaxItems: 1000},
			"objects": {Description: "Objets automatiques du tunnel.", MaxItems: 1000},
		}}
}

// Schema déclare le schéma d'Object.
func (Object) Schema() schema.Object {
	return schema.Object{Name: "AutomaticObject", Description: "Objet automatique (alias ou règle pf), en lecture seule, " +
		"rattaché à son parent.",
		Fields: map[string]schema.Field{
			"kind":          {Description: "alias : table pf ; rule : règle pf.", Enum: []string{"alias", "rule"}},
			"name":          {Description: "Nom de la table, ou texte pf de la règle."},
			"description":   {Description: "Description de l'objet."},
			"anchor":        {Description: "Ancre pf, en identifiants numériques : cloison/enclaves/<id>/tunnels/<id>…"},
			"managed_by":    with(uuidOut, "UUID du parent."),
			"managed_by_id": with(anchorID, "Identifiant numérique du parent."),
			"read_only":     {Description: "Toujours vrai : l'objet ne se modifie que par son parent."},
			"entries": {Description: "Contenu déclaré de l'alias des sources ; absent pour une règle.",
				MaxItems: 1000, Items: &schema.Field{Description: "Adresse ou préfixe."}},
		}}
}

// Schema déclare le schéma de PeerName.
func (PeerName) Schema() schema.Object {
	return schema.Object{Name: "AutomaticPeer", Description: "Pair désigné par un nom DNS : dernière résolution.",
		Fields: map[string]schema.Field{
			"name": {Description: "Nom DNS du pair."},
			"addresses": {Description: "Adresses résolues.", MaxItems: 1000,
				Items: &schema.Field{Description: "Adresse IPv4 ou IPv6."}},
			"resolved_at":        {Description: "Dernière résolution réussie, UTC."},
			"next_resolution_at": {Description: "Prochaine résolution prévue, UTC."},
			"failures":           {Description: "Échecs depuis la dernière réussite.", Min: schema.Int(0)},
			"stale":              {Description: "Panne installée : une alerte a été émise."},
		}}
}

// Schema déclare le schéma d'EnclaveRef.
func (EnclaveRef) Schema() schema.Object {
	return schema.Object{Name: "EnclaveRef", Description: "Enclave, sous ses trois désignations.",
		Fields: map[string]schema.Field{
			"id":   with(anchorID, "Identifiant numérique de l'Enclave."),
			"uuid": with(uuidOut, "UUID de l'Enclave."),
			"name": {Description: "Nom de l'Enclave."},
		}}
}
