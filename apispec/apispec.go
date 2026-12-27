// SPDX-License-Identifier: BSD-2-Clause

// Package apispec porte la spécification OpenAPI 3.1 de l'API v0, openapi.json,
// versionnée dans le dépôt et embarquée dans cloison-apid, qui la sert à
// GET /api/v0/openapi.json après authentification (A32.21, cloisonos#45).
//
// Le fichier n'est jamais écrit à la main : il est produit depuis le code Go
// (table des routes du paquet api, schémas déclarés à côté des types, paquet
// schema) par
//
//	go generate ./apispec
//
// et le test de conformité du paquet api échoue s'il diffère de ce que produit
// le générateur. Il fait foi pour les schémas (ADR-0038) ; le référentiel des
// routes (dépôt docs), pour les statuts et les arbitrages.
package apispec

import _ "embed"

//go:generate go run ./gen -o openapi.json

// OpenAPIJSON : la spécification, telle que versionnée.
//
//go:embed openapi.json
var OpenAPIJSON []byte
