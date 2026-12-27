// SPDX-License-Identifier: BSD-2-Clause

// Package openapi porte la forme d'un document OpenAPI 3.1, réduite à ce que
// l'API emploie, son écriture stable et un contrôle structurel écrit pour le
// projet (Check), sans dépendance (ADR-0013). Le contenu du document de l'API
// est produit par le paquet api, depuis ses déclarations de routes, et les
// schémas par le paquet schema, depuis les types Go (cloisonos#45, ADR-0041).
package openapi

import (
	"bytes"
	"encoding/json"

	"github.com/Cloison-OS/cloisonos/internal/schema"
)

// Version : version d'OpenAPI du document.
const Version = "3.1.1"

// Dialect : dialecte JSON Schema des schémas (celui d'OpenAPI 3.1 par défaut).
const Dialect = "https://spec.openapis.org/oas/3.1/dialect/base"

// Document est un document OpenAPI 3.1. Les champs sont rendus dans cet ordre ;
// les tables en ordre de clés.
type Document struct {
	OpenAPI           string               `json:"openapi"`
	Info              Info                 `json:"info"`
	JSONSchemaDialect string               `json:"jsonSchemaDialect"`
	Servers           []Server             `json:"servers"`
	Tags              []Tag                `json:"tags,omitempty"`
	Paths             map[string]*PathItem `json:"paths"`
	Components        Components           `json:"components"`
	// BodyLimits : tailles maximales des corps (A32.20), extension propre.
	BodyLimits map[string]int64 `json:"x-cloison-body-limits,omitempty"`
}

// Info décrit l'API.
type Info struct {
	Title       string   `json:"title"`
	Version     string   `json:"version"`
	Summary     string   `json:"summary,omitempty"`
	Description string   `json:"description,omitempty"`
	License     *License `json:"license,omitempty"`
}

// License : licence de l'API.
type License struct {
	Name       string `json:"name"`
	Identifier string `json:"identifier,omitempty"`
}

// Server : base des chemins.
type Server struct {
	URL         string `json:"url"`
	Description string `json:"description,omitempty"`
}

// Tag regroupe des opérations.
type Tag struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

// PathItem porte les opérations d'un chemin.
type PathItem struct {
	Parameters []*Parameter `json:"parameters,omitempty"`
	Get        *Operation   `json:"get,omitempty"`
	Put        *Operation   `json:"put,omitempty"`
	Post       *Operation   `json:"post,omitempty"`
	Delete     *Operation   `json:"delete,omitempty"`
	Patch      *Operation   `json:"patch,omitempty"`
}

// Operations rend les opérations du chemin, par méthode HTTP.
func (p *PathItem) Operations() map[string]*Operation {
	out := map[string]*Operation{}
	for m, o := range map[string]*Operation{"GET": p.Get, "PUT": p.Put, "POST": p.Post, "DELETE": p.Delete, "PATCH": p.Patch} {
		if o != nil {
			out[m] = o
		}
	}
	return out
}

// Set range une opération sous sa méthode ; faux si la méthode n'est pas prévue
// ou déjà prise.
func (p *PathItem) Set(method string, o *Operation) bool {
	slot := map[string]**Operation{"GET": &p.Get, "PUT": &p.Put, "POST": &p.Post, "DELETE": &p.Delete, "PATCH": &p.Patch}[method]
	if slot == nil || *slot != nil {
		return false
	}
	*slot = o
	return true
}

// Operation est une opération (méthode sur un chemin).
type Operation struct {
	OperationID string                `json:"operationId"`
	Summary     string                `json:"summary"`
	Description string                `json:"description,omitempty"`
	Tags        []string              `json:"tags,omitempty"`
	Parameters  []*Parameter          `json:"parameters,omitempty"`
	RequestBody *RequestBody          `json:"requestBody,omitempty"`
	Responses   map[string]*Response  `json:"responses"`
	Security    []SecurityRequirement `json:"security"`
	// MaxBody : taille maximale du corps de la requête, en octets (A32.20).
	MaxBody int64 `json:"x-cloison-max-body,omitempty"`
}

// SecurityRequirement : schémas de sécurité exigés ensemble ; une liste vide
// d'exigences rend l'opération publique.
type SecurityRequirement map[string][]string

// Parameter : paramètre de chemin, de requête ou d'en-tête, ou référence.
type Parameter struct {
	Ref         string         `json:"$ref,omitempty"`
	Name        string         `json:"name,omitempty"`
	In          string         `json:"in,omitempty"`
	Description string         `json:"description,omitempty"`
	Required    bool           `json:"required,omitempty"`
	Schema      *schema.Schema `json:"schema,omitempty"`
}

// RequestBody : corps de la requête.
type RequestBody struct {
	Description string                `json:"description,omitempty"`
	Required    bool                  `json:"required"`
	Content     map[string]*MediaType `json:"content"`
}

// MediaType : schéma d'un type de contenu.
type MediaType struct {
	Schema *schema.Schema `json:"schema"`
}

// Response : réponse d'un statut, ou référence.
type Response struct {
	Ref         string                `json:"$ref,omitempty"`
	Description string                `json:"description,omitempty"`
	Headers     map[string]*Header    `json:"headers,omitempty"`
	Content     map[string]*MediaType `json:"content,omitempty"`
}

// Header : en-tête de réponse, ou référence.
type Header struct {
	Ref         string         `json:"$ref,omitempty"`
	Description string         `json:"description,omitempty"`
	Schema      *schema.Schema `json:"schema,omitempty"`
}

// Components : objets réutilisables.
type Components struct {
	Schemas         map[string]*schema.Schema  `json:"schemas"`
	Responses       map[string]*Response       `json:"responses,omitempty"`
	Parameters      map[string]*Parameter      `json:"parameters,omitempty"`
	Headers         map[string]*Header         `json:"headers,omitempty"`
	SecuritySchemes map[string]*SecurityScheme `json:"securitySchemes"`
}

// SecurityScheme : mode d'authentification.
type SecurityScheme struct {
	Type         string `json:"type"`
	Description  string `json:"description,omitempty"`
	Scheme       string `json:"scheme,omitempty"`
	BearerFormat string `json:"bearerFormat,omitempty"`
	Name         string `json:"name,omitempty"`
	In           string `json:"in,omitempty"`
}

// Marshal écrit le document : indenté, sans échappement HTML, terminé par un
// saut de ligne. Deux appels sur le même document rendent les mêmes octets.
func Marshal(d *Document) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(d); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
