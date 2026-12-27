// SPDX-License-Identifier: BSD-2-Clause

package openapi

import "testing"

// Le contrôle structurel refuse un document faux (le document de l'API, lui, est
// contrôlé par le test de conformité du paquet api).
func TestCheckRejects(t *testing.T) {
	for name, doc := range map[string]string{
		"version":          `{"openapi":"3.0.3","info":{"title":"t","version":"1"},"paths":{}}`,
		"champ inconnu":    `{"openapi":"3.1.1","info":{"title":"t","version":"1"},"paths":{},"autre":1}`,
		"référence":        `{"openapi":"3.1.1","info":{"title":"t","version":"1"},"paths":{"/a":{"get":{"operationId":"a","summary":"a","security":[],"responses":{"200":{"$ref":"#/components/responses/X"}}}}}}`,
		"paramètre absent": `{"openapi":"3.1.1","info":{"title":"t","version":"1"},"paths":{"/a/{x}":{"get":{"operationId":"a","summary":"a","security":[],"responses":{"200":{"description":"d"}}}}}}`,
		"objet ouvert":     `{"openapi":"3.1.1","info":{"title":"t","version":"1"},"paths":{},"components":{"schemas":{"A":{"type":"object"}}}}`,
		"sécurité absente": `{"openapi":"3.1.1","info":{"title":"t","version":"1"},"paths":{"/a":{"get":{"operationId":"a","summary":"a","responses":{"200":{"description":"d"}}}}}}`,
		"schéma inconnu":   `{"openapi":"3.1.1","info":{"title":"t","version":"1"},"paths":{"/a":{"get":{"operationId":"a","summary":"a","security":[{"x":[]}],"responses":{"200":{"description":"d"}}}}}}`,
		"clé":              `{"openapi":"3.1.1","info":{"title":"t","version":"1"},"paths":{},"components":{"schemas":{"A":{"type":"object","additionalProperties":false,"properties":{"Nom":{"type":"string"}}}}}}`,
		"motif":            `{"openapi":"3.1.1","info":{"title":"t","version":"1"},"paths":{},"components":{"schemas":{"A":{"type":"string","pattern":"(["}}}}`,
		"statut":           `{"openapi":"3.1.1","info":{"title":"t","version":"1"},"paths":{"/a":{"get":{"operationId":"a","summary":"a","security":[],"responses":{"20":{"description":"d"}}}}}}`,
	} {
		if Check([]byte(doc)) == nil {
			t.Errorf("%s : document faux accepté", name)
		}
	}
}

func TestCheckAccepts(t *testing.T) {
	doc := `{"openapi":"3.1.1","info":{"title":"t","version":"1"},"paths":{"/a/{x}":{"get":{"operationId":"a",
		"summary":"a","security":[],"parameters":[{"name":"x","in":"path","required":true,"schema":{"type":"string"}}],
		"responses":{"200":{"description":"d","content":{"application/json":{"schema":{"$ref":"#/components/schemas/A"}}}}}}}},
		"components":{"schemas":{"A":{"type":"object","additionalProperties":false,"required":["n"],
		"properties":{"n":{"type":"integer","minimum":0,"maximum":3}}}}}}`
	if err := Check([]byte(doc)); err != nil {
		t.Fatal(err)
	}
}
