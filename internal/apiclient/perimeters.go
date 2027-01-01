// SPDX-License-Identifier: BSD-2-Clause

package apiclient

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"

	"github.com/Cloison-OS/cloisonos/internal/apiv0"
)

// Perimeter est un élément de GET /api/v0/enclaves/{enclave}/perimeters.
type Perimeter struct {
	ID   uint32 `json:"id"`
	UUID string `json:"uuid"` // vide : inconnu de l'API (default)
	Name string `json:"name"`
	Spec struct {
		Description string `json:"description"`
		Bindings    []struct {
			Tunnel         string   `json:"tunnel"`
			RemotePrefixes []string `json:"remote_prefixes"`
		} `json:"bindings"`
		Exposures []struct {
			Interface string `json:"interface"`
			Local     string `json:"local"`
			Binat     string `json:"binat"`
		} `json:"exposures"`
		Policies []struct {
			From     string `json:"from"`
			To       string `json:"to"`
			Services []struct {
				Protocol string   `json:"protocol"`
				Ports    []string `json:"ports"`
			} `json:"services"`
		} `json:"policies"`
	} `json:"spec"`
	Status struct {
		ReadOnly    bool         `json:"read_only"`
		Application *Application `json:"application"`
		Refused     int64        `json:"refused_packets"`
	} `json:"status"`
	Meta struct {
		Version int `json:"version"`
	} `json:"meta"`
}

// PerimeterDeletion : ce que couperait la suppression d'un Perimeter.
type PerimeterDeletion struct {
	Bindings    []string `json:"bindings"`
	Interfaces  []string `json:"interfaces"`
	Connections int64    `json:"connections"`
}

// Route est une route automatique d'un Perimeter.
type Route struct {
	FIB       int    `json:"fib"`
	To        string `json:"to"`
	Interface string `json:"interface"`
}

func perimetersPath(enclave string) string {
	return apiv0.PathEnclaves + "/" + url.PathEscape(enclave) + "/perimeters"
}

// Perimeters rend ceux d'une Enclave, default compris.
func (c *Client) Perimeters(ctx context.Context, token, enclave string) ([]Perimeter, []byte, error) {
	return list[Perimeter](ctx, c, perimetersPath(enclave), token)
}

// Perimeter rend un Perimeter.
func (c *Client) Perimeter(ctx context.Context, token, enclave, ref string) (Perimeter, []byte, error) {
	var p Perimeter
	raw, err := c.get(ctx, perimetersPath(enclave)+"/"+url.PathEscape(ref), token, &p)
	return p, raw, err
}

// PerimeterAutomatic rend les règles et les routes que la plateforme déduit d'un Perimeter.
func (c *Client) PerimeterAutomatic(ctx context.Context, token, enclave, ref string) ([]Rule, []Route, []byte, error) {
	var a struct {
		Rules  []Rule  `json:"rules"`
		Routes []Route `json:"routes"`
	}
	raw, err := c.get(ctx, perimetersPath(enclave)+"/"+url.PathEscape(ref)+"/automatic", token, &a)
	return a.Rules, a.Routes, raw, err
}

// CreatePerimeter crée un Perimeter ; dry : essai, rien n'est écrit.
func (c *Client) CreatePerimeter(ctx context.Context, token, enclave string, in any, dry bool) (Perimeter, []byte, error) {
	var p Perimeter
	path := perimetersPath(enclave)
	if dry {
		path += "?dry_run=true"
	}
	raw, err := c.do(ctx, http.MethodPost, path, token, in, http.StatusOK, http.StatusCreated)
	if err == nil && json.Unmarshal(raw, &p) != nil {
		err = fmt.Errorf("réponse de %s illisible", apiv0.Base+path)
	}
	return p, raw, err
}

// SetPerimeter modifie les champs donnés ; les autres restent inchangés.
func (c *Client) SetPerimeter(ctx context.Context, token, enclave, ref string, in any, dry bool) (Perimeter, []byte, error) {
	var p Perimeter
	raw, err := c.patch(ctx, perimetersPath(enclave)+"/"+url.PathEscape(ref), token, in, dry, &p)
	return p, raw, err
}

// DeletePerimeter supprime un Perimeter. dry : rien n'est supprimé, la réponse dit ce qui
// serait coupé.
func (c *Client) DeletePerimeter(ctx context.Context, token, enclave, ref string, dry bool) (PerimeterDeletion, []byte, error) {
	var d PerimeterDeletion
	raw, err := c.write(ctx, http.MethodDelete, perimetersPath(enclave)+"/"+url.PathEscape(ref), token, nil, dry, &d)
	return d, raw, err
}
