// SPDX-License-Identifier: BSD-2-Clause

package api

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/apiv0"
	"github.com/Cloison-OS/cloisonos/internal/enclaves"
	"github.com/Cloison-OS/cloisonos/internal/enclavestate"
	"github.com/Cloison-OS/cloisonos/internal/naming"
	"github.com/Cloison-OS/cloisonos/internal/netapply"
	"github.com/Cloison-OS/cloisonos/internal/netclass"
	"github.com/Cloison-OS/cloisonos/internal/schema"
)

// Perimeters (ADR-0005) : l'API contrôle et enregistre un Perimeter d'un bloc ; cloison-enclave,
// root, le contrôle de nouveau et l'applique aussitôt. Un corps désigne tunnels et
// interfaces par leur nom ou leur UUID ; l'enregistrement garde l'UUID, la réponse rend le nom.

type perimeter struct {
	ID     uint32          `json:"id"`
	UUID   string          `json:"uuid,omitempty"`
	Name   string          `json:"name"`
	Spec   perimeterSpec   `json:"spec"`
	Status perimeterStatus `json:"status"`
	Meta   *objectMeta     `json:"meta,omitempty"`
}

type perimeterSpec struct {
	Description string              `json:"description,omitempty"`
	Bindings    []netclass.Binding  `json:"bindings"`
	Exposures   []netclass.Exposure `json:"exposures"`
	Policies    []netclass.Allow    `json:"policies"`
}

type perimeterStatus struct {
	ReadOnly    bool                  `json:"read_only"`
	Application *enclaves.Application `json:"application,omitempty"`
	Refused     int64                 `json:"refused_packets"`
}

type objectMeta struct {
	Version   int       `json:"version"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type perimeterList struct {
	Items      []perimeter `json:"items"`
	NextCursor string      `json:"next_cursor,omitempty"`
}

// perimeterDeletion : ce que couperait une suppression.
type perimeterDeletion struct {
	Bindings    []string `json:"bindings"`
	Interfaces  []string `json:"interfaces"`
	Connections int64    `json:"connections"`
}

// perimeterAutomatic : ce que la plateforme déduit d'un Perimeter.
type perimeterAutomatic struct {
	Rules  []automaticRule  `json:"rules"`
	Routes []automaticRoute `json:"routes"`
}

type automaticRoute struct {
	FIB       int    `json:"fib"`
	To        string `json:"to"`
	Interface string `json:"interface"`
}

type perimeterCreate struct {
	Name string           `json:"name"`
	ID   *uint32          `json:"id,omitempty"`
	Spec perimeterSpecPut `json:"spec"`
}

type perimeterPut struct {
	Name string           `json:"name"`
	Spec perimeterSpecPut `json:"spec"`
}

type perimeterSpecPut struct {
	Description string          `json:"description,omitempty"`
	Bindings    []bindingInput  `json:"bindings"`
	Exposures   []exposureInput `json:"exposures"`
	Policies    []allowInput    `json:"policies"`
}

type perimeterPatch struct {
	Name *string             `json:"name,omitempty"`
	Spec *perimeterSpecPatch `json:"spec,omitempty"`
}

type perimeterSpecPatch struct {
	Description *string         `json:"description,omitempty"`
	Bindings    []bindingInput  `json:"bindings,omitempty"`
	Exposures   []exposureInput `json:"exposures,omitempty"`
	Policies    []allowInput    `json:"policies,omitempty"`
}

// Éléments reçus : mêmes champs que ceux de netclass, sous un autre nom de schéma.
type bindingInput struct {
	Tunnel         string   `json:"tunnel"`
	Mode           string   `json:"mode,omitempty"`
	RemotePrefixes []string `json:"remote_prefixes,omitempty"`
}

type exposureInput struct {
	Interface string `json:"interface"`
	Local     string `json:"local"`
	Binat     string `json:"binat,omitempty"`
}

type allowInput struct {
	From     string         `json:"from"`
	To       string         `json:"to"`
	Services []serviceInput `json:"services"`
}

type serviceInput struct {
	Protocol string   `json:"protocol"`
	Ports    []string `json:"ports,omitempty"`
}

func (s perimeterSpecPut) patch() *perimeterSpecPatch {
	return &perimeterSpecPatch{&s.Description, s.Bindings, s.Exposures, s.Policies}
}

// apply reporte la modification sur p ; un champ absent garde sa valeur. Une désignation qui ne
// mène à rien reste telle quelle : le contrôle la refusera à son rang.
func (s *perimeterSpecPatch) apply(p *netclass.Perimeter, site *netclass.Site) {
	if s == nil {
		return
	}
	if s.Description != nil {
		p.Description = *s.Description
	}
	if s.Bindings != nil {
		p.Bindings = []netclass.Binding{}
		for _, b := range s.Bindings {
			if r, err := naming.ParseRef(b.Tunnel, naming.MaxAnchorID); err == nil {
				if i := slices.IndexFunc(site.Tunnels, func(t netclass.Tunnel) bool { return r.Matches(t.ID, t.UUID, t.Name) }); i >= 0 {
					b.Tunnel = site.Tunnels[i].UUID
				}
			}
			if b.Mode == netclass.ModeShared {
				b.Mode = "" // valeur par défaut
			}
			p.Bindings = append(p.Bindings, netclass.Binding(b))
		}
	}
	if s.Exposures != nil {
		p.Exposures = []netclass.Exposure{}
		for _, e := range s.Exposures {
			if r, err := naming.ParseRef(e.Interface, naming.MaxID); err == nil && r.Kind != naming.ByID {
				if i := slices.IndexFunc(site.LANs, func(l netclass.LAN) bool { return r.Matches(0, l.UUID, l.Name) }); i >= 0 {
					e.Interface = site.LANs[i].UUID
				}
			}
			p.Exposures = append(p.Exposures, netclass.Exposure(e))
		}
	}
	if s.Policies != nil {
		p.Policies = []netclass.Allow{}
		for _, a := range s.Policies {
			out := netclass.Allow{From: a.From, To: a.To, Services: []netclass.Service{}}
			for _, v := range a.Services {
				out.Services = append(out.Services, netclass.Service(v))
			}
			p.Policies = append(p.Policies, out)
		}
	}
}

func perimeterTag(p *netclass.Perimeter) string { return etag(p.UUID, p.Version) }

// toPerimeter rend un Perimeter enregistré, tunnels et interfaces par leur nom. Un objet
// disparu garde son UUID. dry : essai, sans état d'application.
func toPerimeter(v *netapply.View, site *netclass.Site, p *netclass.Perimeter, dry bool) perimeter {
	state, detail, seen := v.Perimeter(p)
	out := perimeter{ID: p.ID, UUID: p.UUID, Name: p.Name, Status: perimeterStatus{Refused: int64(seen.Refused)},
		Spec: perimeterSpec{p.Description, slices.Clone(p.Bindings), slices.Clone(p.Exposures), p.Policies},
		Meta: &objectMeta{p.Version, p.CreatedAt, p.UpdatedAt}}
	if !dry {
		out.Status.Application = &enclaves.Application{State: state, Detail: detail}
	}
	for i := range out.Spec.Bindings {
		b := &out.Spec.Bindings[i]
		b.Mode = netclass.ModeShared
		if t := site.Tunnel(b.Tunnel); t != nil {
			b.Tunnel = t.Name
		}
	}
	for i := range out.Spec.Exposures {
		if l := site.LAN(out.Spec.Exposures[i].Interface); l != nil {
			out.Spec.Exposures[i].Interface = l.Name
		}
	}
	return out
}

// defaultOf rend le Perimeter default d'une Enclave : vide, rien n'y passe.
func defaultOf(v *netapply.View, enclave uint32) perimeter {
	out := perimeter{Name: netclass.DefaultPerimeter, Status: perimeterStatus{ReadOnly: true},
		Spec: perimeterSpec{Bindings: []netclass.Binding{}, Exposures: []netclass.Exposure{}, Policies: []netclass.Allow{}}}
	for _, o := range v.Net.Perimeters {
		if o.Enclave == enclave && o.ID == 0 {
			out.UUID, out.Status.Refused, out.Status.Application = o.UUID, int64(o.Refused), &enclaves.Application{State: o.State}
		}
	}
	return out
}

// perimeters rend l'Enclave du chemin et le relevé ; nil : refus écrit.
func (s *Server) perimeters(w http.ResponseWriter, r *http.Request) (*enclaves.Enclave, *netapply.View) {
	e := s.enclave(w, r)
	if e == nil {
		return nil, nil
	}
	v := s.network(w)
	if v != nil && v.Net == nil {
		writeProblem(w, apiv0.CodeConfigUnavailable, "Tunnels et interfaces inconnus : rien de publié depuis le démarrage.")
		return nil, nil
	}
	if v == nil {
		return nil, nil
	}
	return e, v
}

func (s *Server) listPerimeters(w http.ResponseWriter, r *http.Request, a authed) {
	limit, after, ok := page(w, r, "p")
	if !ok {
		return
	}
	e, v := s.perimeters(w, r)
	if e == nil {
		return
	}
	c, site := v.Policy.Config(), v.Site(e.ID)
	all := []perimeter{defaultOf(v, e.ID)}
	for _, p := range c.EnclavePerimeters(e.ID) {
		all = append(all, toPerimeter(v, site, &p, false))
	}
	var resp perimeterList
	resp.Items, resp.NextCursor = cut(all, "p", after, limit, func(p perimeter) string { return fmt.Sprintf("%05d", p.ID) })
	writeJSON(w, http.StatusOK, resp)
}

// findPerimeter rend le Perimeter que désigne le chemin ; nil sans erreur : default.
func findPerimeter(v *netapply.View, c *netclass.Config, enclave uint32, want naming.Ref) (*netclass.Perimeter, error) {
	if d := defaultOf(v, enclave); want.Matches(0, d.UUID, d.Name) {
		return nil, nil
	}
	if p := c.Perimeter(enclave, want); p != nil {
		return p, nil
	}
	return nil, &problem{code: apiv0.CodeNotFound, detail: "Perimeter inconnu."}
}

// perimeterRead lit ce que désigne le chemin ; ok faux : refus écrit, p nil : default.
func (s *Server) perimeterRead(w http.ResponseWriter, r *http.Request) (e *enclaves.Enclave, v *netapply.View, p *netclass.Perimeter, ok bool) {
	if _, ok := query(w, r); !ok {
		return nil, nil, nil, false
	}
	want, ok := ref(w, "perimeter", r.PathValue("perimeter"), naming.MaxAnchorID)
	if !ok {
		return nil, nil, nil, false
	}
	if e, v = s.perimeters(w, r); e == nil {
		return nil, nil, nil, false
	}
	c := v.Policy.Config()
	p, err := findPerimeter(v, &c, e.ID, want)
	if err != nil {
		writeUpdateError(w, err, "")
		return nil, nil, nil, false
	}
	return e, v, p, true
}

func (s *Server) getPerimeter(w http.ResponseWriter, r *http.Request, a authed) {
	e, v, p, ok := s.perimeterRead(w, r)
	switch {
	case !ok:
	case p == nil:
		writeJSON(w, http.StatusOK, defaultOf(v, e.ID))
	default:
		w.Header().Set("ETag", perimeterTag(p))
		writeJSON(w, http.StatusOK, toPerimeter(v, v.Site(e.ID), p, false))
	}
}

// originPerimeters : règles que le jeu principal pose pour default (enclavectl).
const originPerimeters = "perimeters"

func (s *Server) perimeterAutomatic(w http.ResponseWriter, r *http.Request, a authed) {
	e, v, p, ok := s.perimeterRead(w, r)
	if !ok {
		return
	}
	out := perimeterAutomatic{Rules: []automaticRule{}, Routes: []automaticRoute{}}
	if p == nil {
		all, ok := s.rules(w, int(e.ID))
		if !ok {
			return
		}
		for _, l := range all {
			if l.Origin == originPerimeters {
				out.Rules = append(out.Rules, l)
			}
		}
		writeJSON(w, http.StatusOK, out)
		return
	}
	site := v.Site(e.ID)
	for i, l := range site.Rules(p) {
		out.Rules = append(out.Rules, automaticRule{Enclave: enclaves.EnclaveRef{ID: e.ID, Name: e.Name}, Order: i + 1, Section: "filter",
			Origin: originPerimeters, Reason: l.Reason, Interface: l.Interface, Text: l.Text, ReadOnly: true})
	}
	for _, t := range site.Routes(p) {
		out.Routes = append(out.Routes, automaticRoute{t.FIB, t.To.String(), t.Interface})
	}
	writeJSON(w, http.StatusOK, out)
}

// checkPerimeter contrôle p en entier, avec les autres Perimeters de c.
func checkPerimeter(site *netclass.Site, c *netclass.Config, p *netclass.Perimeter) error {
	if err := naming.CheckName(p.Name); err != nil {
		if errors.Is(err, naming.ErrReserved) {
			return &problem{code: apiv0.CodeReservedName, detail: "Mot réservé : il ne nomme aucun objet.",
				fields: []apiv0.FieldError{{Pointer: "#/name", Detail: "mot réservé"}}}
		}
		return invalidField("#/name", "minuscules, chiffres, « - » et « _ », commence par une lettre, 31 caractères au plus")
	}
	taken := func(pointer, detail string) error {
		return &problem{code: apiv0.CodeAlreadyExists, detail: "Déjà pris dans l'Enclave.", fields: []apiv0.FieldError{{Pointer: pointer, Detail: detail}}}
	}
	if p.Name == netclass.DefaultPerimeter {
		return taken("#/name", "nom du Perimeter de l'Enclave")
	}
	others := slices.DeleteFunc(c.EnclavePerimeters(p.Enclave), func(o netclass.Perimeter) bool { return o.UUID == p.UUID })
	for _, o := range others {
		if o.Name == p.Name {
			return taken("#/name", "nom d'un autre Perimeter")
		}
		if o.ID == p.ID {
			return taken("#/id", "identifiant d'un autre Perimeter")
		}
	}
	if len(others) >= netclass.MaxPerimeters {
		return &problem{code: apiv0.CodeLimitExceeded, detail: fmt.Sprintf("%d Perimeters au plus par Enclave.", netclass.MaxPerimeters)}
	}
	err := site.Check(p, others)
	var no *netclass.PerimeterRefusal
	if !errors.As(err, &no) {
		return err
	}
	pointer := "#/spec" + no.Pointer
	switch no.Kind {
	case netclass.RefusedConflict:
		return &problem{code: apiv0.CodeConflict, detail: "Le Perimeter se heurte à un autre objet : " + no.Detail + ".",
			fields: []apiv0.FieldError{{Pointer: pointer, Detail: no.Detail}}}
	case netclass.RefusedLimit:
		return &problem{code: apiv0.CodeLimitExceeded, detail: "Perimeter trop grand : " + no.Detail + "."}
	}
	return invalidField(pointer, no.Detail)
}

// audited rend ce qu'une modification acceptée dit à l'audit.
func (p perimeter) audited() []string {
	var b, e []string
	for _, v := range p.Spec.Bindings {
		b = append(b, v.Tunnel+":"+strings.Join(v.RemotePrefixes, "+"))
	}
	for _, v := range p.Spec.Exposures {
		e = append(e, v.Interface+":"+v.Local+"="+v.Binat)
	}
	return []string{"name", p.Name, "id", strconv.Itoa(int(p.ID)), "version", strconv.Itoa(p.Meta.Version), "bindings", strings.Join(b, ","),
		"exposures", strings.Join(e, ","), "policies", strconv.Itoa(len(p.Spec.Policies))}
}

func (s *Server) createPerimeter(rw http.ResponseWriter, r *http.Request, a authed) {
	w, done := s.changing(rw, r, a, "network.perimeter", "enclave", r.PathValue("enclave"), "action", "create")
	defer done()
	dry, ok := dryRun(w, r)
	if !ok {
		return
	}
	e, v := s.perimeters(w, r)
	if e == nil {
		return
	}
	req := received[perimeterCreate](r)
	now := time.Now().UTC().Truncate(time.Second)
	p := netclass.Perimeter{Enclave: e.ID, UUID: naming.NewUUID(now), Name: req.Name, Version: 1, CreatedAt: now, UpdatedAt: now}
	v, err := s.Network.Update(dry, func(v *netapply.View, c *netclass.Config) error {
		if e.Name == enclavestate.System || e.Name == enclavestate.Mgmt {
			return &problem{code: apiv0.CodeReadOnly, detail: "Cette Enclave n'a que son Perimeter default."}
		}
		if req.ID != nil {
			p.ID = *req.ID
		} else {
			for p.ID = 1; slices.ContainsFunc(c.Perimeters, func(o netclass.Perimeter) bool { return o.Enclave == e.ID && o.ID == p.ID }); p.ID++ {
			}
		}
		site := v.Site(e.ID)
		req.Spec.patch().apply(&p, site)
		if err := checkPerimeter(site, c, &p); err != nil {
			return err
		}
		c.Perimeters = append(c.Perimeters, p)
		return nil
	})
	if err != nil {
		writeUpdateError(w, err, "#/spec")
		return
	}
	out := toPerimeter(v, v.Site(e.ID), &p, dry)
	w.kv = out.audited()
	w.Header().Set("ETag", perimeterTag(&p))
	if dry {
		writeJSON(w, http.StatusOK, out)
		return
	}
	w.Header().Set("Location", apiv0.Base+strings.NewReplacer("{enclave}", e.Name, "{perimeter}", p.UUID).Replace(apiv0.PathPerimeter))
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) patchPerimeter(rw http.ResponseWriter, r *http.Request, a authed) {
	req := received[perimeterPatch](r)
	s.changePerimeter(rw, r, a, req.Name, req.Spec)
}

func (s *Server) putPerimeter(rw http.ResponseWriter, r *http.Request, a authed) {
	req := received[perimeterPut](r)
	s.changePerimeter(rw, r, a, &req.Name, req.Spec.patch())
}

// editPerimeter trouve dans c le Perimeter à modifier, et contrôle qu'il peut l'être.
func editPerimeter(r *http.Request, v *netapply.View, c *netclass.Config, enclave uint32, want naming.Ref) (*netclass.Perimeter, error) {
	p, err := findPerimeter(v, c, enclave, want)
	switch {
	case err != nil:
		return nil, err
	case p == nil:
		return nil, &problem{code: apiv0.CodeReadOnly, detail: "Le Perimeter default est en lecture seule : tout y est refusé."}
	}
	return p, precondition(r, perimeterTag(p))
}

func (s *Server) changePerimeter(rw http.ResponseWriter, r *http.Request, a authed, name *string, spec *perimeterSpecPatch) {
	w, done := s.changing(rw, r, a, "network.perimeter", "enclave", r.PathValue("enclave"), "perimeter", r.PathValue("perimeter"), "action", "update")
	defer done()
	dry, ok := dryRun(w, r)
	if !ok {
		return
	}
	want, ok := ref(w, "perimeter", r.PathValue("perimeter"), naming.MaxAnchorID)
	if !ok {
		return
	}
	e, v := s.perimeters(w, r)
	if e == nil {
		return
	}
	var now netclass.Perimeter
	v, err := s.Network.Update(dry, func(v *netapply.View, c *netclass.Config) error {
		p, err := editPerimeter(r, v, c, e.ID, want)
		if err != nil {
			return err
		}
		if name == nil && (spec == nil || reflect.DeepEqual(*spec, perimeterSpecPatch{})) {
			return invalidField("#/spec", "au moins un champ attendu")
		}
		now = *p
		if name != nil {
			now.Name = *name
		}
		site := v.Site(e.ID)
		spec.apply(&now, site)
		if err := checkPerimeter(site, c, &now); err != nil {
			return err
		}
		if !reflect.DeepEqual(now, *p) {
			now.Version, now.UpdatedAt = now.Version+1, time.Now().UTC().Truncate(time.Second)
			*p = now
		}
		return nil
	})
	if err != nil {
		writeUpdateError(w, err, "#/spec")
		return
	}
	out := toPerimeter(v, v.Site(e.ID), &now, dry)
	w.kv = out.audited()
	w.Header().Set("ETag", perimeterTag(&now))
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) deletePerimeter(rw http.ResponseWriter, r *http.Request, a authed) {
	w, done := s.changing(rw, r, a, "network.perimeter", "enclave", r.PathValue("enclave"), "perimeter", r.PathValue("perimeter"), "action", "delete")
	defer done()
	dry, ok := dryRun(w, r)
	if !ok {
		return
	}
	want, ok := ref(w, "perimeter", r.PathValue("perimeter"), naming.MaxAnchorID)
	if !ok {
		return
	}
	e, v := s.perimeters(w, r)
	if e == nil {
		return
	}
	var old netclass.Perimeter
	v, err := s.Network.Update(dry, func(v *netapply.View, c *netclass.Config) error {
		p, err := editPerimeter(r, v, c, e.ID, want)
		if err != nil {
			return err
		}
		old = *p
		c.Perimeters = slices.DeleteFunc(c.Perimeters, func(o netclass.Perimeter) bool { return o.UUID == old.UUID })
		return nil
	})
	if err != nil {
		writeUpdateError(w, err, "")
		return
	}
	out := toPerimeter(v, v.Site(e.ID), &old, true)
	w.kv = out.audited()
	if !dry {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	_, _, seen := v.Perimeter(&old)
	gone := perimeterDeletion{Bindings: []string{}, Interfaces: []string{}, Connections: int64(seen.Connections)}
	for _, b := range out.Spec.Bindings {
		gone.Bindings = append(gone.Bindings, b.Tunnel)
	}
	for _, x := range out.Spec.Exposures {
		if !slices.Contains(gone.Interfaces, x.Interface) {
			gone.Interfaces = append(gone.Interfaces, x.Interface)
		}
	}
	writeJSON(w, http.StatusOK, gone)
}

// keeps refuse un adressage qui ferait sortir un Perimeter des réseaux de l'interface.
func keeps(v *netapply.View, c *netclass.Config, enclave uint32, name string, a netclass.Addressing) error {
	i, _ := v.Net.Find(name)
	by, err := v.Site(enclave).Readdress(i.UUID, a, c.EnclavePerimeters(enclave))
	if err == nil {
		return nil
	}
	why := err.Error()
	var no *netclass.PerimeterRefusal
	if errors.As(err, &no) {
		why = no.Detail
	}
	return &problem{code: apiv0.CodeConflict, detail: "Adressage refusé : un Perimeter emploie cette interface.",
		fields: []apiv0.FieldError{{Pointer: "#/spec", Detail: "Perimeter " + by + " : " + why}}}
}

// exposing rend les noms des Perimeters qui exposent une interface.
func exposing(v *netapply.View, name string) (out []string) {
	i, ok := v.Net.Find(name)
	c := v.Policy.Config()
	for _, p := range c.EnclavePerimeters(i.Enclave) {
		if ok && p.Cites(i.UUID) {
			out = append(out, p.Name)
		}
	}
	return out
}

// Schémas.

func perimeterFields(extra map[string]schema.Field) map[string]schema.Field {
	out := maps.Clone(netclass.PerimeterSpecFields)
	maps.Copy(out, extra)
	return out
}

var perimeterName = schema.Field{Description: "Nom, unique dans l'Enclave.", MinLength: 1, MaxLength: naming.MaxNameLen}

func (perimeter) Schema() schema.Object {
	return schema.Object{Name: "Perimeter", Description: "Population : d'où elle vient, ce qu'elle peut joindre, par quels services (ADR-0005). " +
		"Tout le reste est refusé.", Fields: map[string]schema.Field{
		"id":     {Description: "Identifiant numérique ; 0 : default.", Min: schema.Int(0), Max: schema.Int(int64(naming.MaxAnchorID))},
		"uuid":   {Description: "UUID v7 ; absent de default tant qu'il n'est pas connu.", Pattern: schema.UUIDPattern},
		"name":   {Description: "Nom, unique dans l'Enclave."},
		"spec":   {Description: "Ce qui se modifie."},
		"status": {Description: "Constat."},
		"meta":   {Description: "Version et dates ; absent de default."},
	}}
}

func (perimeterSpec) Schema() schema.Object {
	return schema.Object{Name: "PerimeterSpec", Description: "Déclaration d'un Perimeter.", Fields: perimeterFields(nil)}
}

func (perimeterStatus) Schema() schema.Object {
	return schema.Object{Name: "PerimeterStatus", Description: "Constat sur un Perimeter.", Fields: map[string]schema.Field{
		"read_only": {Description: "Vrai pour default."},
		"application": {Description: "applied : règles et routes en place ; pending : enregistré, appliqué en quelques secondes, dans la minute au plus tard ; failed : rien n'en est " +
			"en place (detail), rejoué chaque minute. Absent d'un essai (dry_run)."},
		"refused_packets": {Description: "Paquets refusés depuis l'application. default : paquets des tunnels et des réseaux locaux " +
			"vers les adresses de l'appliance.", Min: schema.Int(0)},
	}}
}

func (objectMeta) Schema() schema.Object {
	return schema.Object{Name: "ObjectMeta", Description: "Vie d'un objet.", Fields: map[string]schema.Field{
		"version":    {Description: "Version, augmentée à chaque changement.", Min: schema.Int(1)},
		"created_at": {Description: "Création, UTC."},
		"updated_at": {Description: "Dernier changement, UTC."},
	}}
}

func (perimeterList) Schema() schema.Object {
	return schema.Object{Name: "PerimeterList", Description: "Perimeters, triés par identifiant.", Fields: map[string]schema.Field{
		"items": {Description: "Perimeters de la page.", MaxItems: maxLimit}, "next_cursor": nextCursorField,
	}}
}

func (perimeterDeletion) Schema() schema.Object {
	return schema.Object{Name: "PerimeterDeletion", Description: "Ce que couperait la suppression.", Fields: map[string]schema.Field{
		"bindings":    {Description: "Tunnels cités ; ils restent montés."},
		"interfaces":  {Description: "Interfaces exposées."},
		"connections": {Description: "Connexions en cours au dernier relevé.", Min: schema.Int(0)},
	}}
}

func (perimeterAutomatic) Schema() schema.Object {
	return schema.Object{Name: "PerimeterAutomatic", Description: "Ce que la plateforme déduit d'un Perimeter.", Fields: map[string]schema.Field{
		"rules":  {Description: "Règles pf, dans l'ordre d'évaluation.", MaxItems: 65536},
		"routes": {Description: "Routes, dans la table de chaque interface exposée."},
	}}
}

func (automaticRoute) Schema() schema.Object {
	return schema.Object{Name: "AutomaticRoute", Description: "Route vers une interface.", Fields: map[string]schema.Field{
		"fib":       {Description: "Table de routage.", Min: schema.Int(0)},
		"to":        {Description: "Réseau de destination, en notation CIDR."},
		"interface": {Description: "Interface de sortie."},
	}}
}

func (perimeterCreate) Schema() schema.Object {
	return schema.Object{Name: "PerimeterCreate", Description: "Perimeter à créer.", Fields: map[string]schema.Field{
		"name": perimeterName,
		"id":   {Description: "Identifiant numérique ; absent : le plus petit libre.", Min: schema.Int(1), Max: schema.Int(int64(naming.MaxAnchorID))},
		"spec": {Description: "Déclaration, en entier."},
	}}
}

func (perimeterPut) Schema() schema.Object {
	return schema.Object{Name: "PerimeterPut", Description: "Remplacement d'un Perimeter.", Fields: map[string]schema.Field{
		"name": perimeterName, "spec": {Description: "Déclaration, en entier."}}}
}

func (perimeterSpecPut) Schema() schema.Object {
	return schema.Object{Name: "PerimeterSpecPut", Description: "Déclaration, en entier.", Fields: perimeterFields(nil)}
}

func (perimeterPatch) Schema() schema.Object {
	return schema.Object{Name: "PerimeterPatch", Description: "Modification d'un Perimeter : un champ absent garde sa valeur.", Fields: map[string]schema.Field{
		"name": perimeterName, "spec": {Description: "Champs à modifier ; un tableau est remplacé en entier."}}}
}

func (perimeterSpecPatch) Schema() schema.Object {
	return schema.Object{Name: "PerimeterSpecPatch", Description: "Champs à modifier.", Fields: perimeterFields(nil)}
}

func (bindingInput) Schema() schema.Object {
	return schema.Object{Name: "BindingInput", Description: "Source : tunnel désigné par son nom, son UUID ou son identifiant.", Fields: netclass.BindingFields}
}

func (exposureInput) Schema() schema.Object {
	return schema.Object{Name: "ExposureInput", Description: "Réseau exposé : interface désignée par son nom ou son UUID.", Fields: netclass.ExposureFields}
}

func (allowInput) Schema() schema.Object {
	return schema.Object{Name: "AllowInput", Description: "Autorisation.", Fields: netclass.AllowFields}
}

func (serviceInput) Schema() schema.Object {
	return schema.Object{Name: "ServiceInput", Description: "Service.", Fields: netclass.ServiceFields}
}
