// SPDX-License-Identifier: BSD-2-Clause

package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/apiv0"
	"github.com/Cloison-OS/cloisonos/internal/enclaves"
	"github.com/Cloison-OS/cloisonos/internal/naming"
	"github.com/Cloison-OS/cloisonos/internal/netapply"
	"github.com/Cloison-OS/cloisonos/internal/netclass"
)

// Alias de la plateforme et cases des interfaces (ADR-0037, cloisonos#39) : seules
// écritures de configuration de l'API v0.
//
//   - Un objet se modifie avec l'ETag de sa lecture (If-Match) : deux modifications ne
//     s'écrasent jamais en silence.
//   - ?dry_run=true contrôle tout et n'écrit rien.
//   - La configuration est enregistrée, puis appliquée (paquet netapply). Un échec
//     d'application ne l'annule pas : la réponse le dit (status.application).
//   - Toute modification va à l'audit, refus compris.

// applyWait borne l'attente de l'application, sous le délai d'écriture d'une réponse
// (15 s) : au-delà, la réponse dit pending.
const applyWait = 8 * time.Second

// alias est un alias de la plateforme, vu d'une Enclave.
type alias struct {
	Name        string      `json:"name"`
	Description string      `json:"description"`
	Shared      bool        `json:"shared"`
	ReadOnly    bool        `json:"read_only"`
	Spec        aliasSpec   `json:"spec"`
	Status      aliasStatus `json:"status"`
}

type aliasSpec struct {
	Members []string `json:"members"`
}

type aliasStatus struct {
	Computed    bool                  `json:"computed"`
	Modified    bool                  `json:"modified"`
	Application *enclaves.Application `json:"application,omitempty"`
}

type aliasList struct {
	Items      []alias `json:"items"`
	NextCursor string  `json:"next_cursor,omitempty"`
}

type aliasPatch struct {
	Spec  *aliasPatchSpec `json:"spec,omitempty"`
	Reset bool            `json:"reset,omitempty"`
}

type aliasPatchSpec struct {
	Members []string `json:"members"`
}

// etag rend l'étiquette d'un objet : son nom et ce qui s'y modifie, rien de constaté.
func etag(name string, spec any) string {
	b, _ := json.Marshal([]any{name, spec})
	h := sha256.Sum256(b)
	return `"` + hex.EncodeToString(h[:16]) + `"`
}

func aliasTag(a netclass.Alias) string { return etag(a.Name, a.Members) }

// bare rend une étiquette sans ses guillemets, pour l'audit.
func bare(tag string) string { return strings.Trim(tag, `"`) }

// precondition compare If-Match à l'étiquette de l'objet (RFC 9110 § 13.1.1,
// comparaison forte).
func precondition(r *http.Request, tag string) error {
	v := r.Header.Values("If-Match")
	if len(v) == 0 {
		return &problem{code: apiv0.CodePreconditionRequired, detail: "En-tête If-Match exigé : l'ETag de l'objet lu."}
	}
	for _, t := range strings.Split(strings.Join(v, ","), ",") {
		if t = strings.TrimSpace(t); t == tag || t == "*" {
			return nil
		}
	}
	return &problem{code: apiv0.CodePreconditionFailed, detail: "Objet modifié depuis sa lecture : le relire, puis recommencer."}
}

// network rend le relevé de la configuration ; nil : 503 écrit.
func (s *Server) network(w http.ResponseWriter) *netapply.View {
	if s.Network != nil {
		if v, err := s.Network.View(); err == nil {
			return v
		}
	}
	writeProblem(w, apiv0.CodeConfigUnavailable, "Configuration réseau illisible, et aucune appliquée depuis le démarrage.")
	return nil
}

// application rend l'état d'application (iface vide : toutes les interfaces).
func (s *Server) application(v *netapply.View, iface string) *enclaves.Application {
	state, detail := s.Network.Application(v, iface)
	if state == "" {
		return nil
	}
	return &enclaves.Application{State: state, Detail: detail}
}

// toAlias rend un alias tel que le voit l'Enclave d'identifiant id.
func toAlias(v *netapply.View, a netclass.Alias, id uint32, app *enclaves.Application) alias {
	if a.Members == nil {
		a.Members = []string{}
	}
	out := alias{Name: a.Name, Description: a.Description, Shared: a.Shared, ReadOnly: id != 0 || !a.Editable,
		Spec: aliasSpec{a.Members}, Status: aliasStatus{Computed: a.Computed, Modified: v.Modified(a.Name)}}
	if a.Editable {
		out.Status.Application = app
	}
	return out
}

func (s *Server) listAliases(w http.ResponseWriter, r *http.Request, a authed) {
	limit, after, ok := page(w, r, "a")
	if !ok {
		return
	}
	e := s.enclave(w, r)
	if e == nil {
		return
	}
	v := s.network(w)
	if v == nil {
		return
	}
	all, app := []alias{}, s.application(v, "")
	for _, al := range v.Policy.Aliases.List() {
		if e.ID == 0 || al.Shared {
			all = append(all, toAlias(v, al, e.ID, app))
		}
	}
	slices.SortFunc(all, func(a, b alias) int { return strings.Compare(a.Name, b.Name) })
	var resp aliasList
	resp.Items, resp.NextCursor = cut(all, "a", after, limit, func(a alias) string { return a.Name })
	writeJSON(w, http.StatusOK, resp)
}

var aliasName = regexp.MustCompile(aliasPattern)

// aliasRef lit la désignation d'un alias. Ceux de la plateforme n'ont ni UUID ni
// identifiant : ces formes, bien écrites, n'en désignent aucun.
func aliasRef(w http.ResponseWriter, r *http.Request) (string, bool) {
	v := r.PathValue("alias")
	if aliasName.MatchString(v) {
		return v, true
	}
	want, ok := ref(w, "alias", v, naming.MaxID)
	return want.String(), ok
}

func findAlias(v *netapply.View, name string, id uint32) (netclass.Alias, error) {
	a, ok := v.Policy.Aliases.Get(name)
	if !ok || (id != 0 && !a.Shared) {
		return a, &problem{code: apiv0.CodeNotFound, detail: "Alias inconnu."}
	}
	return a, nil
}

func (s *Server) getAlias(w http.ResponseWriter, r *http.Request, a authed) {
	if _, ok := query(w, r); !ok {
		return
	}
	name, ok := aliasRef(w, r)
	if !ok {
		return
	}
	e := s.enclave(w, r)
	if e == nil {
		return
	}
	v := s.network(w)
	if v == nil {
		return
	}
	al, err := findAlias(v, name, e.ID)
	if err != nil {
		writeUpdateError(w, err, "")
		return
	}
	w.Header().Set("ETag", aliasTag(al))
	writeJSON(w, http.StatusOK, toAlias(v, al, e.ID, s.application(v, "")))
}

func (s *Server) patchAlias(rw http.ResponseWriter, r *http.Request, a authed) {
	w, done := s.changing(rw, r, a, "network.alias", "enclave", r.PathValue("enclave"), "alias", r.PathValue("alias"))
	defer done()
	dry, ok := dryRun(w, r)
	if !ok {
		return
	}
	name, ok := aliasRef(w, r)
	if !ok {
		return
	}
	e := s.enclave(w, r)
	if e == nil || s.network(w) == nil {
		return
	}
	req := received[aliasPatch](r)
	pointer, members := "#/reset", []string(nil)
	if req.Spec != nil {
		pointer, members = "#/spec/members", req.Spec.Members
	}
	var old netclass.Alias
	v, err := s.Network.Update(dry, func(v *netapply.View, c *netclass.Config) error {
		var err error
		if old, err = findAlias(v, name, e.ID); err != nil {
			return err
		}
		if e.ID != 0 {
			return &problem{code: apiv0.CodeReadOnly, detail: "Alias de system : il ne se modifie que depuis l'Enclave system."}
		}
		if !old.Editable {
			return &problem{code: apiv0.CodeReadOnly, detail: "Alias en lecture seule : contenu fixé ou calculé par la plateforme."}
		}
		if err := precondition(r, aliasTag(old)); err != nil {
			return err
		}
		if (req.Spec != nil) == req.Reset {
			return &problem{code: apiv0.CodeInvalidField, detail: "spec, ou reset à true : l'un des deux.",
				fields: []apiv0.FieldError{{Pointer: "#/reset", Detail: "spec, ou reset à true : l'un des deux"}}}
		}
		c.SetAlias(name, members)
		return nil
	})
	if err != nil {
		var no *netclass.Refusal
		if errors.As(err, &no) {
			// Le membre reçu n'est jamais rendu : son rang suffit.
			if i := slices.Index(members, no.Member); no.Alias == name && no.Member != "" && i >= 0 {
				pointer += "/" + strconv.Itoa(i)
			}
			detail := no.Err.Error()
			if no.Alias != name {
				detail += " (" + no.Alias + ")"
			}
			err = invalidField(pointer, detail)
		}
		writeUpdateError(w, err, pointer)
		return
	}
	now, _ := v.Policy.Aliases.Get(name)
	w.kv = append(w.kv, "members", strconv.Itoa(len(now.Members)), "added", diff(now.Members, old.Members),
		"removed", diff(old.Members, now.Members), "from", bare(aliasTag(old)), "to", bare(aliasTag(now)))
	var app *enclaves.Application
	if v = s.applied(r, dry, v); !dry {
		app = s.application(v, "")
	}
	w.Header().Set("ETag", aliasTag(now))
	writeJSON(w, http.StatusOK, toAlias(v, now, 0, app))
}

// applied attend l'application d'une modification, puis relit la configuration : une
// autre a pu suivre, et c'est la dernière qui s'applique.
func (s *Server) applied(r *http.Request, dry bool, v *netapply.View) *netapply.View {
	if dry {
		return v
	}
	s.Network.Wait(r.Context(), applyWait)
	if last, err := s.Network.View(); err == nil {
		return last
	}
	return v
}

// blocks complète des interfaces par leurs cases, si elles sont connues.
func (s *Server) blocks(list []enclaves.Interface) {
	if s.Network == nil {
		return
	}
	v, err := s.Network.View()
	if err != nil {
		return // l'interface reste lisible ; spec manque
	}
	for n := range list {
		s.withBlocks(v, &list[n], false)
	}
}

func (s *Server) withBlocks(v *netapply.View, i *enclaves.Interface, dry bool) {
	spec, ok := interfaceSpec(v, i.Name)
	if !ok || i.Status.EnclaveLink {
		return
	}
	i.Spec = spec
	if !dry {
		i.Status.Application = s.application(v, i.Name)
	}
	addressingStatus(v, i, dry)
	if i.Spec.Public && i.Spec.Private {
		i.Status.Warnings = append(i.Status.Warnings, enclaves.Warning{Code: enclaves.WarnPublicAndPrivate,
			Detail: "Réseaux publics et privés refusés ensemble : l'interface n'accepte presque plus aucune source."})
	}
	if !i.Spec.Private && slices.ContainsFunc(i.Status.Addresses, func(a string) bool {
		p, err := netip.ParsePrefix(a)
		return err == nil && v.Policy.Aliases.Public(p.Addr())
	}) {
		i.Status.Warnings = append(i.Status.Warnings, enclaves.Warning{Code: enclaves.WarnPrivateSources,
			Detail: "Interface à adresse publique qui accepte les sources privées."})
	}
}

func toSpec(b netclass.Blocks) *enclaves.InterfaceSpec {
	return &enclaves.InterfaceSpec{Public: b.Refuses(netclass.Public), PublicExt: b.Refuses(netclass.PublicExt),
		Private: b.Refuses(netclass.Private), PrivateExt: b.Refuses(netclass.PrivateExt), Bogon: b.Refuses(netclass.Bogon)}
}

func (s *Server) patchInterface(rw http.ResponseWriter, r *http.Request, a authed) {
	req := received[interfacePatch](r)
	s.changeInterface(rw, r, a, req.Spec, req.Confirm)
}

func (s *Server) putInterface(rw http.ResponseWriter, r *http.Request, a authed) {
	s.changeInterface(rw, r, a, received[interfacePut](r).Spec.patch(), false)
}

// changeInterface applique spec aux cases et à l'adressage d'une interface, ou confirme un
// changement d'adresse.
func (s *Server) changeInterface(rw http.ResponseWriter, r *http.Request, a authed, spec *interfacePatchSpec, confirmed bool) {
	w, done := s.changing(rw, r, a, "network.interface", "interface", r.PathValue("interface"))
	defer done()
	dry, ok := dryRun(w, r)
	if !ok {
		return
	}
	found := s.iface(w, r)
	if found == nil || s.network(w) == nil {
		return
	}
	i := &found[0]
	var old *enclaves.InterfaceSpec
	change := ""
	v, err := s.Network.Update(dry, func(v *netapply.View, c *netclass.Config) error {
		if i.Status.EnclaveLink {
			return &problem{code: apiv0.CodeReadOnly, detail: "Lien entre Enclaves : créé par la plateforme, il ne se modifie pas."}
		}
		var ok bool
		if old, ok = interfaceSpec(v, i.Name); !ok {
			return &problem{code: apiv0.CodeConfigUnavailable, detail: "Configuration de l'interface inconnue : rien de publié depuis le démarrage."}
		}
		if err := precondition(r, etag(i.Name, old)); err != nil {
			return err
		}
		if (spec != nil) == confirmed {
			return invalidField("#/spec", "spec, ou confirm à true : l'un des deux")
		}
		if confirmed {
			return confirm(r, v, c, i.Name)
		}
		blocks := spec.blocks()
		if _, touched := spec.addressing(netclass.Addressing{}); !touched && blocks == (netclass.Blocks{}) {
			return invalidField("#/spec", "au moins un champ attendu")
		}
		if blocks != (netclass.Blocks{}) {
			c.SetBlocks(i.Name, blocks)
		}
		var err error
		change, err = changeAddressing(v, c, i.Name, spec)
		return err
	})
	if err != nil {
		writeUpdateError(w, err, "#/spec")
		return
	}
	now, _ := interfaceSpec(v, i.Name)
	tag := etag(i.Name, now)
	nb, _ := v.Blocks(i.Name)
	w.kv = append(w.kv, "refused", nb.Refused(), "before", refusedBlocks(old), "from", bare(etag(i.Name, old)), "to", bare(tag))
	if confirmed {
		w.kv = append(w.kv, "addressing", "confirmed")
	}
	if change != "" {
		w.kv = append(w.kv, "change", change, "dhcp4", strconv.FormatBool(now.IPv4.DHCP), "ipv4", strings.Join(now.IPv4.Addresses, ","),
			"gateway4", now.IPv4.Gateway, "ipv6", strings.Join(now.IPv6.Addresses, ","), "gateway6", now.IPv6.Gateway)
	}
	last := s.applied(r, dry, v)
	s.withBlocks(last, i, dry)
	i.Spec = now
	w.Header().Set("ETag", tag)
	writeJSON(w, http.StatusOK, i)
}

// refusedBlocks rend les classes que refuse spec, pour l'audit.
func refusedBlocks(s *enclaves.InterfaceSpec) string {
	return netclass.Blocks{Public: &s.Public, PublicExt: &s.PublicExt, Private: &s.Private, PrivateExt: &s.PrivateExt, Bogon: &s.Bogon}.Refused()
}

// rules rend les règles publiées d'une Enclave (id < 0 : de toutes), dans l'ordre
// d'évaluation ; nil si rien n'est publié depuis le démarrage.
func (s *Server) rules(w http.ResponseWriter, id int) ([]automaticRule, bool) {
	if s.Network == nil {
		return nil, true
	}
	n, err := s.Network.Network()
	if err != nil {
		writeProblem(w, apiv0.CodeEnclavesUnavailable, "Règles publiées illisibles ou invalides.")
		return nil, false
	}
	if n == nil {
		return nil, true
	}
	out, order := []automaticRule{}, map[uint32]int{}
	for _, r := range n.Rules {
		if (id >= 0 && uint32(id) != r.Enclave) || int(r.Enclave) >= len(enclaves.Defaults) {
			continue
		}
		order[r.Enclave]++
		out = append(out, automaticRule{Enclave: enclaves.EnclaveRef{ID: r.Enclave, Name: enclaves.Defaults[r.Enclave]},
			Order: order[r.Enclave], Section: r.Section, Origin: r.Origin, Reason: r.Reason, Interface: r.Interface,
			Text: r.Text, ReadOnly: true})
	}
	return out, true
}

// changeWriter relève le code d'un refus (problem.write), pour l'audit.
type changeWriter struct {
	http.ResponseWriter
	refused string
	kv      []string // ce qu'ajoute une modification acceptée
}

func (w *changeWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// changing porte une modification à l'audit : <event>.changed ou <event>.refused, à
// l'appel de done.
func (s *Server) changing(rw http.ResponseWriter, r *http.Request, a authed, event string, object ...string) (*changeWriter, func()) {
	w := &changeWriter{ResponseWriter: rw}
	return w, func() {
		kv := append([]string{"user", a.sess.User, "origin", origin(r)}, object...)
		if r.URL.Query().Get(paramDryRun) == "true" {
			kv = append(kv, "dry_run", "true")
		}
		if w.refused != "" {
			s.Audit.Event(event+".refused", append(kv, "code", w.refused)...)
			return
		}
		s.Audit.Event(event+".changed", append(kv, w.kv...)...)
	}
}

// dryRun lit le seul paramètre d'une écriture.
func dryRun(w http.ResponseWriter, r *http.Request) (dry, ok bool) {
	q, ok := query(w, r, paramDryRun)
	if !ok {
		return false, false
	}
	v := q.Get(paramDryRun)
	if q.Has(paramDryRun) && v != "true" && v != "false" {
		writeProblem(w, apiv0.CodeInvalidParameter, "Paramètre de requête invalide.",
			apiv0.FieldError{Parameter: paramDryRun, Detail: "true ou false attendu"})
		return false, false
	}
	return v == "true", true
}

func invalidField(pointer, detail string) *problem {
	return &problem{code: apiv0.CodeInvalidField, detail: "Champ " + pointer + " refusé : " + detail + ".",
		fields: []apiv0.FieldError{{Pointer: pointer, Detail: detail}}}
}

// writeUpdateError rend le refus d'une modification ; pointer : champ qui la porte.
func writeUpdateError(w http.ResponseWriter, err error, pointer string) {
	var p *problem
	switch {
	case errors.As(err, &p):
	case errors.Is(err, netapply.ErrNotSaved):
		log.Printf("configuration réseau : %v", err)
		p = &problem{code: apiv0.CodeConfigUnavailable, detail: "Configuration réseau non enregistrée."}
	case errors.Is(err, netapply.ErrUnavailable):
		p = &problem{code: apiv0.CodeConfigUnavailable, detail: "Configuration réseau indisponible."}
	default: // la configuration entière dépasse ses bornes
		p = invalidField(pointer, "configuration enregistrée trop longue")
	}
	p.write(w)
}

// diff rend ce qui est dans a et pas dans b ; l'audit tronque une longue liste.
func diff(a, b []string) string {
	var out []string
	for _, m := range a {
		if !slices.Contains(b, m) {
			out = append(out, m)
		}
	}
	if len(out) > 1 {
		return fmt.Sprintf("%d:%s", len(out), strings.Join(out, ","))
	}
	return strings.Join(out, ",")
}
