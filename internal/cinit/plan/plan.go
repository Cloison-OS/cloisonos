// SPDX-License-Identifier: BSD-2-Clause

// Package plan analyse les données d'un datasource cloud-init (meta-data,
// user-data #cloud-config, network-config v1 et v2, network_data.json) et en tire
// un plan d'initialisation normalisé. Il ne lit aucun fichier et n'applique rien :
// cloison-init l'exécute dans un processus sans privilège, puis contrôle le plan
// reçu (Validate) avant de l'appliquer.
//
// Rien de ce que le plan journalise ne reprend le contenu de user-data : les
// événements portent des noms de clés connues, des codes de refus et des valeurs
// validées (nom d'hôte, interfaces, adresses).
package plan

import (
	"encoding/json"
	"errors"
	"net/netip"
	"path"
	"regexp"
	"strings"

	"github.com/Cloison-OS/cloisonos/internal/cinit/ifsel"
	"github.com/Cloison-OS/cloisonos/internal/naming"
	"github.com/Cloison-OS/cloisonos/internal/netclass"
)

// Tailles maximales des données d'entrée et du plan.
const (
	MaxMetaData      = 64 << 10
	MaxUserData      = 1 << 20
	MaxNetworkConfig = 256 << 10
	MaxFileContent   = 1 << 20 // un fichier de write_files
	MaxWriteFiles    = 64
	MaxCommands      = 256 // par liste (bootcmd, runcmd)
	MaxCommandBytes  = 64 << 10
	MaxInterfaces    = 64
	MaxAddresses     = 64 // par interface
	MaxRoutes        = 256
	MaxEnclaves      = 64
	MaxTunnels       = 1024 // par Enclave
	MaxEvents        = 4096
)

// Sortes de datasource.
const (
	KindNoCloud     = "nocloud"
	KindConfigDrive = "configdrive"
	KindNone        = "none"
)

// NoneInstanceID est l'identifiant d'instance en l'absence de datasource.
const NoneInstanceID = "iid-datasource-none"

// Input porte les données brutes lues sur le datasource.
type Input struct {
	Kind          string `json:"kind"`
	MetaData      []byte `json:"meta_data,omitempty"`
	UserData      []byte `json:"user_data,omitempty"`
	NetworkConfig []byte `json:"network_config,omitempty"` // NoCloud : network-config (YAML)
	NetworkData   []byte `json:"network_data,omitempty"`   // ConfigDrive : network_data.json
}

// Event est un événement d'audit produit par l'analyse.
type Event struct {
	Name  string   `json:"name"`
	Alert bool     `json:"alert,omitempty"`
	KV    []string `json:"kv,omitempty"`
}

// Plan est le résultat de l'analyse.
type Plan struct {
	InstanceID string `json:"instance_id"`
	// Hostname : nom d'hôte validé, vide si aucun n'est fourni.
	Hostname string `json:"hostname,omitempty"`
	// Network : nil si le datasource ne fournit aucune configuration réseau.
	Network *Network `json:"network,omitempty"`
	// NetworkRefused : code du refus si une configuration réseau a été fournie
	// mais refusée. Aucune interface n'est alors configurée.
	NetworkRefused string      `json:"network_refused,omitempty"`
	WriteFiles     []WriteFile `json:"write_files,omitempty"`
	BootCmd        []Command   `json:"bootcmd,omitempty"`
	RunCmd         []Command   `json:"runcmd,omitempty"`
	// Cloison : déclaration du namespace cloison:, nil si absente.
	Cloison *Declaration `json:"cloison,omitempty"`
	// CloisonRefused : code du refus si la déclaration a été fournie mais refusée.
	// Aucune interface n'est alors rattachée.
	CloisonRefused string  `json:"cloison_refused,omitempty"`
	Events         []Event `json:"events,omitempty"`
}

// Network est la configuration réseau normalisée.
type Network struct {
	// Disabled : le datasource demande de ne pas toucher au réseau (config: disabled).
	Disabled   bool           `json:"disabled,omitempty"`
	Interfaces []NetInterface `json:"interfaces,omitempty"`
	// Routes globales (network-config v1, type route).
	Routes []Route `json:"routes,omitempty"`
}

// NetInterface configure une interface, désignée par son nom ou son adresse MAC.
type NetInterface struct {
	ID        string   `json:"id"`
	Name      string   `json:"name,omitempty"`
	MAC       string   `json:"mac,omitempty"`
	DHCP4     bool     `json:"dhcp4,omitempty"`
	Addresses []string `json:"addresses,omitempty"` // adresse/longueur
	Gateway4  string   `json:"gateway4,omitempty"`
	Gateway6  string   `json:"gateway6,omitempty"`
	Routes    []Route  `json:"routes,omitempty"`
	MTU       int      `json:"mtu,omitempty"`
}

// Route est une route statique (jamais la route par défaut, portée par Gateway4/6).
type Route struct {
	To  string `json:"to"`  // préfixe
	Via string `json:"via"` // passerelle
}

// WriteFile est une entrée de write_files.
type WriteFile struct {
	Path    string `json:"path"`
	Content []byte `json:"content"`
	Mode    uint32 `json:"mode"`
	Owner   string `json:"owner"`
	Group   string `json:"group"`
	Append  bool   `json:"append,omitempty"`
}

// Command est une entrée de bootcmd ou runcmd : une ligne pour /bin/sh (Shell) ou
// une liste d'arguments (Argv).
type Command struct {
	Shell string   `json:"shell,omitempty"`
	Argv  []string `json:"argv,omitempty"`
}

// Declaration est le contenu validé du namespace cloison:.
type Declaration struct {
	Enclaves []Enclave `json:"enclaves"`
}

// Enclave est une Enclave déclarée : interfaces à rattacher, tunnels à transmettre à l'API.
type Enclave struct {
	Name       string      `json:"name"`
	Interfaces []Interface `json:"interfaces,omitempty"`
	Tunnels    []Tunnel    `json:"tunnels,omitempty"`
}

// Interface est une interface à rattacher : son sélecteur et ses cases. En JSON, un seul
// objet, comme dans la déclaration : {"byOrder": 0, "block_private_networks": true}.
type Interface struct {
	Selector ifsel.Selector
	Blocks   netclass.Blocks
}

// MarshalJSON réunit le sélecteur et les cases.
func (i Interface) MarshalJSON() ([]byte, error) {
	m := map[string]any{}
	for _, v := range []any{i.Selector, i.Blocks} {
		b, err := json.Marshal(v)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(b, &m); err != nil {
			return nil, err
		}
	}
	return json.Marshal(m)
}

// UnmarshalJSON sépare les cases du sélecteur, seul autre champ admis.
func (i *Interface) UnmarshalJSON(b []byte) error {
	*i = Interface{}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		return err
	}
	for k, v := range m {
		if f := i.Blocks.Field(k); f != nil {
			if err := json.Unmarshal(v, f); err != nil {
				return err
			}
			delete(m, k)
		}
	}
	rest, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return json.Unmarshal(rest, &i.Selector)
}

// Tunnel est une déclaration de tunnel, appliquée par l'API.
type Tunnel struct {
	Name    string `json:"name"`
	Profile string `json:"profile"`
}

// Requests rend les demandes de rattachement de la déclaration, dans l'ordre.
func (d *Declaration) Requests() []ifsel.Request {
	var out []ifsel.Request
	for _, e := range d.Enclaves {
		for _, i := range e.Interfaces {
			out = append(out, ifsel.Request{Enclave: e.Name, Selector: i.Selector, Blocks: i.Blocks})
		}
	}
	return out
}

// TunnelCount rend le nombre de tunnels déclarés.
func (d *Declaration) TunnelCount() int {
	n := 0
	for _, e := range d.Enclaves {
		n += len(e.Tunnels)
	}
	return n
}

// events accumule les événements d'une analyse.
type events struct{ list []Event }

func (e *events) add(alert bool, name string, kv ...string) {
	if len(e.list) >= MaxEvents {
		return
	}
	e.list = append(e.list, Event{Name: name, Alert: alert, KV: kv})
}

func (e *events) info(name string, kv ...string)  { e.add(false, name, kv...) }
func (e *events) alert(name string, kv ...string) { e.add(true, name, kv...) }

// Parse analyse les données d'un datasource. Il ne renvoie pas d'erreur : chaque
// partie refusée est décrite dans le plan et dans ses événements. Un datasource
// sans identifiant d'instance valide donne un plan sans InstanceID.
func Parse(in Input) *Plan {
	p := &Plan{}
	ev := &events{}
	switch in.Kind {
	case KindNoCloud:
		parseNoCloudMeta(in.MetaData, p, ev)
	case KindConfigDrive:
		parseConfigDriveMeta(in.MetaData, p, ev)
	default:
		ev.alert("datasource.refused", "reason", "kind_unknown")
		p.Events = ev.list
		return p
	}
	if p.InstanceID == "" {
		// Sans identifiant d'instance, rien d'autre n'est analysé.
		p.Hostname = ""
		p.Events = ev.list
		return p
	}
	metaHostname := p.Hostname
	p.Hostname = ""
	parseUserData(in.UserData, p, ev)
	if p.Hostname == "" && metaHostname != "" {
		p.Hostname = metaHostname
		ev.info("hostname.accepted", "source", "meta-data", "hostname", p.Hostname)
	}
	switch {
	case in.Kind == KindNoCloud && len(in.NetworkConfig) > 0:
		parseNetworkConfig(in.NetworkConfig, p, ev)
	case in.Kind == KindConfigDrive && len(in.NetworkData) > 0:
		parseNetworkData(in.NetworkData, p, ev)
	}
	p.Events = ev.list
	return p
}

var (
	instanceIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	labelRe      = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	eventNameRe  = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){1,4}$`)
	enclaveRe    = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`)
	profileRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}@[0-9A-Za-z][0-9A-Za-z.-]{0,31}$`)
	accountRe    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}$`)
)

// ValidEnclaveName dit si s a la forme d'un nom d'Enclave (réservés compris).
func ValidEnclaveName(s string) bool { return enclaveRe.MatchString(s) }

// validName : règles de nom de l'API (A32.3, paquet naming), que l'API appliquera
// à la présentation de la déclaration : un nom qu'elle refuserait est refusé dès
// la lecture, plutôt que de laisser la déclaration en attente sans fin.
func validName(s string) bool { return naming.CheckName(s) == nil }

// ValidInstanceID dit si s peut servir d'identifiant d'instance.
func ValidInstanceID(s string) bool { return instanceIDRe.MatchString(s) }

// MaxHostnameLen : longueur maximale du nom d'hôte de l'appliance (décision du
// porteur du 2026-12-27). Le nom est court, sans domaine : le domaine est une
// information gérée à part.
const MaxHostnameLen = 31

// Motifs de refus d'un nom d'hôte (événements hostname.refused et key.refused).
const (
	HostnameInvalid = "invalid"  // caractères ou forme hors RFC 1123
	HostnameFQDN    = "fqdn"     // nom avec domaine : refusé, jamais tronqué
	HostnameTooLong = "too_long" // plus de MaxHostnameLen caractères
)

// CheckHostname valide un nom d'hôte court : un seul label RFC 1123 (lettres,
// chiffres, tirets, sans tiret en tête ni en fin), MaxHostnameLen caractères au
// plus, rendu en minuscules. Un nom complet (avec domaine) est refusé plutôt que
// tronqué au premier label : le nom gardé ne serait pas celui que l'exploitant a
// donné, sans qu'il le sache. why donne le motif du refus.
func CheckHostname(s string) (h, why string) {
	s = strings.ToLower(strings.TrimSuffix(s, "."))
	if s == "" {
		return "", HostnameInvalid
	}
	labels := strings.Split(s, ".")
	for _, l := range labels {
		if !labelRe.MatchString(l) {
			return "", HostnameInvalid
		}
	}
	if len(labels) > 1 {
		return "", HostnameFQDN
	}
	if len(s) > MaxHostnameLen {
		return "", HostnameTooLong
	}
	return s, ""
}

// NormalizeHostname dit si s est un nom d'hôte court valide (CheckHostname) et
// le rend en minuscules.
func NormalizeHostname(s string) (string, bool) {
	h, why := CheckHostname(s)
	return h, why == ""
}

// reservedEnclaves : noms qui prêteraient à confusion (ADR-0025 § 1).
var reservedEnclaves = map[string]bool{"root": true, "console": true, "default": true}

// Validate contrôle un plan reçu du processus d'analyse avant de l'appliquer :
// toute valeur qui entrera dans un fichier de configuration, un chemin ou une
// commande est vérifiée de nouveau, sans faire confiance à l'analyseur.
func (p *Plan) Validate() error {
	if p.InstanceID != "" && !ValidInstanceID(p.InstanceID) {
		return errors.New("plan : identifiant d'instance invalide")
	}
	if p.Hostname != "" {
		if h, ok := NormalizeHostname(p.Hostname); !ok || h != p.Hostname {
			return errors.New("plan : nom d'hôte invalide")
		}
	}
	if p.Network != nil {
		if err := p.Network.validate(); err != nil {
			return err
		}
	}
	if len(p.WriteFiles) > MaxWriteFiles {
		return errors.New("plan : trop de fichiers")
	}
	for _, f := range p.WriteFiles {
		if !validPath(f.Path) || len(f.Content) > MaxFileContent || f.Mode > 0o777 ||
			!accountRe.MatchString(f.Owner) || !accountRe.MatchString(f.Group) {
			return errors.New("plan : entrée write_files invalide")
		}
	}
	for _, list := range [][]Command{p.BootCmd, p.RunCmd} {
		if len(list) > MaxCommands {
			return errors.New("plan : trop de commandes")
		}
		for _, c := range list {
			if !c.valid() {
				return errors.New("plan : commande invalide")
			}
		}
	}
	if p.Cloison != nil {
		if err := p.Cloison.Validate(); err != nil {
			return err
		}
	}
	if len(p.Events) > MaxEvents {
		return errors.New("plan : trop d'événements")
	}
	for _, e := range p.Events {
		if !eventNameRe.MatchString(e.Name) || len(e.KV)%2 != 0 || len(e.KV) > 32 {
			return errors.New("plan : événement invalide")
		}
		for i := 0; i < len(e.KV); i += 2 {
			if safeKey(e.KV[i]) != e.KV[i] || len(e.KV[i+1]) > 256 {
				return errors.New("plan : événement invalide")
			}
		}
	}
	return nil
}

func (c Command) valid() bool {
	switch {
	case c.Shell != "" && len(c.Argv) == 0:
		return len(c.Shell) <= MaxCommandBytes && !strings.ContainsRune(c.Shell, 0)
	case c.Shell == "" && len(c.Argv) > 0:
		total := 0
		for _, a := range c.Argv {
			total += len(a)
			if strings.ContainsRune(a, 0) {
				return false
			}
		}
		return c.Argv[0] != "" && total <= MaxCommandBytes && len(c.Argv) <= 1024
	}
	return false
}

// validPath : chemin absolu, déjà nettoyé, sans octet nul, hors de la racine seule.
func validPath(s string) bool {
	return len(s) > 1 && len(s) <= 1023 && s[0] == '/' && path.Clean(s) == s && !strings.ContainsRune(s, 0)
}

func (n *Network) validate() error {
	if len(n.Interfaces) > MaxInterfaces || len(n.Routes) > MaxRoutes {
		return errors.New("plan : configuration réseau trop grande")
	}
	seen := make(map[string]bool)
	for _, i := range n.Interfaces {
		if (i.Name == "") == (i.MAC == "") {
			return errors.New("plan : interface sans désignation unique")
		}
		if i.Name != "" && !ifsel.ValidName(i.Name) {
			return errors.New("plan : nom d'interface invalide")
		}
		if i.MAC != "" {
			if m, ok := ifsel.NormalizeMAC(i.MAC); !ok || m != i.MAC {
				return errors.New("plan : adresse MAC invalide")
			}
		}
		if seen[i.Name+"|"+i.MAC] {
			return errors.New("plan : interface configurée deux fois")
		}
		seen[i.Name+"|"+i.MAC] = true
		if len(i.Addresses) > MaxAddresses || len(i.Routes) > MaxRoutes {
			return errors.New("plan : configuration réseau trop grande")
		}
		for _, a := range i.Addresses {
			if _, ok := ParseAddress(a); !ok {
				return errors.New("plan : adresse invalide")
			}
		}
		if i.Gateway4 != "" {
			if g, ok := parseGateway(i.Gateway4); !ok || !g.Is4() {
				return errors.New("plan : passerelle IPv4 invalide")
			}
		}
		if i.Gateway6 != "" {
			if g, ok := parseGateway(i.Gateway6); !ok || !g.Is6() {
				return errors.New("plan : passerelle IPv6 invalide")
			}
		}
		if i.MTU != 0 && (i.MTU < 576 || i.MTU > 9216) {
			return errors.New("plan : MTU invalide")
		}
		if err := validateRoutes(i.Routes); err != nil {
			return err
		}
	}
	return validateRoutes(n.Routes)
}

func validateRoutes(rs []Route) error {
	for _, r := range rs {
		to, err := netip.ParsePrefix(r.To)
		via, ok := parseGateway(r.Via)
		if err != nil || !ok || to.Masked() != to || to.Bits() == 0 || to.Addr().Is4() != via.Is4() {
			return errors.New("plan : route invalide")
		}
	}
	return nil
}

// ParseAddress analyse une adresse d'interface « adresse/longueur ». L'adresse doit
// être une adresse d'hôte utilisable, sans zone, hors formes IPv4 transportées en IPv6.
func ParseAddress(s string) (netip.Prefix, bool) {
	p, err := netip.ParsePrefix(s)
	if err != nil || p.String() != s {
		return netip.Prefix{}, false
	}
	a := p.Addr()
	if a.Is4In6() || a.IsUnspecified() || a.IsMulticast() || a.IsLoopback() || p.Bits() == 0 {
		return netip.Prefix{}, false
	}
	return p, true
}

// parseGateway analyse une passerelle : adresse sans zone, sous sa forme canonique.
func parseGateway(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil || a.String() != s || a.Zone() != "" || a.Is4In6() || a.IsUnspecified() || a.IsMulticast() || a.IsLoopback() {
		return netip.Addr{}, false
	}
	return a, true
}

// Validate contrôle une déclaration cloison: (forme des noms, sélecteurs, doublons).
func (d *Declaration) Validate() error {
	if len(d.Enclaves) > MaxEnclaves {
		return &Error{Code: "too_many_enclaves"}
	}
	names := make(map[string]bool)
	for _, e := range d.Enclaves {
		if !enclaveRe.MatchString(e.Name) || reservedEnclaves[e.Name] || !validName(e.Name) {
			return &Error{Code: "enclave_name_invalid"}
		}
		if names[e.Name] {
			return &Error{Code: "enclave_duplicate"}
		}
		names[e.Name] = true
		if e.Name == ifsel.System && (len(e.Interfaces) > 0 || len(e.Tunnels) > 0) {
			return &Error{Code: "system_has_no_network"}
		}
		if len(e.Interfaces) > MaxInterfaces || len(e.Tunnels) > MaxTunnels {
			return &Error{Code: "enclave_too_large"}
		}
		for _, i := range e.Interfaces {
			if err := i.Selector.Validate(); err != nil {
				return &Error{Code: err.Error()}
			}
		}
		tn := make(map[string]bool)
		for _, t := range e.Tunnels {
			if !validName(t.Name) {
				return &Error{Code: "tunnel_name_invalid"}
			}
			if !profileRe.MatchString(t.Profile) {
				return &Error{Code: "tunnel_profile_invalid"}
			}
			if tn[t.Name] {
				return &Error{Code: "tunnel_duplicate"}
			}
			tn[t.Name] = true
		}
	}
	return nil
}
