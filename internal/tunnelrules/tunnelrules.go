// SPDX-License-Identifier: BSD-2-Clause

// Package tunnelrules dérive, de l'intention déclarée d'un tunnel IPsec, ses règles
// de pare-feu automatiques (ADR-0034) : ouvertures de la couche chiffrée côté
// Enclave, alias des sources, limites du mode ANY, Port Forward, et règle de la
// sonde dans le Perimeter default.
//
// Le paquet ne fait que calculer : il produit le texte pf de chaque ancre, les
// arguments de pfctl pour la charger, et la liste des objets « Automatiques »
// (alias et règles en lecture seule, rattachés à l'UUID du tunnel parent). Il
// n'exécute rien ; l'application revient à un helper privilégié.
//
// Le nom affiché du tunnel n'entre jamais tel quel dans le texte pf : seuls l'UUID
// validé, des adresses analysées et des noms de table réduits à [a-z0-9_] y
// figurent. Un nom de tunnel ne peut donc pas injecter de règle.
package tunnelrules

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Role du tunnel : le mode ANY n'est admis que pour une terminaison nomade.
type Role string

const (
	SiteToSite Role = "site-to-site"
	Nomad      Role = "nomad"
)

// Transport explicite de la terminaison (ADR-0019) : UDP (ESP, IKE 500 et 4500)
// ou TCP (RFC 9329, cloison-ikev2-tcpd), sans repli.
type Transport string

const (
	UDP Transport = "udp"
	TCP Transport = "tcp"
)

// Ports IKE (RFC 7296, RFC 3948) et IKE/ESP sur TCP (RFC 9329).
const (
	portIKE     = 500
	portNATT    = 4500
	portTCPIKE  = 4500
	maxTableLen = 31 // PF_TABLE_NAME_SIZE (32) moins le NUL final
)

// MaxAnchorLen : longueur maximale du chemin d'une ancre chargée par pfctl -a, qui
// copie le chemin entier dans un nom de 64 octets (PF_ANCHOR_NAME_SIZE). Relevé
// sur FreeBSD 15.2 : à 64 caractères, « pfctl: pfctl_rules: strlcpy ».
const MaxAnchorLen = 63

// Limite du nombre d'ancres de pf (set limit anchors), 512 par défaut sous
// FreeBSD 15.2. Chaque tunnel en consomme deux (tunnel et sonde).
const (
	DefaultAnchorLimit = 512
	// MaxAnchorLimit : plafond de la limite relevée (ADR-0034, révision du
	// 2026-12-24, § 3) ; au-delà, la déclaration est refusée. Environ 8 000 tunnels
	// par Enclave.
	MaxAnchorLimit = 16384
	// anchorMargin : ancres hors tunnels. Sept nœuds fixes (cloison, enclaves,
	// l'Enclave, tunnels, perimeters, le Perimeter default, probes), plus une
	// réserve : pf ne supprime une ancre vidée qu'à sa purge suivante, et le banc
	// refuse la 506e ancre sous une limite de 512.
	anchorMargin = 7 + 25
	anchorStep   = 512
)

// AnchorLimit renvoie la limite d'ancres à demander à pf pour n tunnels dans une
// Enclave : DefaultAnchorLimit tant qu'elle suffit, sinon le multiple de 512
// supérieur. Au-delà de MaxAnchorLimit, la déclaration est refusée.
func AnchorLimit(n int) (int, error) {
	need := 2*n + anchorMargin
	limit := (need + anchorStep - 1) / anchorStep * anchorStep
	if limit > MaxAnchorLimit {
		return 0, refuse("%d tunnels dans l'Enclave : %d ancres pf, au-delà du plafond de %d (%d tunnels)",
			n, need, MaxAnchorLimit, (MaxAnchorLimit-anchorMargin)/2)
	}
	return limit, nil
}

// DefaultProbe est l'adresse de la sonde (TEST-NET-3, ADR-0006), surchargeable par
// Enclave.
var DefaultProbe = netip.MustParseAddr("203.0.113.254")

// Tunnel est l'intention déclarée, telle que l'API l'a reçue et résolue : les noms
// DNS du champ remote sont déjà traduits en adresses (ADR-0034, § 4 de la mise en
// œuvre), la table étant ensuite tenue à jour par ReplaceTableArgs.
type Tunnel struct {
	// ID : identifiant numérique incrémental, unique dans l'Enclave, jamais
	// réutilisé, à partir de 1. Il forme le chemin des ancres.
	ID        uint32
	UUID      string    // forme canonique, minuscules
	Name      string    // nom affiché ; seule une forme réduite sert au nom de l'alias
	Role      Role      //
	Transport Transport //
	Local     netip.Addr
	// Remote : adresses ou préfixes des pairs, ou le seul élément "*" (mode ANY).
	Remote []string
	// PortForward : port TCP supplémentaire redirigé vers 4500 (0 : aucun).
	PortForward uint16
}

// Limits encadre le mode ANY. Les valeurs par défaut sont PROPOSÉES (ADR-0034,
// § 3 de la mise en œuvre) et à ajuster sur le banc.
type Limits struct {
	MaxSrcStates     int // états par source (source-track rule)
	MaxSrcConn       int // connexions TCP simultanées par source
	MaxSrcConnRate   int // nouvelles connexions TCP par source…
	SrcConnRateSecs  int // … sur cette fenêtre, en secondes
	MaxPktRate       int // paquets créant un état, pour toute la règle…
	PktRateSecs      int // … sur cette fenêtre, en secondes
	OverloadExpire   int // secondes avant purge d'une source de la table overload
	ProbeMaxPktRate  int // echo-request vers la sonde, par seconde, pour la règle
	ProbePktRateSecs int
}

// DefaultLimits renvoie les limites proposées du mode ANY.
func DefaultLimits() Limits {
	return Limits{
		MaxSrcStates: 32, MaxSrcConn: 8, MaxSrcConnRate: 20, SrcConnRateSecs: 60,
		MaxPktRate: 1000, PktRateSecs: 1, OverloadExpire: 3600,
		ProbeMaxPktRate: 100, ProbePktRateSecs: 1,
	}
}

func (l Limits) validate() error {
	for _, c := range []struct {
		n      string
		v, max int
	}{
		{"max-src-states", l.MaxSrcStates, 100000}, {"max-src-conn", l.MaxSrcConn, 100000},
		{"max-src-conn-rate", l.MaxSrcConnRate, 100000}, {"max-src-conn-rate (secondes)", l.SrcConnRateSecs, 3600},
		{"max-pkt-rate", l.MaxPktRate, 1000000}, {"max-pkt-rate (secondes)", l.PktRateSecs, 3600},
		{"expiration overload", l.OverloadExpire, 7 * 86400},
		{"max-pkt-rate de la sonde", l.ProbeMaxPktRate, 100000}, {"max-pkt-rate de la sonde (secondes)", l.ProbePktRateSecs, 3600},
	} {
		if c.v < 1 || c.v > c.max {
			return fmt.Errorf("limite %s hors bornes (1 à %d) : %d", c.n, c.max, c.v)
		}
	}
	return nil
}

// Options d'une Enclave.
type Options struct {
	Probe  netip.Addr // zéro : DefaultProbe
	Limits *Limits    // nil : DefaultLimits()
	// ReservedPorts : ports TCP déjà pris sur une adresse de terminaison (service de
	// la plateforme, WAF…), avec leur usage ; un Port Forward dessus est refusé.
	ReservedPorts map[netip.AddrPort]string
}

// Rule est une règle automatique : son texte pf et sa description pour la section
// « Automatiques ».
type Rule struct {
	Description string
	Text        string
}

// Object est un objet automatique affiché à l'utilisateur, en lecture seule.
type Object struct {
	Kind        string // "alias" ou "rule"
	Name        string // nom de table, ou texte pf de la règle
	Description string
	Anchor      string
	ManagedBy   string // UUID du tunnel parent
	ManagedByID uint32 // identifiant numérique du tunnel parent
	ReadOnly    bool   // toujours vrai
}

// TunnelRules regroupe ce qui est généré pour un tunnel.
type TunnelRules struct {
	Parent      string // UUID du tunnel
	ParentID    uint32 // identifiant numérique du tunnel
	DisplayName string // nom du tunnel, pour l'affichage seulement
	Any         bool   // mode ANY : source quelconque, limites appliquées
	Anchor      string // cloison/enclaves/<id>/tunnels/<id>
	Alias       string // table des sources ; vide en mode ANY
	Overload    string // table des sources abusives ; mode ANY en TCP seulement
	Sources     []netip.Prefix
	Rules       []Rule
	// ProbeAnchor : cloison/enclaves/<id>/perimeters/<id>/probes/<id du tunnel>,
	// sous le Perimeter default.
	ProbeAnchor string
	ProbeRules  []Rule
}

// Enclave désigne l'Enclave des tunnels, sous ses deux notations (ADR-0034,
// révision du 2026-12-24, § 1) : identifiant numérique et UUID. Seuls les
// identifiants numériques entrent dans les chemins d'ancre ; le nom ne sert qu'à
// l'affichage et à l'audit.
type Enclave struct {
	ID   uint32 // system 0, mgmt 1, edge 2 (ADR-0025), puis incrémental
	UUID string // forme canonique, minuscules
	Name string
	// DefaultPerimeter : identifiant numérique du Perimeter default de l'Enclave,
	// qui porte les ancres des sondes.
	DefaultPerimeter uint32
}

// TunnelsAnchor et ProbesAnchor : ancres parentes, celles des points d'appel.
func (e Enclave) TunnelsAnchor() string { return fmt.Sprintf("cloison/enclaves/%d/tunnels", e.ID) }
func (e Enclave) ProbesAnchor() string {
	return fmt.Sprintf("cloison/enclaves/%d/perimeters/%d/probes", e.ID, e.DefaultPerimeter)
}

// ParseRef lit la désignation d'un objet dans l'une de ses deux notations :
// identifiant numérique (décimal, sans zéro de tête) ou UUID canonique.
func ParseRef(s string) (id uint32, uuid string, ok bool) {
	if uuidRe.MatchString(s) {
		return 0, s, true
	}
	if s == "" || len(s) > 10 || (len(s) > 1 && s[0] == '0') {
		return 0, "", false
	}
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0, "", false
	}
	return uint32(n), "", true
}

// EnclaveRules est le résultat pour une Enclave.
type EnclaveRules struct {
	Enclave Enclave
	// Hooks : à placer dans le jeu de règles principal de l'Enclave, avant les
	// règles saisies, pour que les ancres automatiques soient évaluées d'abord.
	Hooks []string
	// ProbeHooks : idem, dans le jeu de règles du Perimeter default.
	ProbeHooks []string
	// AnchorLimit : limite d'ancres que pf doit admettre pour ces tunnels (set limit
	// anchors) ; DefaultAnchorLimit tant que le défaut suffit.
	AnchorLimit int
	Tunnels     []TunnelRules
}

var (
	uuidRe    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	enclaveRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
)

// ErrInvalid préfixe toute intention refusée.
var ErrInvalid = errors.New("intention refusée")

func refuse(format string, a ...any) error {
	return fmt.Errorf("%w : %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// Generate calcule les règles automatiques des tunnels d'une Enclave. Toute
// incohérence est refusée à la déclaration, avec un message clair, et rien n'est
// produit.
func Generate(enclave Enclave, tunnels []Tunnel, opt Options) (*EnclaveRules, error) {
	if !enclaveRe.MatchString(enclave.Name) {
		return nil, refuse("nom d'Enclave invalide %q (attendu [a-z][a-z0-9_-], 32 caractères au plus)", enclave.Name)
	}
	if !uuidRe.MatchString(enclave.UUID) {
		return nil, refuse("UUID d'Enclave invalide %q", enclave.UUID)
	}
	anchorLimit, err := AnchorLimit(len(tunnels))
	if err != nil {
		return nil, err
	}
	lim := DefaultLimits()
	if opt.Limits != nil {
		lim = *opt.Limits
	}
	if err := lim.validate(); err != nil {
		return nil, refuse("%v", err)
	}
	probe := opt.Probe
	if !probe.IsValid() {
		probe = DefaultProbe
	}
	if !probe.Is4() || probe.IsUnspecified() || probe.IsMulticast() {
		return nil, refuse("adresse de sonde invalide %s (IPv4 unicast attendue)", probe)
	}

	type parsed struct {
		t       Tunnel
		isAny   bool
		sources []netip.Prefix
	}
	ps := make([]parsed, 0, len(tunnels))
	seen := map[string]bool{}
	seenID := map[uint32]bool{}
	for _, t := range tunnels {
		if !uuidRe.MatchString(t.UUID) {
			return nil, refuse("UUID de tunnel invalide %q", t.UUID)
		}
		if t.ID == 0 {
			return nil, refuse("tunnel %s : identifiant numérique absent (à partir de 1)", t.UUID)
		}
		if seen[t.UUID] || seenID[t.ID] {
			return nil, refuse("tunnel %d (%s) déclaré deux fois", t.ID, t.UUID)
		}
		seen[t.UUID], seenID[t.ID] = true, true
		isAny, src, err := checkTunnel(t, opt)
		if err != nil {
			return nil, refuse("tunnel %d (%s) : %v", t.ID, t.UUID, err)
		}
		ps = append(ps, parsed{t, isAny, src})
	}
	slices.SortFunc(ps, func(a, b parsed) int { return cmp.Compare(a.t.ID, b.t.ID) })

	// Noms de table : forme courte si elle est unique dans l'Enclave, sinon forme
	// hachée pour tous les tunnels en collision (aucun n'est privilégié).
	short := map[string]int{}
	for _, p := range ps {
		short[tableName("tun_", p.t.Name, p.t.UUID, false)]++
	}
	name := func(prefix string, t Tunnel) string {
		return tableName(prefix, t.Name, t.UUID, short[tableName("tun_", t.Name, t.UUID, false)] > 1)
	}

	out := &EnclaveRules{
		Enclave: enclave,
		Hooks: []string{
			fmt.Sprintf("rdr-anchor %q", enclave.TunnelsAnchor()+"/*"),
			fmt.Sprintf("anchor %q", enclave.TunnelsAnchor()+"/*"),
		},
		ProbeHooks:  []string{fmt.Sprintf("anchor %q", enclave.ProbesAnchor()+"/*")},
		AnchorLimit: anchorLimit,
	}
	for _, p := range ps {
		tr := TunnelRules{
			Parent: p.t.UUID, ParentID: p.t.ID, DisplayName: p.t.Name, Any: p.isAny, Sources: p.sources,
			Anchor:      fmt.Sprintf("%s/%d", enclave.TunnelsAnchor(), p.t.ID),
			ProbeAnchor: fmt.Sprintf("%s/%d", enclave.ProbesAnchor(), p.t.ID),
		}
		// Identifiants numériques très grands : le chemin doit rester chargeable.
		if n := max(len(tr.Anchor), len(tr.ProbeAnchor)); n > MaxAnchorLen {
			return nil, refuse("tunnel %d (%s) : ancre de %d caractères, pfctl en admet %d", p.t.ID, p.t.UUID, n, MaxAnchorLen)
		}
		if !p.isAny {
			tr.Alias = name("tun_", p.t)
		} else if p.t.Transport == TCP {
			tr.Overload = name("ovl_", p.t)
		}
		tr.Rules = tunnelRules(p.t, tr, lim)
		tr.ProbeRules = []Rule{{
			Description: "Sonde : echo-request vers " + probe.String() + ", trafic déchiffré, débit limité",
			Text: fmt.Sprintf("pass in quick inet proto icmp from any to %s icmp-type echoreq keep state max-pkt-rate %d/%d",
				probe, lim.ProbeMaxPktRate, lim.ProbePktRateSecs),
		}}
		out.Tunnels = append(out.Tunnels, tr)
	}
	return out, nil
}

// checkTunnel valide l'intention et renvoie les sources normalisées.
func checkTunnel(t Tunnel, opt Options) (isAny bool, src []netip.Prefix, err error) {
	if strings.TrimSpace(t.Name) == "" {
		return false, nil, errors.New("nom vide")
	}
	if t.Role != SiteToSite && t.Role != Nomad {
		return false, nil, fmt.Errorf("rôle inconnu %q (site-to-site ou nomad)", t.Role)
	}
	if t.Transport != UDP && t.Transport != TCP {
		return false, nil, fmt.Errorf("transport inconnu %q (udp ou tcp, explicite)", t.Transport)
	}
	l := t.Local
	if !l.IsValid() || l.Zone() != "" || l.Is4In6() || l.IsUnspecified() || l.IsMulticast() || l.IsLoopback() {
		return false, nil, fmt.Errorf("adresse de terminaison invalide %v", l)
	}
	if len(t.Remote) == 0 {
		return false, nil, errors.New("champ remote vide")
	}
	if slices.Contains(t.Remote, "*") {
		if len(t.Remote) != 1 {
			return false, nil, errors.New(`"*" doit être seul dans le champ remote`)
		}
		if t.Role != Nomad {
			return false, nil, errors.New(`mode ANY ("*") refusé pour un tunnel de site à site : réservé aux terminaisons nomades`)
		}
		isAny = true
	} else {
		for _, r := range t.Remote {
			p, err := parsePrefix(r)
			if err != nil {
				return false, nil, err
			}
			if p.Addr().Is4() != l.Is4() {
				return false, nil, fmt.Errorf("source %s d'une autre famille que la terminaison %s", p, l)
			}
			if p.Bits() == 0 {
				return false, nil, fmt.Errorf(`source %s : utiliser "*" (mode ANY) plutôt qu'une route par défaut`, p)
			}
			if p.Contains(l) {
				return false, nil, fmt.Errorf("source %s contient l'adresse de terminaison", p)
			}
			src = append(src, p)
		}
		slices.SortFunc(src, func(a, b netip.Prefix) int {
			if c := a.Addr().Compare(b.Addr()); c != 0 {
				return c
			}
			return a.Bits() - b.Bits()
		})
		src = slices.Compact(src)
	}
	if t.PortForward != 0 {
		if t.Transport != TCP {
			return false, nil, errors.New("Port Forward réservé au transport TCP")
		}
		if t.PortForward == portTCPIKE {
			return false, nil, errors.New("Port Forward vers 4500 inutile : 4500 est déjà ouvert")
		}
		if use, ok := opt.ReservedPorts[netip.AddrPortFrom(l, t.PortForward)]; ok {
			return false, nil, fmt.Errorf("port %d déjà pris sur %s (%s)", t.PortForward, l, use)
		}
	}
	return isAny, src, nil
}

func parsePrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	var p netip.Prefix
	if strings.Contains(s, "/") {
		q, err := netip.ParsePrefix(s)
		if err != nil {
			return p, fmt.Errorf("source invalide %q", s)
		}
		p = q
	} else {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return p, fmt.Errorf("source invalide %q (adresse ou préfixe attendu ; un nom DNS est résolu par l'API avant génération)", s)
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if p.Addr().Zone() != "" || p.Addr().Is4In6() {
		return p, fmt.Errorf("source invalide %q", s)
	}
	a := p.Addr()
	if a.IsMulticast() || a.IsLoopback() || (a.IsUnspecified() && p.Bits() != 0) {
		return p, fmt.Errorf("source invalide %q", s)
	}
	return p.Masked(), nil
}

// tableName dérive un nom de table pf : prefix + nom réduit à [a-z0-9_]. Trop long,
// ou en collision (hashed), le nom est tronqué et reçoit 6 chiffres hexadécimaux
// du SHA-256 de l'UUID, ce qui le rend unique et stable.
func tableName(prefix, name, uuid string, hashed bool) string {
	var b strings.Builder
	under := false
	for _, r := range strings.ToLower(name) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			under = false
		} else if !under && b.Len() > 0 {
			b.WriteByte('_')
			under = true
		}
	}
	s := strings.TrimRight(b.String(), "_")
	if s == "" {
		s = "tunnel"
	}
	if !hashed && len(prefix)+len(s) <= maxTableLen {
		return prefix + s
	}
	sum := sha256.Sum256([]byte(uuid))
	h := hex.EncodeToString(sum[:3])
	room := maxTableLen - len(prefix) - 1 - len(h)
	if len(s) > room {
		s = strings.TrimRight(s[:room], "_")
	}
	return prefix + s + "_" + h
}

// tunnelRules écrit les règles de l'ancre du tunnel, dans l'ordre imposé par pf :
// tables, traduction, filtrage.
func tunnelRules(t Tunnel, tr TunnelRules, lim Limits) []Rule {
	af := "inet"
	if t.Local.Is6() {
		af = "inet6"
	}
	l := t.Local.String()
	from := "any"
	var rs []Rule
	add := func(d, f string, a ...any) { rs = append(rs, Rule{d, fmt.Sprintf(f, a...)}) }

	if tr.Alias != "" {
		from = "<" + tr.Alias + ">"
		parts := make([]string, len(tr.Sources))
		for i, p := range tr.Sources {
			parts[i] = p.String()
		}
		add("Alias des sources du tunnel (champ remote)", "table <%s> persist { %s }", tr.Alias, strings.Join(parts, " "))
	}
	if tr.Overload != "" {
		add("Sources abusives (mode ANY), purgées après expiration", "table <%s> persist", tr.Overload)
	}
	if t.PortForward != 0 {
		add("Port Forward : TCP "+strconv.Itoa(int(t.PortForward))+" redirigé vers 4500",
			"rdr %s proto tcp from %s to %s port %d -> %s port %d", af, from, l, t.PortForward, l, portTCPIKE)
	}
	if tr.Overload != "" {
		add("Rejet journalisé des sources abusives", "block in log quick from <%s>", tr.Overload)
	}

	// Options d'état du mode ANY.
	var st, rate string
	if tr.Any {
		rate = fmt.Sprintf(" max-pkt-rate %d/%d", lim.MaxPktRate, lim.PktRateSecs)
		if t.Transport == TCP {
			st = fmt.Sprintf(" (source-track rule, max-src-states %d, max-src-conn %d, max-src-conn-rate %d/%d, overload <%s> flush global)",
				lim.MaxSrcStates, lim.MaxSrcConn, lim.MaxSrcConnRate, lim.SrcConnRateSecs, tr.Overload)
		} else {
			st = fmt.Sprintf(" (source-track rule, max-src-states %d)", lim.MaxSrcStates)
		}
	}
	switch t.Transport {
	case UDP:
		add("ESP entrant", "pass in quick %s proto esp from %s to %s keep state%s%s", af, from, l, st, rate)
		add("IKE entrant (UDP 500 et 4500)", "pass in quick %s proto udp from %s to %s port { %d %d } keep state%s%s", af, from, l, portIKE, portNATT, st, rate)
		if t.Role == SiteToSite {
			add("ESP sortant vers le pair", "pass out quick %s proto esp from %s to %s keep state", af, l, from)
			add("IKE sortant vers le pair", "pass out quick %s proto udp from %s to %s port { %d %d } keep state", af, l, from, portIKE, portNATT)
		}
	case TCP:
		add("IKE et ESP sur TCP entrants (RFC 9329, port 4500)", "pass in quick %s proto tcp from %s to %s port %d flags S/SA keep state%s%s", af, from, l, portTCPIKE, st, rate)
		if t.Role == SiteToSite {
			add("IKE et ESP sur TCP sortants vers le pair", "pass out quick %s proto tcp from %s to %s port %d flags S/SA keep state", af, l, from, portTCPIKE)
		}
	}
	return rs
}

// Text renvoie le texte pf de l'ancre du tunnel, prêt pour pfctl -a <Anchor> -f -.
func (tr TunnelRules) Text() string { return render(tr, "tunnel", tr.Rules) }

// ProbeText renvoie le texte pf de l'ancre de la sonde (Perimeter default).
func (tr TunnelRules) ProbeText() string { return render(tr, "sonde", tr.ProbeRules) }

func render(tr TunnelRules, what string, rs []Rule) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# CloisonOS : règles automatiques (%s), ADR-0034.\n", what)
	fmt.Fprintf(&b, "# Gérées par le tunnel %d (%s) : lecture seule, à modifier par le tunnel.\n", tr.ParentID, tr.Parent)
	for _, r := range rs {
		b.WriteString(r.Text)
		b.WriteByte('\n')
	}
	return b.String()
}

// LoadArgs : arguments de pfctl pour charger une ancre de façon atomique, le texte
// étant passé sur l'entrée standard.
func LoadArgs(anchor string) []string { return []string{"-a", anchor, "-f", "-"} }

// FlushArgs : appels de pfctl pour vider l'ancre à la suppression du tunnel, dans
// l'ordre : règles, traductions, tables. « -F all » ne convient pas : il échoue
// quand l'ancre n'a pas de table (relevé sur FreeBSD 15.2), pf supprimant l'ancre
// dès qu'elle est vide. Pour la même raison, le dernier appel ne se fait que si
// l'ancre existe encore (pfctl -a <ancre> -sT).
func FlushArgs(anchor string) [][]string {
	return [][]string{{"-a", anchor, "-F", "rules"}, {"-a", anchor, "-F", "nat"}, {"-a", anchor, "-F", "Tables"}}
}

// ReplaceTableArgs : arguments de pfctl pour remplacer le contenu de l'alias sans
// recharger les règles (résolution DNS expirée, champ remote modifié). Les
// préfixes, un par ligne, sont passés sur l'entrée standard (voir TableText).
func (tr TunnelRules) ReplaceTableArgs() ([]string, error) {
	if tr.Alias == "" {
		return nil, refuse("tunnel %s en mode ANY : pas d'alias", tr.Parent)
	}
	return []string{"-a", tr.Anchor, "-t", tr.Alias, "-T", "replace", "-f", "-"}, nil
}

// TableText renvoie le contenu de l'alias pour ReplaceTableArgs : un préfixe par
// ligne. Une source d'une autre famille que l'alias, ou une route par défaut, est
// refusée ; un alias ne se vide pas (le tunnel se supprime).
func (tr TunnelRules) TableText(sources []netip.Prefix) (string, error) {
	if tr.Alias == "" {
		return "", refuse("tunnel %s en mode ANY : pas d'alias", tr.Parent)
	}
	if len(sources) == 0 {
		return "", refuse("alias %s : aucune source", tr.Alias)
	}
	var b strings.Builder
	for _, p := range sources {
		if !p.IsValid() || p.Addr().Is4() != tr.Sources[0].Addr().Is4() || p.Bits() == 0 || p.Addr().Is4In6() || p.Addr().Zone() != "" {
			return "", refuse("source %s refusée pour l'alias %s", p, tr.Alias)
		}
		b.WriteString(p.Masked().String())
		b.WriteByte('\n')
	}
	return b.String(), nil
}

// ExpireOverloadArgs : arguments de pfctl pour purger les sources abusives plus
// anciennes que l'expiration (à lancer périodiquement).
func (tr TunnelRules) ExpireOverloadArgs(lim Limits) []string {
	if tr.Overload == "" {
		return nil
	}
	return []string{"-a", tr.Anchor, "-t", tr.Overload, "-T", "expire", strconv.Itoa(lim.OverloadExpire)}
}

// Objects renvoie les objets automatiques du tunnel pour la section
// « Automatiques », tous en lecture seule et rattachés au tunnel parent.
func (tr TunnelRules) Objects() []Object {
	var objs []Object
	for _, n := range []string{tr.Alias, tr.Overload} {
		if n != "" {
			objs = append(objs, Object{Kind: "alias", Name: n, Anchor: tr.Anchor, ManagedBy: tr.Parent, ManagedByID: tr.ParentID, ReadOnly: true,
				Description: "Table du tunnel " + tr.DisplayName})
		}
	}
	for _, set := range []struct {
		anchor string
		rules  []Rule
	}{{tr.Anchor, tr.Rules}, {tr.ProbeAnchor, tr.ProbeRules}} {
		for _, r := range set.rules {
			if strings.HasPrefix(r.Text, "table ") {
				continue
			}
			objs = append(objs, Object{Kind: "rule", Name: r.Text, Description: r.Description, Anchor: set.anchor,
				ManagedBy: tr.Parent, ManagedByID: tr.ParentID, ReadOnly: true})
		}
	}
	return objs
}
