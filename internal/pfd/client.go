// SPDX-License-Identifier: BSD-2-Clause

// Package pfd parle à cloison-pfd (dépôt helpers), seul composant privilégié de
// l'application des règles de pare-feu automatiques (ADR-0034, ADR-0013). L'API
// calcule les règles (internal/tunnelrules) ; le helper les charge dans le pf de
// l'Enclave visée, après les avoir reconnues mot à mot. Il y tient aussi à jour le
// contenu des classes d'adresses (ADR-0037).
package pfd

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Limites du protocole (cloison_pfd/pfd_proto.h).
const (
	AnchorMax = 63
	TableMax  = 31
	BodyMax   = 65536
	IfaceMax  = 15
)

// Class est une classe d'adresses d'une interface (ADR-0037).
type Class string

const (
	Public          Class = "PUBLIC"
	PublicExtended  Class = "PUBLIC_EXT"
	Private         Class = "PRIVATE"
	PrivateExtended Class = "PRIVATE_EXT"
	Bogon           Class = "BOGON"
)

// ClassEntry est une entrée d'une classe. Not la nie (« ! ») : réservé à Public, qui
// se dit « tout, sauf les autres groupes ».
type ClassEntry struct {
	Prefix netip.Prefix
	Not    bool
}

// Error est une réponse négative du helper.
type Error struct {
	// Refused : la requête sort de ce que le helper admet, rien n'a été exécuté.
	// Sinon pfctl a échoué, ou le helper est injoignable.
	Refused bool
	Reason  string
}

func (e *Error) Error() string {
	if e.Refused {
		return "cloison-pfd : requête refusée (" + e.Reason + ")"
	}
	return "cloison-pfd : " + e.Reason
}

// Client parle à cloison-pfd sur son socket Unix.
type Client struct {
	Socket  string
	Timeout time.Duration
}

var errField = errors.New("pfd : champ invalide")

// word : un mot de l'en-tête, sans espace ni octet de contrôle.
func word(s string, max int) bool {
	if s == "" || len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] >= 0x7f {
			return false
		}
	}
	return true
}

// Encode construit une requête : l'en-tête, puis le corps. Le helper refait tous
// les contrôles ; ceux-ci évitent seulement un aller-retour inutile.
func Encode(body string, verb string, args ...string) ([]byte, error) {
	if len(body) > BodyMax || (body != "" && !strings.HasSuffix(body, "\n")) {
		return nil, errField
	}
	b := make([]byte, 0, 96+len(body))
	b = append(b, verb...)
	for _, a := range args {
		if !word(a, AnchorMax) {
			return nil, errField
		}
		b = append(b, ' ')
		b = append(b, a...)
	}
	b = append(b, '\n')
	return append(b, body...), nil
}

// Parse lit la ligne de réponse de cloison-pfd.
func Parse(line string) error {
	line = strings.TrimSuffix(line, "\n")
	switch {
	case line == "OK":
		return nil
	case strings.HasPrefix(line, "REFUSE "):
		return &Error{Refused: true, Reason: line[len("REFUSE "):]}
	case strings.HasPrefix(line, "ERROR "):
		return &Error{Reason: line[len("ERROR "):]}
	}
	return &Error{Reason: "réponse inattendue"}
}

func (c *Client) do(ctx context.Context, body, verb string, args ...string) error {
	req, err := Encode(body, verb, args...)
	if err != nil {
		return &Error{Refused: true, Reason: "champ invalide"}
	}
	timeout := c.Timeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", c.Socket)
	if err != nil {
		return &Error{Reason: "helper injoignable"}
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if _, err := conn.Write(req); err != nil {
		return &Error{Reason: "écriture interrompue"}
	}
	// La fin de la requête est la fermeture de notre sens d'écriture.
	if uc, ok := conn.(*net.UnixConn); !ok || uc.CloseWrite() != nil {
		return &Error{Reason: "demi-fermeture impossible"}
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return &Error{Reason: "pas de réponse"}
	}
	return Parse(line)
}

// Check fait analyser les règles d'une ancre par pfctl -n, sans rien appliquer.
func (c *Client) Check(ctx context.Context, anchor, text string) error {
	return c.do(ctx, text, "CHECK", anchor)
}

// Load charge une ancre de façon atomique : son contenu précédent est remplacé.
func (c *Client) Load(ctx context.Context, anchor, text string) error {
	return c.do(ctx, text, "LOAD", anchor)
}

// Flush vide une ancre (règles, traductions, tables). Une ancre absente n'est pas
// une erreur.
func (c *Client) Flush(ctx context.Context, anchor string) error {
	return c.do(ctx, "", "FLUSH", anchor)
}

// Replace remplace le contenu d'un alias sans recharger les règles. prefixes : un
// préfixe par ligne (tunnelrules.TableText).
func (c *Client) Replace(ctx context.Context, anchor, table, prefixes string) error {
	return c.do(ctx, prefixes, "REPLACE", anchor, table)
}

// Expire purge de la table overload les sources plus anciennes que seconds.
func (c *Client) Expire(ctx context.Context, anchor, table string, seconds int) error {
	return c.do(ctx, "", "EXPIRE", anchor, table, strconv.Itoa(seconds))
}

// LimitAnchors fixe la limite du nombre d'ancres de pf (set limit anchors).
func (c *Client) LimitAnchors(ctx context.Context, n int) error {
	return c.do(ctx, "", "LIMIT", "anchors", strconv.Itoa(n))
}

// SetClass remplace le contenu complet d'une classe d'adresses d'une interface ;
// aucune entrée : case décochée. Le helper coupe ensuite les connexions entrantes que
// la classe refuse désormais, sans toucher aux flux sortants ni aux règles
// indispensables. Après un échec, l'appel se rejoue tel quel.
func (c *Client) SetClass(ctx context.Context, enclave uint32, iface string, class Class, entries []ClassEntry) error {
	body, err := ClassText(class, entries)
	if err != nil || len(iface) > IfaceMax {
		return &Error{Refused: true, Reason: "champ invalide"}
	}
	return c.do(ctx, body, "CLASS", strconv.FormatUint(uint64(enclave), 10), iface, string(class))
}

// ClassText écrit le corps de SetClass : un préfixe canonique par ligne. Sont refusés
// une route par défaut ou une entrée niée hors de Public, une route par défaut niée,
// et un préfixe répété, quel que soit son signe (pf n'en garderait qu'un).
func ClassText(class Class, entries []ClassEntry) (string, error) {
	switch class {
	case Public, PublicExtended, Private, PrivateExtended, Bogon:
	default:
		return "", errField
	}
	var b strings.Builder
	seen := make(map[netip.Prefix]bool, len(entries))
	for _, e := range entries {
		if !e.Prefix.IsValid() {
			return "", errField
		}
		p := e.Prefix.Masked()
		if seen[p] || (class != Public && (e.Not || p.Bits() == 0)) || (e.Not && p.Bits() == 0) {
			return "", errField
		}
		seen[p] = true
		if e.Not {
			b.WriteByte('!')
		}
		fmt.Fprintln(&b, p)
	}
	return b.String(), nil
}

// Prefixes met des préfixes au format du corps de Replace, sans contrôle de
// famille (tunnelrules.TableText le fait pour un tunnel).
func Prefixes(ps []netip.Prefix) string {
	var b strings.Builder
	for _, p := range ps {
		fmt.Fprintln(&b, p.Masked())
	}
	return b.String()
}
