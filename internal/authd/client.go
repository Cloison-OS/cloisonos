// SPDX-License-Identifier: BSD-2-Clause

// Package authd interroge cloison-authd (dépôt helpers), seul composant
// privilégié de la connexion : il vérifie phrase de passe et second facteur et
// ne renvoie jamais de secret (ADR-0013, ADR-0016).
package authd

import (
	"bufio"
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"
)

// Limites du protocole (cloison_authd/authd_proto.h).
const (
	UserMax   = 32
	PassMax   = 256
	CodeMax   = 64
	OriginMax = 64
)

// Outcome est la réponse de cloison-authd.
type Outcome int

const (
	Refused  Outcome = iota // identifiants refusés (ou compte hors du groupe)
	Accepted                // accepté
	Locked                  // second facteur verrouillé (trop d'échecs)
	Failed                  // erreur du helper ou de la liaison
)

func (o Outcome) String() string {
	return [...]string{"refused", "accepted", "locked", "error"}[o]
}

// Result détaille une réponse acceptée.
type Result struct {
	Outcome      Outcome
	Recovery     bool // second facteur : code de secours (sinon TOTP)
	RecoveryLeft int  // codes de secours restants, si Recovery
}

// Checker vérifie des identifiants ; l'API en dépend sous cette forme pour les tests.
type Checker interface {
	Check(ctx context.Context, user, pass, code, origin string) Result
}

// Client parle à cloison-authd sur son socket Unix.
type Client struct {
	Socket  string
	Timeout time.Duration
}

var errBadField = errors.New("authd : champ invalide")

func valid(s string, max int, empty bool) bool {
	if len(s) > max || (s == "" && !empty) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return false
		}
	}
	return true
}

// Encode construit une requête ; erreur si un champ sort des limites du protocole.
func Encode(user, pass, code, origin string) ([]byte, error) {
	if !valid(user, UserMax, false) || !valid(pass, PassMax, false) ||
		!valid(code, CodeMax, false) || !valid(origin, OriginMax, true) {
		return nil, errBadField
	}
	b := make([]byte, 0, len(user)+len(pass)+len(code)+len(origin)+4)
	for _, f := range []string{user, pass, code, origin} {
		b = append(b, f...)
		b = append(b, 0)
	}
	return b, nil
}

// Parse lit la ligne de réponse de cloison-authd.
func Parse(line string) Result {
	f := strings.Fields(line)
	switch {
	case len(f) == 2 && f[0] == "ACCEPT" && f[1] == "totp":
		return Result{Outcome: Accepted}
	case len(f) == 3 && f[0] == "ACCEPT" && f[1] == "recovery":
		n, err := strconv.Atoi(f[2])
		if err != nil || n < 0 {
			return Result{Outcome: Failed}
		}
		return Result{Outcome: Accepted, Recovery: true, RecoveryLeft: n}
	case len(f) == 1 && f[0] == "REFUSE":
		return Result{Outcome: Refused}
	case len(f) == 1 && f[0] == "LOCKED":
		return Result{Outcome: Locked}
	}
	return Result{Outcome: Failed}
}

// Check envoie une requête et attend la réponse. Un champ hors limites est
// refusé sans interroger le helper.
func (c *Client) Check(ctx context.Context, user, pass, code, origin string) Result {
	req, err := Encode(user, pass, code, origin)
	if err != nil {
		return Result{Outcome: Refused}
	}
	defer clear(req)
	timeout := c.Timeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", c.Socket)
	if err != nil {
		return Result{Outcome: Failed}
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if _, err := conn.Write(req); err != nil {
		return Result{Outcome: Failed}
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return Result{Outcome: Failed}
	}
	return Parse(line)
}
