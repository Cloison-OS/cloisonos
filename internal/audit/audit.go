// SPDX-License-Identifier: BSD-2-Clause

// Package audit écrit le journal d'audit de l'API : un événement par ligne,
// champs clé=valeur, jamais de phrase de passe, de code ni de jeton.
package audit

import (
	"log/syslog"
	"strconv"
	"strings"
	"sync"
)

// Logger reçoit les événements d'audit.
type Logger interface {
	Event(name string, kv ...string)
}

// Format met en forme un événement ; les valeurs sont citées si besoin et
// tronquées à 64 octets (un compte saisi peut être n'importe quoi).
func Format(name string, kv ...string) string {
	var b strings.Builder
	b.WriteString("event=")
	b.WriteString(name)
	for i := 0; i+1 < len(kv); i += 2 {
		v := kv[i+1]
		if len(v) > 64 {
			v = v[:64]
		}
		b.WriteByte(' ')
		b.WriteString(kv[i])
		b.WriteByte('=')
		if v == "" || strings.ContainsFunc(v, func(r rune) bool {
			return r <= ' ' || r == '"' || r == '=' || r == 0x7f || r > 0x7e
		}) {
			v = strconv.QuoteToASCII(v)
		}
		b.WriteString(v)
	}
	return b.String()
}

// Syslog écrit en LOG_AUTH (facilité auth, comme cloison-authd).
type Syslog struct{ w *syslog.Writer }

// NewSyslog ouvre la connexion au journal.
func NewSyslog(tag string) (*Syslog, error) {
	w, err := syslog.New(syslog.LOG_AUTH|syslog.LOG_INFO, tag)
	if err != nil {
		return nil, err
	}
	return &Syslog{w: w}, nil
}

func (s *Syslog) Event(name string, kv ...string) { _ = s.w.Info(Format(name, kv...)) }

// Memory garde les événements en mémoire (tests).
type Memory struct {
	mu     sync.Mutex
	Events []string
}

func (m *Memory) Event(name string, kv ...string) {
	m.mu.Lock()
	m.Events = append(m.Events, Format(name, kv...))
	m.mu.Unlock()
}

// Snapshot renvoie une copie des événements.
func (m *Memory) Snapshot() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.Events...)
}

// Alerter reçoit les alertes : des événements qui demandent l'attention d'un
// opérateur, distincts des lignes d'information.
type Alerter interface {
	Alert(name string, kv ...string)
}

// Alert émet une alerte par l. Un Logger qui n'est pas un Alerter la reçoit comme
// un événement ordinaire, marqué level=alert.
func Alert(l Logger, name string, kv ...string) {
	if a, ok := l.(Alerter); ok {
		a.Alert(name, kv...)
		return
	}
	l.Event(name, append([]string{"level", "alert"}, kv...)...)
}

// Alert écrit en LOG_AUTH au niveau LOG_ALERT, avec le champ level=alert.
func (s *Syslog) Alert(name string, kv ...string) {
	_ = s.w.Alert(Format(name, append([]string{"level", "alert"}, kv...)...))
}

// Alert garde l'alerte avec les événements, marquée level=alert.
func (m *Memory) Alert(name string, kv ...string) {
	m.Event(name, append([]string{"level", "alert"}, kv...)...)
}
