// SPDX-License-Identifier: BSD-2-Clause

package cinit

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/audit"
)

// Journal est le journal d'audit de cloison-init, au format du paquet audit
// (event=… clé=valeur). L'étape locale tourne avant le réseau, donc avant
// syslogd : sans journal système, les événements sont gardés dans un fichier
// d'attente (0600), puis rejoués vers syslog par l'étape finale. Chaque
// événement est aussi écrit sur la console.
//
// Aucun événement ne porte de contenu de user-data : seulement des noms de clés
// connues, des codes et des valeurs validées.
type Journal struct {
	// Pending : fichier d'attente. Sys : journal système, nil s'il est indisponible.
	Pending string
	Sys     audit.Logger
	Console io.Writer
	Now     func() time.Time
	// Tag : nom du programme sur la console ; vide : cloison-init.
	Tag string

	mu sync.Mutex
}

type record struct {
	At    string   `json:"at"`
	Alert bool     `json:"alert,omitempty"`
	Name  string   `json:"name"`
	KV    []string `json:"kv,omitempty"`
}

// maxPending borne le fichier d'attente relu au rejeu.
const maxPending = 4 << 20

func (j *Journal) Event(name string, kv ...string) { j.emit(false, name, kv) }
func (j *Journal) Alert(name string, kv ...string) { j.emit(true, name, kv) }

func (j *Journal) emit(alert bool, name string, kv []string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.Console != nil {
		prefix := j.Tag
		if prefix == "" {
			prefix = "cloison-init"
		}
		prefix += ": "
		if alert {
			prefix += "ALERTE "
		}
		fmt.Fprintln(j.Console, prefix+audit.Format(name, kv...))
	}
	if j.Sys != nil {
		send(j.Sys, alert, name, kv)
		return
	}
	now := time.Now
	if j.Now != nil {
		now = j.Now
	}
	line, err := json.Marshal(record{At: now().UTC().Format(time.RFC3339), Alert: alert, Name: name, KV: kv})
	if err != nil {
		return
	}
	f, err := os.OpenFile(j.Pending, os.O_WRONLY|os.O_APPEND|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX) == nil {
		_, _ = f.Write(append(line, '\n'))
	}
}

func send(l audit.Logger, alert bool, name string, kv []string) {
	if alert {
		audit.Alert(l, name, kv...)
		return
	}
	l.Event(name, kv...)
}

// Replay envoie les événements en attente au journal système, avec leur heure
// d'origine (champ at), puis vide le fichier. Il rend le nombre d'événements rejoués.
func (j *Journal) Replay() (int, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.Sys == nil {
		return 0, nil
	}
	f, err := os.OpenFile(j.Pending, os.O_RDWR|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return 0, err
	}
	n := 0
	sc := bufio.NewScanner(io.LimitReader(f, maxPending))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		var r record
		if json.Unmarshal(sc.Bytes(), &r) != nil || r.Name == "" || len(r.KV)%2 != 0 {
			continue
		}
		send(j.Sys, r.Alert, r.Name, append(r.KV, "at", r.At))
		n++
	}
	return n, f.Truncate(0)
}
