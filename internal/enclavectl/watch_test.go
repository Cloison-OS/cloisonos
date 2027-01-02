// SPDX-License-Identifier: BSD-2-Clause

package enclavectl

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/atomicfile"
)

// Chaque étape est ce qui arrive pendant une attente ; refreshes, le nombre de relevés à la fin.
func TestWatch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "network.json")
	write := func() {
		if err := atomicfile.Write(path, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		name            string
		waits           []func()
		during, resting func() // pendant le premier relevé demandé, pendant le repos qui le suit
		refreshes       int
		slept           time.Duration
	}{
		{name: "départ", refreshes: 1},
		{name: "remplacé", waits: []func(){write}, refreshes: 2, slept: settleDelay + restDelay},
		{name: "même contenu", waits: []func(){write, write}, refreshes: 3, slept: 2 * (settleDelay + restDelay)},
		{name: "rafale", waits: []func(){func() { write(); write(); write() }}, refreshes: 2, slept: settleDelay + restDelay},
		{name: "supprimé", waits: []func(){func() { os.Remove(path) }}, refreshes: 2, slept: settleDelay + restDelay},
		{name: "autre fichier", waits: []func(){func() { os.WriteFile(path+".tmp", nil, 0o600) }}, refreshes: 1, slept: settleDelay},
		{name: "pendant un relevé", waits: []func(){write, func() {}}, during: write, refreshes: 3, slept: 2 * (settleDelay + restDelay)},
		{name: "pendant le repos", waits: []func(){write, func() {}}, resting: write, refreshes: 3, slept: 2 * (settleDelay + restDelay)},
	} {
		write()
		n, end := 0, errors.New("fin")
		var slept time.Duration
		err := watch(path, func() error {
			if len(c.waits) == 0 {
				return end
			}
			c.waits[0]()
			c.waits = c.waits[1:]
			return nil
		}, func(d time.Duration) {
			if slept += d; d == restDelay && n == 2 && c.resting != nil {
				c.resting()
			}
		}, func() {
			if n++; n == 2 && c.during != nil {
				c.during()
			}
		})
		if err != end || n != c.refreshes || slept != c.slept {
			t.Errorf("%s : %d relevés, %v d'attente, %v ; attendus %d, %v", c.name, n, slept, err, c.refreshes, c.slept)
		}
	}
}

// Le noyau signale un remplacement, même fait entre deux attentes, et une seule fois.
func TestDirEvents(t *testing.T) {
	if runtime.GOOS != "freebsd" {
		t.Skip("kqueue : FreeBSD seulement")
	}
	dir := filepath.Join(t.TempDir(), "etat")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	wait, err := dirEvents(dir)
	if err != nil {
		t.Fatal(err)
	}
	events := make(chan error)
	next := func(want bool) {
		t.Helper()
		select {
		case err := <-events:
			if !want || err != nil {
				t.Fatalf("événement inattendu (%v)", err)
			}
		case <-time.After(300 * time.Millisecond):
			if want {
				t.Fatal("aucun événement")
			}
		}
	}
	for range 2 {
		if err := atomicfile.Write(filepath.Join(dir, "network.json"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	go func() {
		for {
			events <- wait()
		}
	}()
	next(true)
	next(false)
	if err := atomicfile.Write(filepath.Join(dir, "network.json"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	next(true)
	for end := time.After(300 * time.Millisecond); ; {
		select {
		case <-events: // création, puis renommage : un ou deux événements
			continue
		case <-end:
		}
		break
	}
	// L'API peut créer un sous-répertoire : la surveillance y survit.
	if err := os.Mkdir(filepath.Join(dir, "sous"), 0o700); err != nil {
		t.Fatal(err)
	}
	next(true)
	if err := os.Rename(dir, dir+".ancien"); err != nil {
		t.Fatal(err)
	}
	if err := <-events; err == nil {
		t.Error("répertoire remplacé : erreur attendue")
	}
}
