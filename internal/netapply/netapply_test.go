// SPDX-License-Identifier: BSD-2-Clause

package netapply

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/audit"
	"github.com/Cloison-OS/cloisonos/internal/enclavestate"
	"github.com/Cloison-OS/cloisonos/internal/netclass"
	"github.com/Cloison-OS/cloisonos/internal/pfd"
)

// fakePF garde le contenu des classes, et vérifie que la configuration est déjà écrite.
type fakePF struct {
	mu    sync.Mutex
	path  string
	err   error
	calls []string
	class map[string][]pfd.ClassEntry
	saved bool // fichier présent au dernier appel
}

func (f *fakePF) SetClass(_ context.Context, enclave uint32, iface string, c pfd.Class, e []pfd.ClassEntry) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := fmt.Sprintf("%d %s %s", enclave, iface, c)
	f.calls = append(f.calls, key)
	_, err := os.Stat(f.path)
	f.saved = err == nil
	if f.err != nil {
		return f.err
	}
	f.class[key] = e
	return nil
}

func (f *fakePF) set(err error) (calls int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	calls, f.err, f.calls = len(f.calls), err, nil
	return calls
}

// seen rend les appels depuis le dernier set.
func (f *fakePF) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

func (f *fakePF) entries(key string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.class[key])
}

func bench(t *testing.T) (*Manager, *fakePF, *audit.Memory) {
	t.Helper()
	dir := t.TempDir()
	aud := &audit.Memory{}
	pf := &fakePF{path: filepath.Join(dir, "network.json"), class: map[string][]pfd.ClassEntry{}}
	m := &Manager{Path: pf.path, Published: filepath.Join(dir, "published.json"), BootID: "b1", PF: pf, Audit: aud}
	publish(t, m, "b1", nil)
	return m, pf, aud
}

func publish(t *testing.T, m *Manager, boot string, applied *netclass.Config) {
	t.Helper()
	if applied == nil {
		applied = &netclass.Config{Version: 1}
	}
	if err := enclavestate.WriteNetwork(m.Published, &enclavestate.Network{Version: enclavestate.Version, BootID: boot, Applied: *applied,
		Interfaces: []enclavestate.NetworkInterface{{Name: "vtnet1", Enclave: 1}, {Name: "vtnet0", Enclave: 2}}}); err != nil {
		t.Fatal(err)
	}
}

func block(v bool) func(*View, *netclass.Config) error {
	return func(_ *View, c *netclass.Config) error {
		c.SetBlocks("vtnet0", netclass.Blocks{Private: &v})
		return nil
	}
}

func count(aud *audit.Memory, name string) (n int) {
	for _, e := range aud.Snapshot() {
		if strings.HasPrefix(e, "event="+name+" ") {
			n++
		}
	}
	return n
}

func TestApply(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, pf, aud := bench(t)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go m.Run(ctx)
		m.Wait(ctx, time.Second)
		synctest.Wait()
		// Au démarrage : les cinq classes d'edge, jamais celles de mgmt.
		if n := pf.set(nil); n != 5 || pf.entries("2 vtnet0 BOGON") == 0 || pf.entries("2 vtnet0 PRIVATE") != 0 {
			t.Fatalf("démarrage : %d envois", n)
		}
		state := func(want string) {
			t.Helper()
			v, err := m.View()
			if err != nil {
				t.Fatal(err)
			}
			if got, reason := m.Application(v, "vtnet0"); got != want || strings.Contains(reason, "\x1b") {
				t.Errorf("application : %s (%q), attendu %s", got, reason, want)
			}
			if got, _ := m.Application(v, "vtnet1"); got != Periodic {
				t.Errorf("mgmt : %s", got)
			}
		}
		if _, err := m.Update(false, block(true)); err != nil {
			t.Fatal(err)
		}
		m.Wait(ctx, time.Second)
		state(Applied)
		if got := pf.seen(); !slices.Equal(got, []string{"2 vtnet0 PRIVATE"}) || !pf.saved || pf.entries("2 vtnet0 PRIVATE") == 0 {
			t.Fatalf("seul l'écart part, après l'écriture : %v", got)
		}
		// Case décochée : contenu vide. Échec : rejoué, de plus en plus tard, une seule alerte.
		pf.set(errors.New("cloison-pfd : injoignable\x1b[2J"))
		if _, err := m.Update(false, block(false)); err != nil {
			t.Fatal(err)
		}
		m.Wait(ctx, time.Second)
		state(Failed)
		time.Sleep(10 * time.Minute)
		if n := pf.set(nil); n < 12 || n > 20 {
			t.Errorf("%d essais en 10 min", n)
		}
		if count(aud, "network.class.failed") != 1 {
			t.Errorf("alertes : %v", aud.Snapshot())
		}
		time.Sleep(retryMax + time.Second)
		state(Applied)
		if pf.entries("2 vtnet0 PRIVATE") != 0 || len(pf.seen()) != 1 {
			t.Errorf("après reprise : %v", pf.seen())
		}
		// Un échec, même sur un contenu revenu à l'identique, fait tout renvoyer : la
		// requête a pu agir.
		pf.set(errors.New("panne"))
		if _, err := m.Update(false, block(true)); err != nil {
			t.Fatal(err)
		}
		m.Wait(ctx, time.Second)
		pf.set(nil)
		if _, err := m.Update(false, block(false)); err != nil {
			t.Fatal(err)
		}
		m.Wait(ctx, time.Second)
		if len(pf.seen()) != 1 {
			t.Errorf("contenu incertain non renvoyé : %v", pf.seen())
		}
		// Déclaration changée hors de l'API : reprise d'elle-même.
		pf.set(nil)
		yes := true
		_ = enclavestate.WriteNetwork(m.Published, &enclavestate.Network{Version: enclavestate.Version, BootID: "b1", Applied: netclass.Config{Version: 1},
			Interfaces: []enclavestate.NetworkInterface{{Name: "vtnet1", Enclave: 1}, {Name: "vtnet0", Enclave: 2, Declared: netclass.Blocks{Public: &yes}}}})
		time.Sleep(retryMax + time.Second)
		if got := pf.seen(); !slices.Equal(got, []string{"2 vtnet0 PUBLIC"}) {
			t.Errorf("déclaration : %v", got)
		}
	})
}

// Redémarrage de l'API entre l'écriture et l'application : la configuration part quand même.
func TestRestart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, pf, _ := bench(t)
		if _, err := m.Update(false, block(true)); err != nil { // Run ne tourne pas : arrêt aussitôt après
			t.Fatal(err)
		}
		again := &Manager{Path: m.Path, Published: m.Published, BootID: m.BootID, PF: pf, Audit: m.Audit}
		go again.Run(t.Context())
		synctest.Wait()
		if pf.entries("2 vtnet0 PRIVATE") == 0 {
			t.Error("configuration écrite non appliquée")
		}
	})
}

func TestConcurrentUpdates(t *testing.T) {
	m, _, _ := bench(t)
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := m.Update(false, func(_ *View, c *netclass.Config) error {
				c.SetBlocks(fmt.Sprintf("vlan%d", i), netclass.Blocks{})
				return nil
			}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if v, err := m.View(); err != nil || len(v.Policy.Config().Interfaces) != 40 {
		t.Errorf("modifications perdues : %v", err)
	}
}

func TestUpdateRefused(t *testing.T) {
	m, _, _ := bench(t)
	if _, err := m.Update(true, block(true)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(m.Path); err == nil {
		t.Error("essai écrit")
	}
	if _, err := m.Update(false, func(_ *View, c *netclass.Config) error {
		c.SetAlias("NET_BOGON", []string{"0.0.0.0/0"})
		return nil
	}); !errors.Is(err, netclass.ErrTooWide) {
		t.Errorf("refus : %v", err)
	}
	if _, err := os.Stat(m.Path); err == nil {
		t.Error("configuration refusée écrite")
	}
	m.Path = filepath.Join(m.Path, "sans", "repertoire")
	if _, err := m.Update(false, block(true)); !errors.Is(err, ErrNotSaved) {
		t.Errorf("écriture impossible : %v", err)
	}
}

// Fichier corrompu : la configuration en vigueur sert de base, et l'écriture le répare.
func TestCorrupted(t *testing.T) {
	m, _, aud := bench(t)
	v, err := m.Update(false, block(true))
	if err != nil {
		t.Fatal(err)
	}
	c := v.Policy.Config()
	publish(t, m, "b1", &c)
	if err := os.WriteFile(m.Path, []byte(`{"version":1`), 0o600); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if v, err = m.View(); err != nil {
			t.Fatal(err)
		}
	}
	if b, _ := v.Blocks("vtnet0"); !b.Refuses(netclass.Private) || count(aud, "network.config.refused") != 1 {
		t.Errorf("dernière valide non reprise, ou alertes : %v", aud.Snapshot())
	}
	if _, err := m.Update(false, func(_ *View, c *netclass.Config) error { c.SetAlias("NET_BOGON", []string{}); return nil }); err != nil {
		t.Fatal(err)
	}
	if p, err := netclass.Load(m.Path); err != nil || !p.Blocks("vtnet0", netclass.Blocks{}).Refuses(netclass.Private) {
		t.Errorf("réparation : %v", err)
	}
	// Rien de publié pour ce démarrage : rien à reprendre, donc rien à écraser.
	if err := os.WriteFile(m.Path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	publish(t, m, "b0", &c)
	if _, err := m.Update(false, block(false)); !errors.Is(err, ErrUnavailable) {
		t.Errorf("publication d'un autre démarrage : %v", err)
	}
	if b, _ := os.ReadFile(m.Path); string(b) != "{" {
		t.Error("fichier refusé écrasé")
	}
}
