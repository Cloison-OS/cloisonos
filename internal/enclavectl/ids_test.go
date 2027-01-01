// SPDX-License-Identifier: BSD-2-Clause

package enclavectl

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/audit"
	"github.com/Cloison-OS/cloisonos/internal/enclavestate"
	"github.com/Cloison-OS/cloisonos/internal/naming"
)

// uuids rend les UUID de l'état : « nom=uuid », Enclaves puis interfaces.
func (b *bench) uuids() map[string]string {
	m := map[string]string{}
	for _, e := range b.state().Enclaves {
		m[e.Name] = e.UUID
		for _, i := range e.Interfaces {
			m[i.Name] = i.UUID
		}
	}
	return m
}

func TestIdentities(t *testing.T) {
	af := dual()
	for i := range af.Interfaces {
		af.Interfaces[i].Source = "declared"
	}
	b := newBench(t, af)
	b.BootID = func() string { return enclavestate.FormatBootID("0123456789abcdef") }
	if err := b.Up(t.Context()); err != nil {
		t.Fatal(err)
	}
	st := b.state()
	if st.BootID != "30313233343536373839616263646566" {
		t.Errorf("boot_id %q", st.BootID)
	}
	first := b.uuids()
	for _, n := range []string{"system", "mgmt", "edge", "vtnet0", "vtnet1", "epair0a", "epair0b"} {
		if !enclavestate.ValidUUID(first[n]) {
			t.Errorf("%s : UUID %q", n, first[n])
		}
	}
	// Contraintes du lecteur (API) : trois Enclaves, noms valides, pas de lo0.
	for id, e := range st.Enclaves {
		if e.ID != uint32(id) || len(st.Enclaves) != 3 {
			t.Errorf("Enclave %+v", e)
		}
		for _, i := range e.Interfaces {
			if err := naming.CheckName(i.Name); err != nil || len(i.Name) > 15 || i.Name == "lo0" {
				t.Errorf("interface %q : %v", i.Name, err)
			}
			if i.EnclaveLink != (i.Selector == nil) || i.EnclaveLink != (i.Source == "") {
				t.Errorf("%s : sélecteur %v, origine %q", i.Name, i.Selector, i.Source)
			}
		}
	}
	path := filepath.Join(b.StateDir, IDsFile)
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("fichier des UUID : %v", err)
	}
	same := func(when string, want bool) {
		t.Helper()
		for n, u := range b.uuids() {
			if (u == first[n]) != want {
				t.Errorf("%s : %s %s, d'abord %s", when, n, u, first[n])
			}
		}
	}
	// Relevé, arrêt, attribution devenue illisible : mêmes UUID.
	if err := b.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	same("relevé", true)
	assign := filepath.Join(b.StateDir, "interfaces.json")
	kept, _ := os.ReadFile(assign)
	_ = os.WriteFile(assign, []byte("{"), 0o600)
	_ = b.Down(t.Context())
	same("arrêt", true)
	// Autre instance, puis fichier abîmé : nouveaux UUID.
	_ = os.WriteFile(assign, []byte(strings.Replace(string(kept), `"instance_id":"`, `"instance_id":"x`, 1)), 0o600)
	_ = b.Down(t.Context())
	same("autre instance", false)
	first = b.uuids()
	_ = os.WriteFile(path, []byte(`{"version":1,"enclaves":{"mgmt":"x"}}`), 0o600)
	_ = b.Down(t.Context())
	same("fichier abîmé", false)
	if ev := b.Audit.(*audit.Memory).Snapshot(); !strings.Contains(strings.Join(ev, "\n"), "enclaves.uuid.renewed") {
		t.Error("renouvellement non journalisé")
	}
}

// Sans attribution ni UUID déjà tirés, rien n'est tiré : l'instance est inconnue.
func TestIdentitiesUnknownInstance(t *testing.T) {
	b := newBench(t, nil)
	if b.Up(t.Context()) == nil {
		t.Fatal("créées sans attribution")
	}
	if u := b.uuids(); u["mgmt"] != "" {
		t.Errorf("UUID %v", u)
	}
	if _, err := os.Stat(filepath.Join(b.StateDir, IDsFile)); err == nil {
		t.Error("fichier des UUID écrit")
	}
}

func TestNewUUID(t *testing.T) {
	now := time.UnixMilli(0x019b59e82c41)
	a, b := naming.NewUUID(now), naming.NewUUID(now)
	if !enclavestate.ValidUUID(a) || a == b || !strings.HasPrefix(a, "019b59e8-2c41-7") {
		t.Errorf("%s %s", a, b)
	}
	if got := enclavestate.FormatBootID("0123456789abcde"); got != "30313233343536373839616263646500" {
		t.Errorf("octet nul final : %q", got)
	}
	if enclavestate.FormatBootID("") != "" {
		t.Error("forme inattendue admise")
	}
}
