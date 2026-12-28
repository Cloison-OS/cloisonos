// SPDX-License-Identifier: BSD-2-Clause

package enclavectl

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/atomicfile"
	"github.com/Cloison-OS/cloisonos/internal/audit"
	"github.com/Cloison-OS/cloisonos/internal/cinit"
	"github.com/Cloison-OS/cloisonos/internal/cinit/ifsel"
	"github.com/Cloison-OS/cloisonos/internal/enclavestate"
)

// IDsFile garde les UUID, dans le répertoire d'état de cloison-init (root, 0700). La
// généralisation de l'image doit l'effacer avec interfaces.json.
const IDsFile = "enclave-ids.json"

const maxIDs = 64 << 10

// identities sont les UUID tirés pour cette instance.
type identities struct {
	Version int `json:"version"` // 1
	// InstanceID est celui d'interfaces.json : une autre instance (image clonée sans
	// être généralisée) tire ses propres UUID.
	InstanceID string            `json:"instance_id"`
	Enclaves   map[string]string `json:"enclaves"`
	Interfaces map[string]string `json:"interfaces"`
}

func loadIdentities(path string) (*identities, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxIDs+1))
	if err != nil {
		return nil, err
	}
	var ids identities
	if len(b) > maxIDs || json.Unmarshal(b, &ids) != nil || ids.Version != 1 {
		return nil, errors.New("fichier illisible")
	}
	seen := map[string]bool{}
	for _, m := range []map[string]string{ids.Enclaves, ids.Interfaces} {
		for _, u := range m {
			if !enclavestate.ValidUUID(u) || seen[u] {
				return nil, errors.New("UUID invalide ou en double")
			}
			seen[u] = true
		}
	}
	return &ids, nil
}

// complete ajoute à l'état le démarrage courant, l'origine de chaque rattachement et
// les UUID. Ces champs sont facultatifs : un défaut est signalé, sans faire échouer
// les Enclaves.
func (t *Tool) complete(st *enclavestate.File) {
	if t.BootID != nil {
		st.BootID = t.BootID()
	}
	af, err := cinit.LoadAssignments(t.StateDir)
	if err != nil {
		af = nil
	}
	if af != nil {
		by := map[string]ifsel.Assignment{}
		for _, a := range af.Interfaces {
			by[a.Name] = a
		}
		for _, e := range st.Enclaves {
			for i := range e.Interfaces {
				n := &e.Interfaces[i]
				a, ok := by[n.Name]
				if !ok || n.Link {
					continue
				}
				if s := a.Selector; s.Validate() == nil {
					n.Selector = &s
				}
				if enclavestate.ValidSource(a.Source) {
					n.Source = a.Source
				}
			}
		}
	}
	if err := t.identify(st, af); err != nil {
		audit.Alert(t.Audit, "enclaves.uuid.failed", "reason", clip(err.Error(), 200))
	}
}

// identify donne leurs UUID aux Enclaves et aux interfaces de l'état. Un UUID est tiré
// à la première apparition du nom, et enregistré avant d'être publié.
func (t *Tool) identify(st *enclavestate.File, af *cinit.AssignmentFile) error {
	path := filepath.Join(t.StateDir, IDsFile)
	ids, err := loadIdentities(path)
	switch {
	case err != nil && !errors.Is(err, os.ErrNotExist):
		// Abîmé : nouveaux UUID, et on le dit.
		audit.Alert(t.Audit, "enclaves.uuid.renewed", "reason", clip(err.Error(), 200))
		ids = nil
	case ids != nil && af != nil && ids.InstanceID != af.InstanceID:
		t.Audit.Event("enclaves.uuid.renewed", "reason", "autre instance")
		ids = nil
	}
	if ids == nil {
		if af == nil {
			return nil // instance inconnue : rien à tirer encore
		}
		ids = &identities{Version: 1, InstanceID: af.InstanceID}
	}
	if ids.Enclaves == nil {
		ids.Enclaves = map[string]string{}
	}
	if ids.Interfaces == nil {
		ids.Interfaces = map[string]string{}
	}
	drawn := false
	get := func(m map[string]string, name string) string {
		if m[name] == "" {
			m[name] = newUUID(t.now())
			drawn = true
		}
		return m[name]
	}
	for _, e := range st.Enclaves {
		get(ids.Enclaves, e.Name)
		for _, i := range e.Interfaces {
			get(ids.Interfaces, i.Name)
		}
	}
	if drawn {
		b, err := json.MarshalIndent(ids, "", "  ")
		if err != nil {
			return err
		}
		if err := atomicfile.Write(path, append(b, '\n'), 0o600); err != nil {
			return err
		}
	}
	for n := range st.Enclaves {
		e := &st.Enclaves[n]
		e.UUID = ids.Enclaves[e.Name]
		for i := range e.Interfaces {
			e.Interfaces[i].UUID = ids.Interfaces[e.Interfaces[i].Name]
		}
	}
	return nil
}

// newUUID tire un UUID version 7 (RFC 9562, § 5.7) : 48 bits d'heure, 74 de hasard.
func newUUID(now time.Time) string {
	var u [16]byte
	_, _ = rand.Read(u[:]) // n'échoue jamais (Go 1.24)
	ms := now.UnixMilli()
	for i := range 6 {
		u[i] = byte(ms >> (40 - 8*i))
	}
	u[6] = u[6]&0x0f | 0x70
	u[8] = u[8]&0x3f | 0x80
	h := hex.EncodeToString(u[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// formatBootID met en forme kern.boot_id. syscall.Sysctl retire un dernier octet nul.
func formatBootID(raw string) string {
	b := []byte(raw)
	if len(b) == 15 {
		b = append(b, 0)
	}
	if len(b) != 16 {
		return ""
	}
	return hex.EncodeToString(b)
}
