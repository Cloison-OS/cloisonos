// SPDX-License-Identifier: BSD-2-Clause

package enclavestate

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Cloison-OS/cloisonos/internal/mgmtnet"
)

// AdminInterfaces rend les interfaces d'administration : celles de mgmt, hors lien
// inter-Enclave. Vide si mgmt n'est pas en place.
func (f *File) AdminInterfaces() []Interface {
	e, ok := f.Find(Mgmt)
	if !ok || e.Status != Up {
		return nil
	}
	var out []Interface
	for _, i := range e.Interfaces {
		if !i.EnclaveLink {
			out = append(out, i)
		}
	}
	return out
}

// AdminAddrs rend les adresses d'administration : celles des interfaces
// d'administration comprises dans les plages compilées (ADR-0032), hors lien local.
// L'état vient d'une jail : ce contrôle est refait ici, chez chaque lecteur.
func (f *File) AdminAddrs() []netip.Addr {
	var out []netip.Addr
	for _, i := range f.AdminInterfaces() {
		for _, p := range i.Addresses {
			out = admit(out, p.Addr())
		}
	}
	return out
}

// admit ajoute une adresse si elle est d'administration et nouvelle.
func admit(out []netip.Addr, a netip.Addr) []netip.Addr {
	a = a.Unmap().WithZone("")
	if a.IsLinkLocalUnicast() || a.IsUnspecified() || !mgmtnet.Allowed(a) || slices.Contains(out, a) {
		return out
	}
	return append(out, a)
}

// AdminNote est le fichier, à côté de l'état, où cloison-enclave garde les adresses
// d'administration du dernier relevé réussi de mgmt : root seul, séparées par des espaces.
const AdminNote = "note.admin-addrs"

// LastAdminAddrs rend ces adresses, contrôlées comme celles de l'état. Vide si les Enclaves
// ont été défaites, ou n'ont jamais existé.
func LastAdminAddrs(statePath string) []netip.Addr {
	b, _ := os.ReadFile(filepath.Join(filepath.Dir(statePath), AdminNote))
	var out []netip.Addr
	for _, s := range strings.Fields(string(b)) {
		if a, err := netip.ParseAddr(s); err == nil {
			out = admit(out, a)
		}
	}
	return out
}

// Failures rend la cause d'échec de chaque Enclave en échec, par nom.
func (f *File) Failures() []string {
	var out []string
	for _, e := range f.Enclaves {
		if e.Status == Failed {
			out = append(out, e.Name+" : "+e.Error)
		}
	}
	return out
}
