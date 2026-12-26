// SPDX-License-Identifier: BSD-2-Clause

package cinit

import "github.com/Cloison-OS/cloisonos/internal/flavor"

// Flavors de CloisonOS (ADR-0010), lues par le paquet flavor : une seule source,
// /etc/cloison/flavor, Locked au moindre doute.
const (
	Flex   = string(flavor.Flex)
	Locked = string(flavor.Locked)
)

// compiledLocked : binaire compilé avec l'étiquette « locked ».
const compiledLocked = flavor.Compiled == flavor.Locked

// readFlavor rend la flavor en vigueur et le motif d'un repli sur Locked.
func readFlavor(path string) (string, string) {
	f, reason := flavor.Read(path)
	return string(f), reason
}
