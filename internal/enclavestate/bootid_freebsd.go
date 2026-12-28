// SPDX-License-Identifier: BSD-2-Clause

package enclavestate

import "syscall"

// KernelBootID rend l'identifiant du démarrage courant (kern.boot_id), en hexadécimal.
func KernelBootID() string {
	raw, err := syscall.Sysctl("kern.boot_id")
	if err != nil {
		return ""
	}
	return FormatBootID(raw)
}
