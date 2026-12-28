// SPDX-License-Identifier: BSD-2-Clause

package cinit

import "path/filepath"

// PendingJournal rend le chemin du journal d'attente du répertoire d'état : un outil
// lancé avant syslogd (cloison-enclave) y ajoute ses événements, que l'étape finale
// de cloison-init rejoue.
func PendingJournal(stateDir string) string { return filepath.Join(stateDir, journalFile) }
