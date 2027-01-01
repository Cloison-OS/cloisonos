// SPDX-License-Identifier: BSD-2-Clause

package enclavectl

import (
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// Application immédiate. L'API enregistre toute sa configuration réseau dans un seul fichier,
// qu'elle remplace par renommage. Ce remplacement est le signal : il ne porte aucune donnée, et
// l'API n'a rien d'autre à joindre. Le relevé qui suit est celui de chaque minute, qui reste le
// filet.

const (
	// settleDelay : la réponse de l'API part avant que son adresse change ; les écritures
	// voisines ne font qu'un relevé.
	settleDelay = time.Second
	// restDelay : repos après un relevé, pour qu'une rafale n'occupe pas l'hôte.
	restDelay = 4 * time.Second
)

// Watch lance refresh à son départ, puis à chaque remplacement du fichier path. Il ne lit pas
// ce fichier. Il ne rend la main qu'en échec.
func Watch(path string, refresh func()) error {
	wait, err := dirEvents(filepath.Dir(path))
	if err != nil {
		return err
	}
	return watch(path, wait, time.Sleep, refresh)
}

// watch : wait rend la main si le répertoire a changé depuis son retour précédent. Un changement
// fait pendant un relevé ou un repos en demande donc un autre.
func watch(path string, wait func() error, sleep func(time.Duration), refresh func()) error {
	seen := stampOf(path)
	refresh() // rattrape ce qui a changé sans surveillance
	for {
		if err := wait(); err != nil {
			return err
		}
		sleep(settleDelay)
		// Fichier temporaire, ou autre fichier du répertoire : rien à relire.
		if now := stampOf(path); now != seen {
			seen = now // avant le relevé
			refresh()
			sleep(restDelay)
		}
	}
}

// stamp distingue deux fichiers successifs ; nul : absent.
type stamp struct {
	ino     uint64
	size    int64
	changed int64
}

func stampOf(path string) stamp {
	fi, err := os.Lstat(path)
	if err != nil {
		return stamp{}
	}
	s := stamp{size: fi.Size(), changed: fi.ModTime().UnixNano()}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		s.ino = st.Ino
	}
	return s
}
