// SPDX-License-Identifier: BSD-2-Clause

// Générateur de la spécification OpenAPI de l'API (cloisonos#45) : écrit
// apispec/openapi.json depuis le code Go (paquet api). Lancé par
// « go generate ./apispec » ; bibliothèque standard seulement.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Cloison-OS/cloisonos/internal/api"
	"github.com/Cloison-OS/cloisonos/internal/openapi"
)

func main() {
	out := flag.String("o", "openapi.json", "fichier à écrire")
	check := flag.Bool("check", false, "ne rien écrire : échoue si le fichier diffère de la spécification produite")
	flag.Parse()
	if err := run(*out, *check); err != nil {
		fmt.Fprintln(os.Stderr, "openapi :", err)
		os.Exit(1)
	}
}

func run(out string, check bool) error {
	b, err := api.OpenAPI()
	if err != nil {
		return err
	}
	if err := openapi.Check(b); err != nil {
		return fmt.Errorf("spécification invalide :\n%w", err)
	}
	if check {
		cur, err := os.ReadFile(out)
		if err != nil {
			return err
		}
		if !bytes.Equal(cur, b) {
			return fmt.Errorf("%s diffère de la spécification produite : lancer go generate ./apispec", out)
		}
		return nil
	}
	// Écriture par fichier temporaire et renommage : jamais de fichier tronqué.
	tmp, err := os.CreateTemp(filepath.Dir(out), ".openapi-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), out)
}
