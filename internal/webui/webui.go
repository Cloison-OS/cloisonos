// SPDX-License-Identifier: BSD-2-Clause

// Package webui porte l'interface web de l'appliance (squelette v0, cloisonos#22) :
// des fichiers statiques embarqués dans cloison-apid et servis par l'API à la
// racine, derrière le même TLS (ADR-0025 § 5, A32.6).
//
// HTML, CSS et modules ES natifs, sans framework ni étape de construction ;
// aucune ressource externe. L'interface est un client de l'API comme les autres
// (ADR-0038) : elle n'a ni route ni format qui lui soit propre.
//
// Les en-têtes de sécurité (CSP, etc.) sont posés par le paquet api.
package webui

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"io/fs"
	"net/http"
	"path"
	"time"
)

//go:embed static
var static embed.FS

// types : liste fermée des types servis. Un fichier d'une autre extension dans
// static/ fait échouer le démarrage (et les tests), plutôt que d'être servi avec
// un type deviné.
var types = map[string]string{
	".html": "text/html; charset=utf-8",
	".css":  "text/css; charset=utf-8",
	".js":   "text/javascript; charset=utf-8",
	".svg":  "image/svg+xml",
	".png":  "image/png",
}

type file struct {
	ctype string
	etag  string
	body  []byte
}

// Handler sert les fichiers embarqués : « / » rend index.html, tout autre chemin
// doit être celui d'un fichier, à l'octet près. Ni liste de répertoire, ni
// redirection, ni accès au système de fichiers de l'appliance.
func Handler() http.Handler {
	files := map[string]file{}
	err := fs.WalkDir(static, "static", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		ctype, ok := types[path.Ext(p)]
		if !ok {
			return &fs.PathError{Op: "embed", Path: p, Err: fs.ErrInvalid}
		}
		body, err := static.ReadFile(p)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(body)
		files[p[len("static"):]] = file{ctype: ctype, etag: `"` + hex.EncodeToString(sum[:12]) + `"`, body: body}
		return nil
	})
	if err != nil {
		panic("webui : " + err.Error())
	}
	index, ok := files["/index.html"]
	if !ok {
		panic("webui : index.html absent")
	}
	delete(files, "/index.html")
	files["/"] = index

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Méthode non admise.", http.StatusMethodNotAllowed)
			return
		}
		f, ok := files[r.URL.Path]
		if !ok {
			http.Error(w, "Page inconnue.", http.StatusNotFound)
			return
		}
		hd := w.Header()
		hd.Set("Content-Type", f.ctype)
		// Revalidation à chaque usage : après une mise à jour de l'appliance, le
		// navigateur ne garde aucun fichier périmé ; l'ETag évite de les renvoyer.
		hd.Set("Cache-Control", "no-cache")
		hd.Set("ETag", f.etag)
		http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(f.body))
	})
}
