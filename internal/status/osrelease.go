// SPDX-License-Identifier: BSD-2-Clause

package status

import (
	"bufio"
	"io"
	"os"
	"strings"
)

// ParseOSRelease lit un fichier os-release (clé=valeur, guillemets facultatifs).
func ParseOSRelease(r io.Reader) map[string]string {
	m := make(map[string]string)
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		m[k] = v
	}
	return m
}

// OSVersion rend VERSION_ID du fichier os-release path ; vide s'il est illisible.
func OSVersion(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	return ParseOSRelease(io.LimitReader(f, 64<<10))["VERSION_ID"]
}
