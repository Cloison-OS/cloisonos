// SPDX-License-Identifier: BSD-2-Clause

package status

import (
	"errors"
	"io"
	"os"
	"regexp"
	"strings"
)

// NamePattern : nom court rendu sans session, une étiquette de nom d'hôte (RFC
// 1123), ou rien si l'hôte n'en a pas.
const NamePattern = `^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)?$`

// MachineIDPattern : identifiant de machine, tel que /etc/machine-id l'écrit.
const MachineIDPattern = `^[0-9a-f]{32}$`

var (
	nameRE      = regexp.MustCompile(NamePattern)
	machineIDRE = regexp.MustCompile(MachineIDPattern)
	uuidRE      = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
)

// ShortName rend la première étiquette d'un nom d'hôte, jamais le domaine ; vide si
// ce n'est pas une étiquette valide, plutôt que de publier autre chose qu'un nom.
func ShortName(host string) string {
	name, _, _ := strings.Cut(host, ".")
	if !nameRE.MatchString(name) {
		return ""
	}
	return name
}

// readMachineID lit l'identifiant de machine ; vide s'il est absent ou mal formé.
func readMachineID(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	b, _ := io.ReadAll(io.LimitReader(f, 64))
	id := strings.TrimSpace(string(b))
	if !machineIDRE.MatchString(id) {
		return ""
	}
	return id
}

// ParseVMUUID lit l'UUID SMBIOS du système (celui de la machine virtuelle chez un
// hyperviseur), casse indifférente. Vide, ou tout à 0 ou à F (non attribué, SMBIOS
// § 7.2.1) : aucun UUID.
func ParseVMUUID(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return "", nil
	}
	if !uuidRE.MatchString(s) {
		return "", errors.New("UUID attendu, en forme longue")
	}
	if strings.Trim(s, "0-") == "" || strings.Trim(s, "f-") == "" {
		return "", nil
	}
	return s, nil
}
