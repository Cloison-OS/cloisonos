// SPDX-License-Identifier: BSD-2-Clause

// Package certinfo : empreinte et échéance d'un certificat. À part de la mini-PKI,
// pour qu'un client (API, console) n'embarque ni l'autorité ni le cache scellé.
package certinfo

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"strings"
	"time"
)

// Fingerprint renvoie l'empreinte SHA-256 d'un certificat DER, en hexadécimal
// majuscule séparé par « : » (forme de openssl x509 -fingerprint -sha256).
func Fingerprint(der []byte) string {
	h := strings.ToUpper(Hex(der))
	var b strings.Builder
	for i := 0; i < len(h); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(h[i : i+2])
	}
	return b.String()
}

// Hex : SHA-256 en hexadécimal continu (64 caractères, pour l'audit).
func Hex(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// NeedsRenewal indique qu'un certificat est entré dans le dernier tiers de sa
// vie (ou n'est pas valable à now) et doit être renouvelé.
func NeedsRenewal(c *x509.Certificate, now time.Time) bool {
	if now.Before(c.NotBefore) || !now.Before(c.NotAfter) {
		return true
	}
	life := c.NotAfter.Sub(c.NotBefore)
	return now.After(c.NotBefore.Add(life * 2 / 3))
}
