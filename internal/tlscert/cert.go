// SPDX-License-Identifier: BSD-2-Clause

// Package tlscert charge le certificat TLS de l'API, ou le génère au premier
// démarrage en attendant la mini-PKI de l'appliance (A23, ADR-0026) :
// ECDSA P-384, signature SHA-384 (ADR-0009). Son empreinte SHA-256 est affichée
// sur la console pour que l'administrateur la vérifie (épinglage par la CLI).
package tlscert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Validity est la durée du certificat provisoire.
const Validity = 397 * 24 * time.Hour

// Fingerprint renvoie l'empreinte SHA-256 d'un certificat DER, en hexadécimal
// majuscule séparé par « : » (forme de openssl x509 -fingerprint -sha256).
func Fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	var b strings.Builder
	for i := 0; i < len(h); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(h[i : i+2])
	}
	return b.String()
}

// LoadOrCreate charge certPath et keyPath, ou les crée s'ils sont tous deux absents.
// hosts donne les noms et adresses du certificat. Renvoie aussi l'empreinte et
// un indicateur de création.
func LoadOrCreate(certPath, keyPath string, hosts []string) (tls.Certificate, string, bool, error) {
	_, errC := os.Stat(certPath)
	_, errK := os.Stat(keyPath)
	created := false
	switch {
	case errors.Is(errC, os.ErrNotExist) && errors.Is(errK, os.ErrNotExist):
		if err := create(certPath, keyPath, hosts, time.Now()); err != nil {
			return tls.Certificate{}, "", false, err
		}
		created = true
	case errC != nil || errK != nil:
		return tls.Certificate{}, "", false, errors.New("tlscert : certificat ou clé manquant (les deux, ou aucun)")
	}
	if fi, err := os.Stat(keyPath); err != nil || fi.Mode().Perm()&0o077 != 0 {
		return tls.Certificate{}, "", false, errors.New("tlscert : la clé doit être en 0600")
	}
	c, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return tls.Certificate{}, "", false, err
	}
	return c, Fingerprint(c.Certificate[0]), created, nil
}

func create(certPath, keyPath string, hosts []string, now time.Time) error {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return err
	}
	tpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "CloisonOS API", Organization: []string{"CloisonOS"}},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(Validity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		SignatureAlgorithm:    x509.ECDSAWithSHA384,
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tpl.IPAddresses = append(tpl.IPAddresses, ip)
		} else if h != "" {
			tpl.DNSNames = append(tpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	pk, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	defer clear(pk)
	if err := writeAtomic(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}), 0o600); err != nil {
		return err
	}
	return writeAtomic(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
}

func writeAtomic(path string, data []byte, mode os.FileMode) (err error) {
	defer clear(data)
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			_ = os.Remove(tmp)
		}
	}()
	if err = f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if _, err = f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
