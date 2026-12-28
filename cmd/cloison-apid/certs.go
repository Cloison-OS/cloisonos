// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/atomicfile"
	"github.com/Cloison-OS/cloisonos/internal/audit"
	"github.com/Cloison-OS/cloisonos/internal/certinfo"
)

// Cadence des échanges avec cloison-secretd.
const (
	certTick    = time.Minute // contrôle local de l'échéance, sans échange
	chainPeriod = time.Hour   // relecture de la chaîne : intermédiaire renouvelé ou noms changés
	alertPeriod = time.Hour   // rappel d'une panne qui dure
	backoffMin  = 500 * time.Millisecond
	backoffMax  = 30 * time.Second
)

// issuer est ce que l'API demande à cloison-secretd (secretd.Client).
type issuer interface {
	APIChain(ctx context.Context) ([]*x509.Certificate, error)
	APICert(ctx context.Context, csr []byte) ([]*x509.Certificate, error)
}

// certSource tient le certificat courant de l'API. Sa clé est tirée ici, ne vit qu'en
// mémoire et change à chaque émission : ni cloison-secretd ni le disque ne la voient.
// L'autorité, elle, n'est jamais dans ce processus.
type certSource struct {
	from     issuer
	rootPath string // racine publique, écrite pour la CLI et les profils
	aud      audit.Logger
	now      func() time.Time

	cur       atomic.Pointer[tls.Certificate]
	chainRead time.Time // dernière relecture de la chaîne

	down      bool // cloison-secretd en panne, vu d'ici
	lastAlert time.Time
	lastState string // état du certificat à la dernière alerte
}

func newCertSource(from issuer, rootPath string, aud audit.Logger) *certSource {
	return &certSource{from: from, rootPath: rootPath, aud: aud, now: time.Now}
}

// getCertificate sert la chaîne complète (feuille, intermédiaire, racine).
func (cs *certSource) getCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	if c := cs.cur.Load(); c != nil {
		return c, nil
	}
	return nil, errors.New("aucun certificat")
}

// wait obtient le premier certificat, en réessayant avec recul tant que
// cloison-secretd ne répond pas ; erreur seulement si ctx se termine.
func (cs *certSource) wait(ctx context.Context) error {
	for delay := backoffMin; ; delay = min(2*delay, backoffMax) {
		if cs.step(ctx) == nil {
			return nil
		}
		if !sleep(ctx, delay) {
			return ctx.Err()
		}
	}
}

// run tient le certificat à jour jusqu'à la fin de ctx. En panne de cloison-secretd,
// le certificat courant continue de servir.
func (cs *certSource) run(ctx context.Context) {
	delay := certTick
	for sleep(ctx, delay) {
		if cs.step(ctx) == nil {
			delay = certTick
		} else if delay == certTick {
			delay = backoffMin
		} else {
			delay = min(2*delay, backoffMax)
		}
	}
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// step fait ce qui est dû, et signale le début, la durée et la fin d'une panne.
func (cs *certSource) step(ctx context.Context) error {
	err := cs.refresh(ctx)
	now := cs.now()
	switch {
	case err != nil && ctx.Err() != nil: // arrêt demandé
	case err != nil:
		// Dès le premier échec, puis à chaque rappel, et sans attendre le rappel si le
		// certificat servi vient d'expirer : les clients le refusent alors.
		state, notAfter := cs.serving(now)
		if !cs.down || state != cs.lastState || now.Sub(cs.lastAlert) >= alertPeriod {
			audit.Alert(cs.aud, "tls.certificate.unavailable", "reason", err.Error(), "serving", state, "not_after", notAfter)
			log.Printf("certificat de l'API (%s, échéance %s) : %v ; nouvel essai", state, notAfter, err)
			cs.lastAlert, cs.lastState = now, state
		}
		cs.down = true
	case cs.down:
		cs.down = false
		cs.aud.Event("tls.certificate.recovered")
		log.Print("cloison-secretd répond de nouveau")
	}
	return err
}

// serving dit ce que l'API présente : "none", "valid", ou "invalid" hors des dates du
// certificat ; et son échéance ("-" sans certificat).
func (cs *certSource) serving(now time.Time) (state, notAfter string) {
	c := cs.cur.Load()
	if c == nil {
		return "none", "-"
	}
	state = "valid"
	if now.Before(c.Leaf.NotBefore) || !now.Before(c.Leaf.NotAfter) {
		state = "invalid"
	}
	return state, c.Leaf.NotAfter.UTC().Format(time.RFC3339)
}

// refresh demande un certificat s'il manque, s'il est entré dans le dernier tiers de sa
// vie, ou si la chaîne de l'appliance a changé.
func (cs *certSource) refresh(ctx context.Context) error {
	now := cs.now()
	c := cs.cur.Load()
	if c == nil || certinfo.NeedsRenewal(c.Leaf, now) {
		return cs.issue(ctx)
	}
	if since := now.Sub(cs.chainRead); !cs.down && since >= 0 && since < chainPeriod {
		return nil
	}
	chain, err := cs.from.APIChain(ctx)
	if err != nil {
		return err
	}
	if !bytes.Equal(chain[0].Raw, c.Certificate[1]) || !bytes.Equal(chain[1].Raw, c.Certificate[2]) {
		return cs.issue(ctx)
	}
	cs.chainRead = now
	return nil
}

// issue tire une clé, fait émettre son certificat et le met en service.
func (cs *certSource) issue(ctx context.Context) error {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return err
	}
	// Demande sans nom : cloison-secretd choisit les noms, et ne lirait pas ceux-ci.
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		return err
	}
	chain, err := cs.from.APICert(ctx, csr)
	if err != nil {
		return err
	}
	now := cs.now()
	if err := verify(chain, &key.PublicKey, now); err != nil {
		return fmt.Errorf("chaîne reçue refusée : %w", err)
	}
	leaf, root := chain[0], chain[2]
	if err := cs.publishRoot(root); err != nil {
		return fmt.Errorf("racine : %w", err)
	}
	// Chaîne servie : feuille, intermédiaire, puis la racine (RFC 8446 § 4.4.2 l'admet).
	// La CLI, qui n'en connaît que l'empreinte lue à la console, en tire la racine avant
	// de vérifier la chaîne normalement (ADR-0026, révision du 2026-12-25, point 7) ; un
	// client qui détient déjà la racine l'ignore.
	cs.cur.Store(&tls.Certificate{Certificate: [][]byte{leaf.Raw, chain[1].Raw, root.Raw}, PrivateKey: key, Leaf: leaf})
	cs.chainRead = now
	cs.aud.Event("tls.certificate.installed", "serial", leaf.SerialNumber.Text(16), "not_after", leaf.NotAfter.UTC().Format(time.RFC3339))
	return nil
}

// verify contrôle la chaîne reçue comme le fera un client : elle porte notre clé et
// mène à sa racine.
func verify(chain []*x509.Certificate, key *ecdsa.PublicKey, now time.Time) error {
	if len(chain) != 3 {
		return errors.New("trois certificats attendus")
	}
	if !key.Equal(chain[0].PublicKey) {
		return errors.New("autre clé que la nôtre")
	}
	// Chaque maillon signé par le suivant, autorité, jusqu'à une racine autosignée.
	for i, c := range chain {
		if err := c.CheckSignatureFrom(chain[min(i+1, 2)]); err != nil {
			return err
		}
	}
	roots, inters := x509.NewCertPool(), x509.NewCertPool()
	inters.AddCert(chain[1])
	roots.AddCert(chain[2])
	_, err := chain[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: inters, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	return err
}

// publishRoot écrit la racine publique (PEM, 0644), à distribuer à la CLI et aux
// profils, si elle a changé. Une racine qui change invalide tous les clients : alerte.
func (cs *certSource) publishRoot(root *x509.Certificate) error {
	want := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw})
	old, err := os.ReadFile(cs.rootPath)
	if err == nil && bytes.Equal(old, want) {
		return nil
	}
	if err == nil {
		audit.Alert(cs.aud, "tls.root.changed", "fingerprint", certinfo.Hex(root.Raw))
	}
	if err := os.MkdirAll(filepath.Dir(cs.rootPath), 0o700); err != nil {
		return err
	}
	return atomicfile.Write(cs.rootPath, want, 0o644)
}
