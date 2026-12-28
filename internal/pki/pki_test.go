// SPDX-License-Identifier: BSD-2-Clause

package pki

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io/fs"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/audit"
	"github.com/Cloison-OS/cloisonos/internal/certinfo"
	"github.com/Cloison-OS/cloisonos/internal/flavor"
	"github.com/Cloison-OS/cloisonos/internal/seal"
)

var applianceNames = []string{"flex0.example", "192.0.2.5", "2001:db8::/64"}

type fixture struct {
	dir   string
	store *seal.Store
	aud   *audit.Memory
	now   time.Time
	a     *Authority
}

func (f *fixture) opts() Options {
	return Options{Audit: f.aud, Now: func() time.Time { return f.now }}
}

func openDir(t *testing.T, path string) *os.Root {
	t.Helper()
	d, err := seal.OpenDir(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	if flavor.Compiled == flavor.Locked {
		t.Skip("KEK locale refusée dans un binaire Locked")
	}
	dir := t.TempDir()
	lf, err := seal.NewLocalFactor(openDir(t, filepath.Join(dir, "local")), flavor.Flex)
	if err != nil {
		t.Fatal(err)
	}
	s, err := seal.Create(openDir(t, filepath.Join(dir, "seal")), "essai", lf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	f := &fixture{dir: dir, store: s, aud: &audit.Memory{}, now: time.Now()}
	f.a, err = Init(s, applianceNames, f.opts())
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// verify vérifie une chaîne DER depuis la racine seule.
func verify(root *x509.Certificate, chain [][]byte, now time.Time, dns string, eku ...x509.ExtKeyUsage) error {
	roots, inters := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root)
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return err
	}
	for _, d := range chain[1:] {
		c, err := x509.ParseCertificate(d)
		if err != nil {
			return err
		}
		inters.AddCert(c)
	}
	_, err = leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inters, DNSName: dns, KeyUsages: eku, CurrentTime: now})
	return err
}

func csr(t *testing.T, key any, alg x509.SignatureAlgorithm) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "ignoré"}, DNSNames: []string{"evil.example"}, SignatureAlgorithm: alg,
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func p384(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func checkAlg(t *testing.T, c *x509.Certificate) {
	t.Helper()
	pub, ok := c.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P384() || c.SignatureAlgorithm != x509.ECDSAWithSHA384 {
		t.Fatalf("%s : algorithmes %v %v", c.Subject.CommonName, c.PublicKeyAlgorithm, c.SignatureAlgorithm)
	}
	if c.SerialNumber.BitLen() < 129 || len(c.SubjectKeyId) != 20 {
		t.Fatalf("%s : série %d bits, SKID %d octets", c.Subject.CommonName, c.SerialNumber.BitLen(), len(c.SubjectKeyId))
	}
}

func TestInitLoad(t *testing.T) {
	f := newFixture(t)
	root := f.a.Root()
	checkAlg(t, root)
	if !root.IsCA || root.MaxPathLen != 1 || root.KeyUsage != x509.KeyUsageCertSign|x509.KeyUsageCRLSign ||
		!root.NotAfter.Equal(root.NotBefore.Add(skew).AddDate(10, 0, 0)) {
		t.Fatalf("racine : CA=%v chemin=%d usages=%v %v→%v", root.IsCA, root.MaxPathLen, root.KeyUsage, root.NotBefore, root.NotAfter)
	}
	for _, n := range []string{caServices, caIdentities, caUnlock} {
		c := f.a.Intermediate(n)
		checkAlg(t, c)
		if !c.IsCA || c.MaxPathLen != 0 || !c.MaxPathLenZero || !c.PermittedDNSDomainsCritical {
			t.Fatalf("%s : CA=%v chemin=%d critique=%v", n, c.IsCA, c.MaxPathLen, c.PermittedDNSDomainsCritical)
		}
		if !c.NotAfter.Equal(c.NotBefore.Add(skew).AddDate(2, 0, 0)) {
			t.Fatalf("%s : %v→%v", n, c.NotBefore, c.NotAfter)
		}
		if err := c.CheckSignatureFrom(root); err != nil {
			t.Fatal(err)
		}
	}
	svc := f.a.Intermediate(caServices)
	if strings.Join(svc.PermittedDNSDomains, ",") != "flex0.example,cloison.internal" || len(svc.PermittedIPRanges) != 2 {
		t.Fatalf("contraintes de services : %v %v", svc.PermittedDNSDomains, svc.PermittedIPRanges)
	}
	id := f.a.Intermediate(caIdentities)
	if len(id.ExcludedDNSDomains) != 1 || id.ExcludedDNSDomains[0] != "" || len(id.ExcludedIPRanges) != 2 ||
		len(id.ExtKeyUsage) != 1 || id.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Fatalf("identités : %q %v %v", id.ExcludedDNSDomains, id.ExcludedIPRanges, id.ExtKeyUsage)
	}
	if f.a.Intermediate(caRoot) != nil {
		t.Fatal("la racine n'est pas un intermédiaire")
	}

	fp := f.a.RootFingerprint()
	if len(fp) != 95 || strings.ToUpper(fp) != fp {
		t.Fatalf("empreinte : %q", fp)
	}
	ev := strings.Join(f.aud.Snapshot(), "\n")
	for _, w := range []string{"event=pki.initialized root_sha256=" + certinfo.Hex(root.Raw),
		"profile=root", "profile=intermediate-services", "profile=intermediate-identities", "profile=intermediate-unlock"} {
		if !strings.Contains(ev, w) {
			t.Fatalf("audit sans %q :\n%s", w, ev)
		}
	}

	if _, err := Init(f.store, nil, f.opts()); !errors.Is(err, ErrExists) {
		t.Fatalf("seconde initialisation : %v", err)
	}
	b, err := Load(f.store, f.opts())
	if err != nil {
		t.Fatal(err)
	}
	if b.RootFingerprint() != fp || strings.Join(b.Names(), ",") != "192.0.2.5,2001:db8::/64,flex0.example" {
		t.Fatalf("rechargement : %s %v", b.RootFingerprint(), b.Names())
	}

	// Aucune clé privée en clair sur le disque.
	var keys [][]byte
	for _, n := range []string{caRoot, caServices, caIdentities, caUnlock} {
		k, _ := x509.MarshalPKCS8PrivateKey(f.a.cas[n].key)
		raw, _ := f.a.cas[n].key.Bytes()
		keys = append(keys, k, raw)
	}
	_ = filepath.WalkDir(f.dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, _ := os.ReadFile(p)
		for _, k := range keys {
			if bytes.Contains(data, k) {
				t.Errorf("clé privée en clair dans %s", p)
			}
		}
		if bytes.Contains(data, []byte("PRIVATE KEY")) {
			t.Errorf("PEM de clé dans %s", p)
		}
		return nil
	})

	// Un cache sans PKI.
	lf, _ := seal.NewLocalFactor(openDir(t, filepath.Join(f.dir, "l2")), flavor.Flex)
	s2, _ := seal.Create(openDir(t, filepath.Join(f.dir, "s2")), "essai", lf)
	defer s2.Close()
	if _, err := Load(s2, Options{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cache vide : %v", err)
	}
}

func TestServer(t *testing.T) {
	f := newFixture(t)
	c, err := f.a.GenerateServer([]string{"api.flex0.example", "192.0.2.5", "api.cloison.internal"})
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Certificate) != 2 || !bytes.Equal(c.Certificate[1], f.a.Intermediate(caServices).Raw) {
		t.Fatal("chaîne : feuille puis intermédiaire « services » attendus")
	}
	leaf := c.Leaf
	checkAlg(t, leaf)
	if leaf.IsCA || leaf.NotAfter.Sub(leaf.NotBefore) != ServerValidity || len(leaf.ExtKeyUsage) != 1 ||
		leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth || leaf.KeyUsage != x509.KeyUsageDigitalSignature {
		t.Fatalf("feuille : CA=%v durée=%v EKU=%v", leaf.IsCA, leaf.NotAfter.Sub(leaf.NotBefore), leaf.ExtKeyUsage)
	}
	for _, dns := range []string{"api.flex0.example", "192.0.2.5", "api.cloison.internal"} {
		if err := verify(f.a.Root(), c.Certificate, f.now, dns, x509.ExtKeyUsageServerAuth); err != nil {
			t.Fatalf("%s : %v", dns, err)
		}
	}
	if err := verify(f.a.Root(), c.Certificate, f.now, "", x509.ExtKeyUsageClientAuth); err == nil {
		t.Fatal("certificat serveur accepté en clientAuth")
	}
	if !strings.Contains(strings.Join(f.aud.Snapshot(), "\n"), "ca=services profile=server serial="+serialHex(leaf.SerialNumber)) {
		t.Fatal("émission non journalisée")
	}

	// Hors des noms de l'appliance : refusé à l'émission.
	for _, n := range [][]string{{"evil.example"}, {"198.51.100.7"}, {"flex0.example.evil"}, {"192.0.2.0/24"}, nil, {"a_b"}} {
		if _, err := f.a.GenerateServer(n); err == nil {
			t.Fatalf("émission pour %v acceptée", n)
		}
	}

	// Par une demande : les noms de la demande sont ignorés.
	k := p384(t)
	chain, err := f.a.IssueServerCSR(csr(t, k, x509.ECDSAWithSHA384), []string{"flex0.example"})
	if err != nil {
		t.Fatal(err)
	}
	l2, _ := x509.ParseCertificate(chain[0])
	if strings.Join(l2.DNSNames, ",") != "flex0.example" || !k.PublicKey.Equal(l2.PublicKey) {
		t.Fatalf("CSR : %v", l2.DNSNames)
	}

	if d := l2.NotAfter.Sub(l2.NotBefore); d != ServerValidity {
		t.Fatalf("durée d'un serveur : %v", d)
	}

	// API : même intermédiaire, 7 jours, noms de l'appelant.
	chain, err = f.a.IssueAPICSR(csr(t, k, x509.ECDSAWithSHA384), []string{"flex0.example"})
	if err != nil {
		t.Fatal(err)
	}
	l3, _ := x509.ParseCertificate(chain[0])
	if d := l3.NotAfter.Sub(l3.NotBefore); d != 7*24*time.Hour || strings.Join(l3.DNSNames, ",") != "flex0.example" {
		t.Fatalf("API : durée %v, noms %v", d, l3.DNSNames)
	}
	if !strings.Contains(strings.Join(f.aud.Snapshot(), "\n"), "ca=services profile=api serial="+serialHex(l3.SerialNumber)) {
		t.Fatal("émission pour l'API non journalisée")
	}

	// Déverrouillage : intermédiaire dédié, certificat court.
	u, err := f.a.GenerateUnlock([]string{"flex0.example"})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(u.Certificate[1], f.a.Intermediate(caUnlock).Raw) || u.Leaf.NotAfter.Sub(u.Leaf.NotBefore) != UnlockValidity {
		t.Fatal("certificat de déverrouillage")
	}
	if err := verify(f.a.Root(), u.Certificate, f.now, "flex0.example", x509.ExtKeyUsageServerAuth); err != nil {
		t.Fatal(err)
	}
}

// Certificats émis « artificiellement » avec les clés des intermédiaires, hors
// des contraintes : la vérification standard doit les refuser.
func TestNameConstraints(t *testing.T) {
	f := newFixture(t)
	forge := func(issuer string, dns []string, ips []net.IP, eku x509.ExtKeyUsage) [][]byte {
		is := f.a.cas[issuer]
		k := p384(t)
		c, err := sign(&x509.Certificate{
			Subject: pkix.Name{CommonName: "forgé"}, DNSNames: dns, IPAddresses: ips,
			NotBefore: f.now.Add(-time.Hour), NotAfter: f.now.Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{eku}, BasicConstraintsValid: true,
		}, &k.PublicKey, is.cert, is.key)
		if err != nil {
			t.Fatal(err)
		}
		return [][]byte{c.Raw, is.cert.Raw}
	}
	srv := x509.ExtKeyUsageServerAuth
	cases := []struct {
		name  string
		chain [][]byte
		dns   string
		eku   x509.ExtKeyUsage
	}{
		{"services hors domaine", forge(caServices, []string{"evil.example"}, nil, srv), "evil.example", srv},
		{"services, nom permis et nom hors domaine", forge(caServices, []string{"flex0.example", "evil.example"}, nil, srv), "flex0.example", srv},
		{"services hors plage", forge(caServices, nil, []net.IP{net.ParseIP("198.51.100.7")}, srv), "198.51.100.7", srv},
		{"déverrouillage hors domaine", forge(caUnlock, []string{"evil.example"}, nil, srv), "evil.example", srv},
		{"identités en serveur", forge(caIdentities, []string{"flex0.example"}, nil, srv), "flex0.example", srv},
		// Même sans contrôle d'usage (ExtKeyUsageAny), l'exclusion de tout nom DNS tient.
		{"identités, nom DNS", forge(caIdentities, []string{"flex0.example"}, nil, srv), "flex0.example", x509.ExtKeyUsageAny},
		{"identités, adresse", forge(caIdentities, nil, []net.IP{net.ParseIP("192.0.2.5")}, x509.ExtKeyUsageClientAuth), "", x509.ExtKeyUsageAny},
	}
	for _, c := range cases {
		if err := verify(f.a.Root(), c.chain, f.now, c.dns, c.eku); err == nil {
			t.Errorf("%s : accepté", c.name)
		}
	}
	// Contrôle : le même procédé, dans les contraintes, passe.
	if err := verify(f.a.Root(), forge(caServices, []string{"x.flex0.example"}, nil, srv), f.now, "x.flex0.example", srv); err != nil {
		t.Fatalf("témoin : %v", err)
	}

	// Un certificat d'identité réel ne vaut pas comme serveur.
	chain, err := f.a.IssueClient(ClientRequest{CSR: csr(t, p384(t), x509.ECDSAWithSHA384), Name: "alice", Profile: ProfileNomad})
	if err != nil {
		t.Fatal(err)
	}
	if err := verify(f.a.Root(), chain, f.now, "", x509.ExtKeyUsageServerAuth); err == nil {
		t.Fatal("certificat d'identité accepté comme serveur")
	}
	if err := verify(f.a.Root(), chain, f.now, "", x509.ExtKeyUsageClientAuth); err != nil {
		t.Fatalf("certificat d'identité : %v", err)
	}
}

func TestClientDurationsAndCSR(t *testing.T) {
	f := newFixture(t)
	k := p384(t)
	good := csr(t, k, x509.ECDSAWithSHA384)

	chain, err := f.a.IssueClient(ClientRequest{CSR: good, Name: "poste-1", Profile: ProfileNomad})
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(chain[0])
	checkAlg(t, leaf)
	if !leaf.NotAfter.Equal(leaf.NotBefore.AddDate(1, 0, 0)) || len(leaf.DNSNames) != 0 || leaf.Subject.CommonName != "poste-1" {
		t.Fatalf("nomade : %v→%v %v %q", leaf.NotBefore, leaf.NotAfter, leaf.DNSNames, leaf.Subject.CommonName)
	}
	if !bytes.Equal(chain[1], f.a.Intermediate(caIdentities).Raw) {
		t.Fatal("nomade : intermédiaire « identités » attendu")
	}

	chain, err = f.a.IssueClient(ClientRequest{CSR: good, Name: "ci", Profile: ProfileAutomation})
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ = x509.ParseCertificate(chain[0])
	if leaf.NotAfter.Sub(leaf.NotBefore) != AutomationMaxValidity {
		t.Fatalf("automatisation : %v", leaf.NotAfter.Sub(leaf.NotBefore))
	}
	chain, err = f.a.IssueClient(ClientRequest{CSR: good, Name: "ci", Profile: ProfileAutomation, Validity: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ = x509.ParseCertificate(chain[0])
	if leaf.NotAfter.Sub(leaf.NotBefore) != time.Hour {
		t.Fatalf("automatisation 1 h : %v", leaf.NotAfter.Sub(leaf.NotBefore))
	}

	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Clone(good)
	tampered[len(tampered)-10] ^= 0xff
	bad := []ClientRequest{
		{CSR: good, Name: "ci", Profile: ProfileAutomation, Validity: 25 * time.Hour},
		{CSR: good, Name: "ci", Profile: ProfileAutomation, Validity: -time.Hour},
		{CSR: good, Name: "x", Profile: ProfileNomad, Validity: time.Hour},
		{CSR: good, Name: "", Profile: ProfileNomad},
		{CSR: good, Name: "x", Profile: "server"},
		{CSR: csr(t, p256, x509.ECDSAWithSHA256), Name: "x", Profile: ProfileNomad},
		{CSR: csr(t, rk, x509.SHA384WithRSA), Name: "x", Profile: ProfileNomad},
		{CSR: csr(t, k, x509.ECDSAWithSHA256), Name: "x", Profile: ProfileNomad},
		{CSR: tampered, Name: "x", Profile: ProfileNomad},
		{CSR: []byte("pas une demande"), Name: "x", Profile: ProfileNomad},
	}
	for i, r := range bad {
		if _, err := f.a.IssueClient(r); err == nil {
			t.Errorf("demande %d acceptée", i)
		}
	}
	if _, err := ParseCSR(csr(t, p256, x509.ECDSAWithSHA384)); !errors.Is(err, ErrKeyAlgorithm) {
		t.Fatalf("P-256 : %v", err)
	}
	if _, err := f.a.IssueServerCSR(csr(t, p256, x509.ECDSAWithSHA384), []string{"flex0.example"}); err == nil {
		t.Fatal("serveur P-256 accepté")
	}

	// Près de la fin de l'intermédiaire, la feuille est tronquée à sa fin.
	f.now = f.now.AddDate(1, 8, 0)
	chain, err = f.a.IssueClient(ClientRequest{CSR: good, Name: "tard", Profile: ProfileNomad})
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ = x509.ParseCertificate(chain[0])
	if !leaf.NotAfter.Equal(f.a.Intermediate(caIdentities).NotAfter) {
		t.Fatalf("troncature : %v / %v", leaf.NotAfter, f.a.Intermediate(caIdentities).NotAfter)
	}
}

func TestCRL(t *testing.T) {
	f := newFixture(t)
	var serials []*big.Int
	for _, n := range []string{"perdu", "garde"} {
		chain, err := f.a.IssueClient(ClientRequest{CSR: csr(t, p384(t), x509.ECDSAWithSHA384), Name: n, Profile: ProfileNomad})
		if err != nil {
			t.Fatal(err)
		}
		l, _ := x509.ParseCertificate(chain[0])
		serials = append(serials, l.SerialNumber)
	}
	if err := f.a.Revoke(serials[0]); err != nil {
		t.Fatal(err)
	}
	if err := f.a.Revoke(serials[0]); err != nil {
		t.Fatalf("seconde révocation : %v", err)
	}
	if err := f.a.Revoke(big.NewInt(42)); !errors.Is(err, ErrUnknownSerial) {
		t.Fatalf("série inconnue : %v", err)
	}
	srv, _ := f.a.GenerateServer([]string{"flex0.example"})
	if err := f.a.Revoke(srv.Leaf.SerialNumber); !errors.Is(err, ErrUnknownSerial) {
		t.Fatalf("révocation d'un certificat serveur : %v", err)
	}

	check := func(der []byte, number int64) *x509.RevocationList {
		t.Helper()
		l, err := x509.ParseRevocationList(der)
		if err != nil {
			t.Fatal(err)
		}
		if err := l.CheckSignatureFrom(f.a.Intermediate(caIdentities)); err != nil {
			t.Fatal(err)
		}
		if l.SignatureAlgorithm != x509.ECDSAWithSHA384 || l.Number.Int64() != number || !l.NextUpdate.After(l.ThisUpdate) {
			t.Fatalf("CRL : %v n°%v %v→%v", l.SignatureAlgorithm, l.Number, l.ThisUpdate, l.NextUpdate)
		}
		return l
	}
	der, err := f.a.CRL()
	if err != nil {
		t.Fatal(err)
	}
	l := check(der, 1)
	if len(l.RevokedCertificateEntries) != 1 || l.RevokedCertificateEntries[0].SerialNumber.Cmp(serials[0]) != 0 {
		t.Fatalf("CRL : %v", l.RevokedCertificateEntries)
	}
	if !strings.Contains(strings.Join(f.aud.Snapshot(), "\n"), "event=pki.revoked ca=identities serial="+serialHex(serials[0])) {
		t.Fatal("révocation non journalisée")
	}
	der, _ = f.a.CRL()
	check(der, 2)

	// Le numéro et la révocation survivent au rechargement.
	b, err := Load(f.store, f.opts())
	if err != nil {
		t.Fatal(err)
	}
	der, _ = b.CRL()
	if l := check(der, 3); len(l.RevokedCertificateEntries) != 1 {
		t.Fatal("révocation perdue au rechargement")
	}

	// Une fois le certificat expiré, il sort de la liste.
	f.now = f.now.AddDate(1, 0, 1)
	der, _ = b.CRL()
	if l := check(der, 4); len(l.RevokedCertificateEntries) != 0 {
		t.Fatal("certificat expiré encore listé")
	}
}

func TestRenewal(t *testing.T) {
	c := &x509.Certificate{NotBefore: time.Unix(0, 0), NotAfter: time.Unix(0, 0).Add(90 * time.Hour)}
	for h, want := range map[int]bool{-1: true, 1: false, 59: false, 61: true, 90: true, 100: true} {
		if got := certinfo.NeedsRenewal(c, time.Unix(0, 0).Add(time.Duration(h)*time.Hour)); got != want {
			t.Errorf("NeedsRenewal à %d h = %v", h, got)
		}
	}

	f := newFixture(t)
	if done, err := f.a.Maintain(); err != nil || len(done) != 0 {
		t.Fatalf("renouvellement prématuré : %v %v", done, err)
	}
	f.now = f.now.AddDate(0, 10, 0)
	nomad, err := f.a.IssueClient(ClientRequest{CSR: csr(t, p384(t), x509.ECDSAWithSHA384), Name: "poste", Profile: ProfileNomad})
	if err != nil {
		t.Fatal(err)
	}
	old := f.a.Intermediate(caIdentities)
	f.now = f.now.AddDate(0, 7, 0) // au-delà des deux tiers de 2 ans
	done, err := f.a.Maintain()
	if err != nil || len(done) != 3 {
		t.Fatalf("renouvellement : %v %v", done, err)
	}
	renewed := f.a.Intermediate(caIdentities)
	if renewed.SerialNumber.Cmp(old.SerialNumber) == 0 || !renewed.NotAfter.After(old.NotAfter) ||
		!bytes.Equal(renewed.SubjectKeyId, old.SubjectKeyId) {
		t.Fatal("intermédiaire non recertifié avec la même clé")
	}
	// Un certificat émis avant reste valable avec l'intermédiaire renouvelé.
	if err := verify(f.a.Root(), [][]byte{nomad[0], renewed.Raw}, f.now, "", x509.ExtKeyUsageClientAuth); err != nil {
		t.Fatalf("certificat après renouvellement : %v", err)
	}
	if !strings.Contains(strings.Join(f.aud.Snapshot(), "\n"), "event=pki.intermediate.renewed ca=services reason=expiry") {
		t.Fatal("renouvellement non journalisé")
	}

	// Changement des noms : « services » et « déverrouillage » recertifiés.
	if ch, err := f.a.SetNames([]string{"FLEX0.example.", "192.0.2.5", "2001:db8::/64"}); err != nil || ch {
		t.Fatalf("mêmes noms : %v %v", ch, err)
	}
	if ch, err := f.a.SetNames([]string{"flex1.example"}); err != nil || !ch {
		t.Fatalf("nouveaux noms : %v %v", ch, err)
	}
	if _, err := f.a.GenerateServer([]string{"flex0.example"}); err == nil {
		t.Fatal("ancien nom encore permis")
	}
	if _, err := f.a.GenerateServer([]string{"192.0.2.5"}); err == nil {
		t.Fatal("adresse encore permise sans plage déclarée")
	}
	if _, err := f.a.GenerateServer([]string{"flex1.example", "api.cloison.internal"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.a.SetNames([]string{"*.example"}); err == nil {
		t.Fatal("joker accepté")
	}
	b, err := Load(f.store, f.opts())
	if err != nil || strings.Join(b.Names(), ",") != "flex1.example" {
		t.Fatalf("noms rechargés : %v %v", b.Names(), err)
	}
}
