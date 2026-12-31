package pki

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
)

type testCA struct {
	cert   *x509.Certificate
	key    *rsa.PrivateKey
	pem    []byte
	keyPEM []byte
}

func newTestCA(t *testing.T, cn string, notBefore, notAfter time.Time, parent *testCA) *testCA {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: notBefore, NotAfter: notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true, IsCA: true,
	}
	parentCert, parentKey := tmpl, key
	if parent != nil {
		parentCert, parentKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parentCert, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCA{
		cert: cert, key: key,
		pem:    pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		keyPEM: pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}),
	}
}

func newTestLeaf(t *testing.T, cn string, serial int64, notBefore, notAfter time.Time, ca *testCA, usage x509.ExtKeyUsage) (*x509.Certificate, []byte, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
		NotBefore: notBefore, NotAfter: notAfter,
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{usage},
		DNSNames:    []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	return cert, certPEM, keyPEM
}

func newTestCRL(t *testing.T, ca *testCA, now time.Time, next time.Time, revoked ...*x509.Certificate) []byte {
	t.Helper()
	tmpl := &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: now, NextUpdate: next}
	for _, cert := range revoked {
		tmpl.RevokedCertificateEntries = append(tmpl.RevokedCertificateEntries, x509.RevocationListEntry{
			SerialNumber: cert.SerialNumber, RevocationTime: now.Add(-time.Minute),
		})
	}
	der, err := x509.CreateRevocationList(rand.Reader, tmpl, ca.cert, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})
}

func TestVerifyCertificateChainExpiryAndCRL(t *testing.T) {
	now := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	root := newTestCA(t, "root-ca", now.Add(-48*time.Hour), now.Add(365*24*time.Hour), nil)
	inter := newTestCA(t, "intermediate-ca", now.Add(-24*time.Hour), now.Add(180*24*time.Hour), root)
	leaf, _, _ := newTestLeaf(t, "server", 100, now.Add(-time.Hour), now.Add(24*time.Hour), inter, x509.ExtKeyUsageServerAuth)

	if err := VerifyCertificate(leaf, []*x509.Certificate{root.cert}, []*x509.Certificate{inter.cert}, nil, x509.ExtKeyUsageServerAuth, now); err != nil {
		t.Fatalf("valid chain rejected: %v", err)
	}
	// Missing intermediate breaks the chain.
	if err := VerifyCertificate(leaf, []*x509.Certificate{root.cert}, nil, nil, x509.ExtKeyUsageServerAuth, now); err == nil {
		t.Fatal("incomplete chain accepted")
	}
	// Unknown root is rejected.
	otherRoot := newTestCA(t, "other-root", now.Add(-48*time.Hour), now.Add(365*24*time.Hour), nil)
	if err := VerifyCertificate(leaf, []*x509.Certificate{otherRoot.cert}, []*x509.Certificate{inter.cert}, nil, x509.ExtKeyUsageServerAuth, now); err == nil {
		t.Fatal("unknown CA accepted")
	}
	// Expired leaf is rejected.
	expired, _, _ := newTestLeaf(t, "expired", 101, now.Add(-48*time.Hour), now.Add(-time.Hour), inter, x509.ExtKeyUsageServerAuth)
	if err := VerifyCertificate(expired, []*x509.Certificate{root.cert}, []*x509.Certificate{inter.cert}, nil, x509.ExtKeyUsageServerAuth, now); err == nil || !strings.Contains(err.Error(), "validity") {
		t.Fatalf("expired certificate accepted: %v", err)
	}
	// Revoked leaf is rejected via CRL signed by the intermediate CA.
	crlPEM := newTestCRL(t, inter, now.Add(-time.Hour), now.Add(24*time.Hour), leaf)
	crls, err := ParseCRLs(crlPEM)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyCertificate(leaf, []*x509.Certificate{root.cert}, []*x509.Certificate{inter.cert}, crls, x509.ExtKeyUsageServerAuth, now); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("revoked certificate accepted: %v", err)
	}
	// Expired CRL is rejected.
	oldCRL := newTestCRL(t, inter, now.Add(-48*time.Hour), now.Add(-time.Hour))
	oldCRLs, err := ParseCRLs(oldCRL)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyCertificate(leaf, []*x509.Certificate{root.cert}, []*x509.Certificate{inter.cert}, oldCRLs, x509.ExtKeyUsageServerAuth, now); err == nil || !strings.Contains(err.Error(), "CRL expired") {
		t.Fatalf("expired CRL accepted: %v", err)
	}
	// Tampered CRL signature is rejected.
	tampered := *crls[0]
	tampered.Signature = append([]byte(nil), crls[0].Signature...)
	tampered.Signature[0] ^= 0xff
	if err := ValidateCRL(&tampered, inter.cert, now); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("tampered CRL accepted: %v", err)
	}
	if err := ValidateCRL(crls[0], root.cert, now); err == nil {
		t.Fatal("CRL with wrong issuer accepted")
	}
}

func TestCheckExpiryAndLoadKeyPair(t *testing.T) {
	now := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	ca := newTestCA(t, "ca", now.Add(-time.Hour), now.Add(365*24*time.Hour), nil)
	soon, certPEM, keyPEM := newTestLeaf(t, "soon", 1, now.Add(-time.Hour), now.Add(5*24*time.Hour), ca, x509ServerAuth)
	st, err := CheckExpiry(soon, 30, now)
	if err != nil || !st.ExpiringSoon || st.Expired || st.DaysRemaining < 4 || st.DaysRemaining > 5 {
		t.Fatalf("expiring status: %+v %v", st, err)
	}
	expired, _, _ := newTestLeaf(t, "expired", 2, now.Add(-48*time.Hour), now.Add(-time.Hour), ca, x509ServerAuth)
	if _, err := CheckExpiry(expired, 30, now); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired cert check: %v", err)
	}
	notYet, _, _ := newTestLeaf(t, "future", 3, now.Add(time.Hour), now.Add(24*time.Hour), ca, x509ServerAuth)
	if st, err := CheckExpiry(notYet, 30, now); err == nil || !st.NotYetValid {
		t.Fatalf("not-yet-valid cert check: %+v %v", st, err)
	}
	dir := t.TempDir()
	certFile := filepath.Join(dir, "cert.pem")
	keyFile := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, certPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadKeyPair(certFile, keyFile); err != nil {
		t.Fatalf("load key pair: %v", err)
	}
	// Mismatched key is rejected.
	_, _, otherKey := newTestLeaf(t, "other", 4, now.Add(-time.Hour), now.Add(time.Hour), ca, x509ServerAuth)
	otherKeyFile := filepath.Join(dir, "other.key")
	if err := os.WriteFile(otherKeyFile, otherKey, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadKeyPair(certFile, otherKeyFile); err == nil {
		t.Fatal("mismatched key pair accepted")
	}
}

const x509ServerAuth = x509.ExtKeyUsageServerAuth

func TestManagerExpirationAlertsRenewalAndRevocation(t *testing.T) {
	now := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	root := newTestCA(t, "root-ca", now.Add(-48*time.Hour), now.Add(365*24*time.Hour), nil)
	_, certPEM, keyPEM := newTestLeaf(t, "web", 200, now.Add(-time.Hour), now.Add(5*24*time.Hour), root, x509ServerAuth)
	crlPEM := newTestCRL(t, root, now.Add(-time.Hour), now.Add(24*time.Hour))
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pem")
	crlFile := filepath.Join(dir, "ca.crl")
	certFile := filepath.Join(dir, "web.pem")
	keyFile := filepath.Join(dir, "web.key")
	writeFile(t, caFile, root.pem)
	writeFile(t, crlFile, crlPEM)
	writeFile(t, certFile, certPEM)
	writeFile(t, keyFile, keyPEM)
	cfg := config.NewDefault()
	cfg.PKI = &config.PKIConfig{
		CAs: map[string]*config.PKICA{"root": {CertificateFile: caFile, CRLFile: crlFile, WarnDays: 30}},
		Certificates: map[string]*config.PKICertificate{"web": {
			CertificateFile: certFile, PrivateKeyFile: keyFile, CA: "root", WarnDays: 30, Services: []string{"web"},
		}},
	}
	m := NewManager()
	rep := m.Check(cfg, now)
	if len(rep.Errors) != 0 || len(rep.Certificates) != 1 || !rep.Certificates[0].Valid || !rep.Certificates[0].ExpiringSoon {
		t.Fatalf("initial report: %+v", rep)
	}
	if len(rep.Alerts) == 0 || rep.Alerts[0].Kind != "expiring" {
		t.Fatalf("expected expiring alert: %+v", rep.Alerts)
	}
	// Renew the certificate/key: fingerprint change triggers renewed event.
	renewed, newCertPEM, newKeyPEM := newTestLeaf(t, "web", 201, now.Add(-time.Hour), now.Add(365*24*time.Hour), root, x509ServerAuth)
	writeFile(t, certFile, newCertPEM)
	writeFile(t, keyFile, newKeyPEM)
	rep = m.Check(cfg, now)
	if len(rep.Errors) != 0 || rep.Certificates[0].ExpiringSoon || rep.Certificates[0].Valid == false {
		t.Fatalf("renewed report: %+v", rep)
	}
	if len(rep.Renewed) != 1 || rep.Renewed[0] != "web" {
		t.Fatalf("renewed event: %+v", rep.Renewed)
	}
	foundRenewed := false
	for _, a := range rep.Alerts {
		if a.Kind == "renewed" && a.Name == "web" {
			foundRenewed = true
		}
	}
	if !foundRenewed {
		t.Fatalf("missing renewed alert: %+v", rep.Alerts)
	}
	// Revoked renewed certificate is rejected.
	revokedCRL := newTestCRL(t, root, now.Add(-time.Hour), now.Add(48*time.Hour), renewed)
	writeFile(t, crlFile, revokedCRL)
	rep = m.Check(cfg, now)
	if rep.Certificates[0].Valid || !strings.Contains(rep.Certificates[0].Error, "revoked") {
		t.Fatalf("revoked certificate report: %+v", rep.Certificates[0])
	}
	if len(rep.Errors) == 0 {
		t.Fatal("revoked certificate should report an error")
	}
	// Renew CRL to remove revocation and then replace cert with expired one.
	writeFile(t, crlFile, crlPEM)
	expired, expCertPEM, expKeyPEM := newTestLeaf(t, "web", 202, now.Add(-48*time.Hour), now.Add(-time.Hour), root, x509ServerAuth)
	_ = expired
	writeFile(t, certFile, expCertPEM)
	writeFile(t, keyFile, expKeyPEM)
	rep = m.Check(cfg, now)
	if rep.Certificates[0].Valid || !rep.Certificates[0].Expired {
		t.Fatalf("expired certificate report: %+v", rep.Certificates[0])
	}
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}
