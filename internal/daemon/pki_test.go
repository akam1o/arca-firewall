package daemon

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
	"github.com/akam1o/arca-firewall/internal/pki"
)

type testPKI struct {
	caCert *x509.Certificate
	caKey  *rsa.PrivateKey
	caPEM  []byte
}

func newDaemonTestPKI(t *testing.T, now time.Time) *testPKI {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "arca-test-root"},
		NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testPKI{caCert: cert, caKey: key, caPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func (p *testPKI) leaf(t *testing.T, cn string, serial int64, notBefore, notAfter time.Time) ([]byte, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
		NotBefore: notBefore, NotAfter: notAfter,
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.caCert, &key.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
}

func (p *testPKI) crl(t *testing.T, now time.Time, revoked ...*x509.Certificate) []byte {
	t.Helper()
	tmpl := &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: now.Add(-time.Hour), NextUpdate: now.Add(24 * time.Hour)}
	for _, cert := range revoked {
		tmpl.RevokedCertificateEntries = append(tmpl.RevokedCertificateEntries, x509.RevocationListEntry{
			SerialNumber: cert.SerialNumber, RevocationTime: now.Add(-time.Minute),
		})
	}
	der, err := x509.CreateRevocationList(rand.Reader, tmpl, p.caCert, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})
}

func parseCertPEM(t *testing.T, data []byte) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatal("invalid cert PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestDaemonPKIValidationAlertsRenewalAndVPNReconnect(t *testing.T) {
	now := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	ca := newDaemonTestPKI(t, now)
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pem")
	crlFile := filepath.Join(dir, "ca.crl")
	webCertFile := filepath.Join(dir, "web.pem")
	webKeyFile := filepath.Join(dir, "web.key")
	vpnCertFile := filepath.Join(dir, "vpn.pem")
	vpnKeyFile := filepath.Join(dir, "vpn.key")
	write := func(path string, data []byte) {
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(caFile, ca.caPEM)
	write(crlFile, ca.crl(t, now))
	webCertPEM, webKeyPEM := ca.leaf(t, "web", 100, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	vpnCertPEM, vpnKeyPEM := ca.leaf(t, "vpn", 200, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	write(webCertFile, webCertPEM)
	write(webKeyFile, webKeyPEM)
	write(vpnCertFile, vpnCertPEM)
	write(vpnKeyFile, vpnKeyPEM)

	dp := &fakeDP{}
	e, _ := newTestEngine(t, dp)
	e.Logger = log.New(io.Discard, "", 0)
	e.Now = func() time.Time { return now }
	reloads := 0
	e.AddPKIReloader("web", func() error { reloads++; return nil })
	e.AddPKIReloader("rest", func() error { reloads++; return nil })
	vpnReconnects := 0
	e.PKIVPNReconnect = func(_ config.Config) error { vpnReconnects++; return nil }
	for _, cmd := range []string{
		"set security pki ca root certificate " + caFile + " crl " + crlFile + " warn-days 30",
		"set security pki local web certificate " + webCertFile + " private-key " + webKeyFile + " ca root warn-days 30 service web",
		"set security pki local vpn certificate " + vpnCertFile + " private-key " + vpnKeyFile + " ca root warn-days 30 service vpn",
	} {
		if _, err := e.Execute(cmd, "configure"); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
	}
	if out, err := e.Execute("commit check", "configure"); err != nil {
		t.Fatalf("commit check valid PKI: %q %v", out, err)
	}
	if _, err := e.Execute("commit", "configure"); err != nil {
		t.Fatal(err)
	}
	out, err := e.Execute("show security pki", "operational")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"PKI:",
		"CAs: 1",
		"root subject=arca-test-root",
		"local certificates: 2",
		"web subject=web issuer=arca-test-root",
		"services=web",
		"valid=true",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("show security pki missing %q:\n%s", want, out)
		}
	}
	// Baseline fingerprint check; no renewal yet.
	e.PollPKI()
	if reloads != 0 || vpnReconnects != 0 {
		t.Fatalf("unexpected reload before renewal: reloads=%d vpn=%d", reloads, vpnReconnects)
	}
	// Renew management certificate: web reloader fires, VPN unchanged.
	web2PEM, web2KeyPEM := ca.leaf(t, "web", 101, now.Add(-time.Hour), now.Add(365*24*time.Hour))
	write(webCertFile, web2PEM)
	write(webKeyFile, web2KeyPEM)
	e.PollPKI()
	if reloads != 1 || vpnReconnects != 0 {
		t.Fatalf("management renewal callbacks: reloads=%d vpn=%d", reloads, vpnReconnects)
	}
	out, err = e.Execute("show security pki", "operational")
	if err != nil || !strings.Contains(out, "reloads=1") {
		t.Fatalf("show after reload: %v\n%s", err, out)
	}
	// Renew VPN certificate: VPN reconnect fires.
	vpn2PEM, vpn2KeyPEM := ca.leaf(t, "vpn", 201, now.Add(-time.Hour), now.Add(365*24*time.Hour))
	write(vpnCertFile, vpn2PEM)
	write(vpnKeyFile, vpn2KeyPEM)
	e.PollPKI()
	if vpnReconnects != 1 {
		t.Fatalf("VPN reconnect count: %d", vpnReconnects)
	}
	// Expiring soon certificate produces alert while still valid.
	soonPEM, soonKeyPEM := ca.leaf(t, "web", 102, now.Add(-time.Hour), now.Add(5*24*time.Hour))
	write(webCertFile, soonPEM)
	write(webKeyFile, soonKeyPEM)
	e.PollPKI()
	if len(e.LastPKIReport.Alerts) == 0 {
		t.Fatal("expected expiring alert")
	}
	foundExpiring := false
	for _, a := range e.LastPKIReport.Alerts {
		if a.Kind == "expiring" && a.Name == "web" {
			foundExpiring = true
		}
	}
	if !foundExpiring {
		t.Fatalf("missing expiring alert: %+v", e.LastPKIReport.Alerts)
	}
	out, err = e.Execute("show security pki", "operational")
	if err != nil || !strings.Contains(out, "expiring-soon=true") || !strings.Contains(out, "[expiring] web:") {
		t.Fatalf("show expiring alert: %v\n%s", err, out)
	}

	// Expired certificate is rejected by commit check and reported by PollPKI.
	expPEM, expKeyPEM := ca.leaf(t, "web", 103, now.Add(-48*time.Hour), now.Add(-time.Hour))
	write(webCertFile, expPEM)
	write(webKeyFile, expKeyPEM)
	e.PollPKI()
	var webStatus *pki.CertificateStatus
	for i := range e.LastPKIReport.Certificates {
		if e.LastPKIReport.Certificates[i].Name == "web" {
			webStatus = &e.LastPKIReport.Certificates[i]
		}
	}
	if webStatus == nil || webStatus.Valid || !webStatus.Expired {
		t.Fatalf("expired cert status: %+v", e.LastPKIReport.Certificates)
	}
	if out, err := e.Execute("commit check", "configure"); err == nil || !strings.Contains(err.Error(), "pki validation failed") || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("commit check should reject expired cert: %q %v", out, err)
	}

	// Restore valid cert and reset candidate, then revoke it via CRL.
	write(webCertFile, web2PEM)
	write(webKeyFile, web2KeyPEM)
	if _, err := e.Execute("rollback 0", "configure"); err != nil {
		t.Fatal(err)
	}
	revokedCert := parseCertPEM(t, web2PEM)
	write(crlFile, ca.crl(t, now, revokedCert))
	e.PollPKI()
	foundRevoked := false
	for _, errText := range e.LastPKIReport.Errors {
		if strings.Contains(errText, "revoked") {
			foundRevoked = true
		}
	}
	if !foundRevoked {
		t.Fatalf("missing revoked error: %+v", e.LastPKIReport)
	}
	if out, err := e.Execute("commit check", "configure"); err == nil || !strings.Contains(err.Error(), "pki validation failed") || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("commit check should reject revoked cert: %q %v", out, err)
	}
}

func TestPKIReloadAndReconnectErrorsClearOnSuccess(t *testing.T) {
	e, _ := newTestEngine(t, &fakeDP{})
	e.Logger = log.New(io.Discard, "", 0)
	fail := true
	failing := func(msg string) error {
		if fail {
			return errors.New(msg)
		}
		return nil
	}
	e.AddPKIReloader("web", func() error { return failing("web down") })
	e.AddPKIReloader("rest", func() error { return nil })
	e.PKIVPNReconnect = func(config.Config) error { return failing("vpn down") }
	cfg := config.NewDefault()

	e.mu.Lock()
	e.reloadPKIServicesLocked("management", cfg)
	e.reconnectPKIVPNLocked(cfg)
	e.mu.Unlock()
	if e.PKIReloadError != "web: web down" || e.PKIVPNError != "vpn down" {
		t.Fatalf("errors after failure: reload=%q vpn=%q", e.PKIReloadError, e.PKIVPNError)
	}

	fail = false
	e.mu.Lock()
	e.reloadPKIServicesLocked("rest", cfg)
	e.mu.Unlock()
	if e.PKIReloadError != "web: web down" {
		t.Fatalf("a reload of another service cleared the error: %q", e.PKIReloadError)
	}
	e.mu.Lock()
	e.reloadPKIServicesLocked("web", cfg)
	e.reconnectPKIVPNLocked(cfg)
	e.mu.Unlock()
	if e.PKIReloadError != "" || e.PKIVPNError != "" {
		t.Fatalf("errors after success: reload=%q vpn=%q", e.PKIReloadError, e.PKIVPNError)
	}
}
