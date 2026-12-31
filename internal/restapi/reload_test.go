package restapi

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeServerCert(t *testing.T, certPath, keyPath, cn string, serial int64) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:    []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0600); err != nil {
		t.Fatal(err)
	}
}

func dialServerCN(t *testing.T, addr string) string {
	t.Helper()
	conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer conn.Close()
	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		t.Fatal("no peer certificate")
	}
	return state.PeerCertificates[0].Subject.CommonName
}

func TestRESTReloadTLSAfterCertificateRenewal(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "web.pem")
	keyPath := filepath.Join(dir, "web.key")
	writeServerCert(t, certPath, keyPath, "web-old", 1)
	srv := NewServer("127.0.0.1:0", certPath, keyPath, map[string]string{"a": "b"}, &fakeEngine{}, log.New(io.Discard, "", 0))
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	if got := dialServerCN(t, srv.Addr()); got != "web-old" {
		t.Fatalf("initial certificate CN: %s", got)
	}
	writeServerCert(t, certPath, keyPath, "web-new", 2)
	if err := srv.ReloadTLS(); err != nil {
		t.Fatal(err)
	}
	if got := dialServerCN(t, srv.Addr()); got != "web-new" {
		t.Fatalf("reloaded certificate CN: %s", got)
	}
	// Reload failure keeps the previous valid configuration.
	if err := os.WriteFile(certPath, []byte("bad"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := srv.ReloadTLS(); err == nil {
		t.Fatal("invalid certificate reload should fail")
	}
	if got := dialServerCN(t, srv.Addr()); got != "web-new" {
		t.Fatalf("failed reload changed certificate: %s", got)
	}
}
