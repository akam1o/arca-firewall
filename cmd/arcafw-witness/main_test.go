package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testToken = "test-witness-token"

func startWitness(t *testing.T, o options) string {
	t.Helper()
	if o.listen == "" {
		o.listen = "127.0.0.1:0"
	}
	if o.ttl == 0 {
		o.ttl = 5 * time.Second
	}
	srv, ln, err := listen(o, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	scheme := "http"
	if o.tlsCert != "" {
		scheme = "https"
	}
	return scheme + "://" + ln.Addr().String()
}

func call(t *testing.T, client *http.Client, method, url, auth, body string) (int, leaseResponse) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var lr leaseResponse
	data, _ := io.ReadAll(resp.Body)
	_ = json.Unmarshal(data, &lr)
	return resp.StatusCode, lr
}

func TestWitnessRequiresToken(t *testing.T) {
	url := startWitness(t, options{token: testToken})
	body := `{"node":"fw-a","ttl_seconds":5}`
	for _, path := range []string{"/lease/acquire", "/lease/renew", "/lease/release", "/lease/status"} {
		for name, auth := range map[string]string{
			"no token":       "",
			"wrong token":    "Bearer wrong",
			"token prefix":   "Bearer " + testToken[:len(testToken)-1],
			"missing scheme": testToken,
		} {
			if code, _ := call(t, http.DefaultClient, http.MethodPost, url+path, auth, body); code != http.StatusUnauthorized {
				t.Fatalf("%s with %s: status %d, want 401", path, name, code)
			}
		}
	}
	if code, lr := call(t, http.DefaultClient, http.MethodGet, url+"/lease/status", "Bearer "+testToken, ""); code != http.StatusOK || lr.Holder != "" {
		t.Fatalf("unauthenticated requests changed the lease: status %d holder %q", code, lr.Holder)
	}
	if code, lr := call(t, http.DefaultClient, http.MethodPost, url+"/lease/acquire", "Bearer "+testToken, body); code != http.StatusOK || lr.Holder != "fw-a" {
		t.Fatalf("authenticated acquire: status %d %+v", code, lr)
	}
	if code, lr := call(t, http.DefaultClient, http.MethodPost, url+"/lease/acquire", "Bearer "+testToken, `{"node":"fw-b"}`); code != http.StatusConflict || lr.Holder != "fw-a" {
		t.Fatalf("second node: status %d %+v", code, lr)
	}
}

func TestWitnessRefusesUnsafeOptions(t *testing.T) {
	cases := map[string]options{
		"no token":              {listen: "127.0.0.1:0", ttl: time.Second},
		"blank token":           {listen: "127.0.0.1:0", ttl: time.Second, token: " "},
		"placeholder token":     {listen: "127.0.0.1:0", ttl: time.Second, token: placeholderToken},
		"plaintext beyond host": {listen: "0.0.0.0:0", ttl: time.Second, token: testToken},
		"plaintext wildcard":    {listen: ":0", ttl: time.Second, token: testToken},
		"certificate only":      {listen: "127.0.0.1:0", ttl: time.Second, token: testToken, tlsCert: "cert.pem"},
		"zero ttl":              {listen: "127.0.0.1:0", token: testToken},
	}
	for name, o := range cases {
		srv, ln, err := listen(o, log.New(io.Discard, "", 0))
		if err == nil {
			ln.Close()
			srv.Close()
			t.Fatalf("%s: witness started", name)
		}
		if !errors.Is(err, errConfig) {
			t.Fatalf("%s: not reported as a configuration error: %v", name, err)
		}
	}

	var logs bytes.Buffer
	srv, ln, err := listen(options{listen: "0.0.0.0:0", ttl: time.Second, token: testToken, insecurePlaintext: true}, log.New(&logs, "", 0))
	if err != nil {
		t.Fatalf("explicit plaintext opt-out: %v", err)
	}
	ln.Close()
	srv.Close()
	if !strings.Contains(logs.String(), "WARNING") {
		t.Fatalf("plaintext opt-out did not warn: %q", logs.String())
	}
}

func TestWitnessCapsRequestedTTL(t *testing.T) {
	url := startWitness(t, options{token: testToken, ttl: 2 * time.Second})
	auth := "Bearer " + testToken
	remaining := func(lr leaseResponse) time.Duration {
		return time.Until(time.UnixMilli(lr.ExpiresUnix))
	}
	acquire := func(body string) (int, leaseResponse) {
		return call(t, http.DefaultClient, http.MethodPost, url+"/lease/acquire", auth, body)
	}

	code, lr := acquire(`{"node":"fw-a"}`)
	if code != http.StatusOK || remaining(lr) > 2*time.Second || remaining(lr) < time.Second {
		t.Fatalf("default TTL: status %d remaining %s", code, remaining(lr))
	}
	code, lr = acquire(`{"node":"fw-a","ttl_seconds":8}`)
	if code != http.StatusOK || remaining(lr) > 8*time.Second || remaining(lr) < 7*time.Second {
		t.Fatalf("TTL below the cap: status %d remaining %s", code, remaining(lr))
	}
	// The cap is six times --ttl.
	code, lr = acquire(`{"node":"fw-a","ttl_seconds":3600}`)
	if code != http.StatusOK || remaining(lr) > 12*time.Second || remaining(lr) < 11*time.Second {
		t.Fatalf("TTL above the cap: status %d remaining %s", code, remaining(lr))
	}
	code, lr = call(t, http.DefaultClient, http.MethodPost, url+"/lease/renew", auth, `{"node":"fw-a","ttl_seconds":86400}`)
	if code != http.StatusOK || remaining(lr) > 12*time.Second {
		t.Fatalf("renew above the cap: status %d remaining %s", code, remaining(lr))
	}
	for _, body := range []string{
		`{"node":"fw-a","ttl_seconds":86401}`,
		`{"node":"fw-a","ttl_seconds":2147483647}`,
		`{"node":"fw-a","ttl_seconds":9223372036854775807}`,
		`{"node":"fw-a","ttl_seconds":-1}`,
	} {
		for _, path := range []string{"/lease/acquire", "/lease/renew"} {
			if code, _ := call(t, http.DefaultClient, http.MethodPost, url+path, auth, body); code != http.StatusBadRequest {
				t.Fatalf("%s %s: status %d, want 400", path, body, code)
			}
		}
	}
	_, lr = call(t, http.DefaultClient, http.MethodGet, url+"/lease/status", auth, "")
	if lr.Holder != "fw-a" || remaining(lr) > 12*time.Second {
		t.Fatalf("rejected requests extended the lease: %+v remaining %s", lr, remaining(lr))
	}
}

func TestWitnessLimitsRequestBody(t *testing.T) {
	url := startWitness(t, options{token: testToken})
	body := `{"node":"` + strings.Repeat("a", maxRequestBody) + `"}`
	if code, _ := call(t, http.DefaultClient, http.MethodPost, url+"/lease/acquire", "Bearer "+testToken, body); code != http.StatusBadRequest {
		t.Fatalf("oversized request: status %d, want 400", code)
	}
	if _, lr := call(t, http.DefaultClient, http.MethodGet, url+"/lease/status", "Bearer "+testToken, ""); lr.Holder != "" {
		t.Fatalf("oversized request acquired the lease for %q", lr.Holder)
	}
}

// newCert writes a self-signed server certificate for 127.0.0.1 and returns
// the certificate and key paths.
func newCert(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "arcafw-witness-test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

func clientTrusting(t *testing.T, certPath string) *http.Client {
	t.Helper()
	data, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		t.Fatal("no certificate")
	}
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
}

func TestWitnessServesTLS(t *testing.T) {
	certPath, keyPath := newCert(t)
	url := startWitness(t, options{token: testToken, tlsCert: certPath, tlsKey: keyPath})
	body := `{"node":"fw-a","ttl_seconds":5}`

	trusted := clientTrusting(t, certPath)
	if code, lr := call(t, trusted, http.MethodPost, url+"/lease/acquire", "Bearer "+testToken, body); code != http.StatusOK || lr.Holder != "fw-a" {
		t.Fatalf("acquire over TLS: status %d %+v", code, lr)
	}

	otherCert, _ := newCert(t)
	for name, client := range map[string]*http.Client{
		"system roots":        {Timeout: 5 * time.Second, Transport: &http.Transport{}},
		"another certificate": clientTrusting(t, otherCert),
	} {
		req, _ := http.NewRequest(http.MethodPost, url+"/lease/acquire", strings.NewReader(`{"node":"fw-b"}`))
		req.Header.Set("Authorization", "Bearer "+testToken)
		resp, err := client.Do(req)
		if err == nil {
			resp.Body.Close()
			t.Fatalf("%s: client accepted the witness certificate", name)
		}
	}

	plain, err := http.Get(strings.Replace(url, "https://", "http://", 1) + "/healthz")
	if err == nil {
		plain.Body.Close()
		if plain.StatusCode == http.StatusOK {
			t.Fatal("TLS listener answered plain HTTP")
		}
	}
}
