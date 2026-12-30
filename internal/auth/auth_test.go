package auth

import (
	"crypto"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
)

func testConfig() config.Config {
	c := config.NewDefault()
	c.RBAC = &config.RBACConfig{Enabled: true, DefaultRole: "read-only", Users: map[string]string{"localadmin": "admin"}}
	return c
}

func TestRADIUSAuthenticationAndGroupRole(t *testing.T) {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	secret := []byte("radsecret")
	go func() {
		buf := make([]byte, 4096)
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		req := append([]byte(nil), buf[:n]...)
		user := ""
		passOK := false
		for pos := 20; pos+2 <= len(req); {
			code := req[pos]
			l := int(req[pos+1])
			if l < 2 || pos+l > len(req) {
				break
			}
			val := req[pos+2 : pos+l]
			if code == 1 {
				user = string(val)
			}
			if code == 2 {
				// decrypt User-Password using request authenticator
				enc := val
				dec := make([]byte, len(enc))
				prev := req[4:20]
				for i := 0; i < len(enc); i += 16 {
					h := md5.New()
					h.Write(secret)
					h.Write(prev)
					b := h.Sum(nil)
					for j := 0; j < 16; j++ {
						dec[i+j] = enc[i+j] ^ b[j]
					}
					prev = enc[i : i+16]
				}
				passOK = strings.TrimRight(string(dec), "\x00") == "secretpass"
			}
			pos += l
		}
		code := byte(3)
		var attrs []byte
		if user == "alice" && passOK {
			code = 2
			attrs = append(attrs, radiusAttr(11, []byte("netops"))...)
		}
		resp := make([]byte, 20+len(attrs))
		resp[0] = code
		resp[1] = req[1]
		binary.BigEndian.PutUint16(resp[2:4], uint16(len(resp)))
		copy(resp[20:], attrs)
		h := md5.New()
		h.Write(resp[:4])
		h.Write(req[4:20])
		h.Write(attrs)
		h.Write(secret)
		copy(resp[4:20], h.Sum(nil))
		_, _ = conn.WriteToUDP(resp, addr)
	}()
	addr := conn.LocalAddr().(*net.UDPAddr)
	cfg := testConfig()
	cfg.Auth = &config.AuthConfig{RADIUS: &config.RadiusAuth{
		Servers:    []config.AuthServer{{Host: "127.0.0.1", Port: addr.Port, Secret: "radsecret", Timeout: 2}},
		GroupRoles: map[string]string{"netops": "operator"},
	}}
	svc := NewService(func() config.Config { return cfg })
	id, err := svc.AuthenticateBasic("alice", "secretpass")
	if err != nil {
		t.Fatalf("radius auth: %v", err)
	}
	if id.User != "alice" || id.Role != "operator" || id.Provider != "radius" || len(id.Groups) != 1 || id.Groups[0] != "netops" {
		t.Fatalf("unexpected radius identity: %+v", id)
	}
	if _, err := svc.AuthenticateBasic("alice", "wrongpass"); err == nil {
		t.Fatal("radius accepted wrong password")
	}
}

func TestTACACSAuthenticationAndUserRole(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		h := make([]byte, 12)
		if _, err := io.ReadFull(conn, h); err != nil {
			return
		}
		blen := int(binary.BigEndian.Uint32(h[8:12]))
		body := make([]byte, blen)
		if _, err := io.ReadFull(conn, body); err != nil {
			return
		}
		userLen := int(body[4])
		user := string(body[6 : 6+userLen])
		// Send GETDATA asking for password.
		msg := []byte("Password: ")
		rb := make([]byte, 6+len(msg))
		rb[0] = 3
		binary.BigEndian.PutUint16(rb[2:4], uint16(len(msg)))
		copy(rb[6:], msg)
		writeTACACS := func(seq byte, b []byte) {
			hh := make([]byte, 12)
			hh[0] = tacacsVersion
			hh[1] = tacacsAuth
			hh[2] = seq
			copy(hh[4:8], h[4:8])
			binary.BigEndian.PutUint32(hh[8:12], uint32(len(b)))
			_, _ = conn.Write(hh)
			_, _ = conn.Write(b)
		}
		writeTACACS(2, rb)
		if _, err := io.ReadFull(conn, h); err != nil {
			return
		}
		blen = int(binary.BigEndian.Uint32(h[8:12]))
		body = make([]byte, blen)
		if _, err := io.ReadFull(conn, body); err != nil {
			return
		}
		pass := ""
		if len(body) >= 4 {
			dlen := int(binary.BigEndian.Uint16(body[2:4]))
			if 4+dlen <= len(body) {
				pass = string(body[4 : 4+dlen])
			}
		}
		status := byte(2)
		if user == "bob" && pass == "tacpass" {
			status = 1
		}
		pb := make([]byte, 6)
		pb[0] = status
		writeTACACS(4, pb)
	}()
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	cfg := testConfig()
	cfg.Auth = &config.AuthConfig{TACACS: &config.TacacsAuth{
		Servers:   []config.AuthServer{{Host: host, Port: mustAtoi(t, port), Secret: "tacsecret", Timeout: 2}},
		UserRoles: map[string]string{"bob": "operator"},
	}}
	svc := NewService(func() config.Config { return cfg })
	id, err := svc.AuthenticateBasic("bob", "tacpass")
	if err != nil {
		t.Fatalf("tacacs auth: %v", err)
	}
	if id.User != "bob" || id.Role != "operator" || id.Provider != "tacacs" {
		t.Fatalf("unexpected tacacs identity: %+v", id)
	}
	if _, err := svc.AuthenticateBasic("bob", "wrong"); err == nil {
		t.Fatal("tacacs accepted wrong password")
	}
}

func mustAtoi(t *testing.T, s string) int {
	t.Helper()
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			t.Fatalf("bad port %q", s)
		}
		n = n*10 + int(c-'0')
	}
	return n
}

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func TestOIDCBearerVerificationAndExpiry(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var serverURL string
	mux := http.NewServeMux()
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		pub := &key.PublicKey
		n := b64u(pub.N.Bytes())
		e := b64u(big.NewInt(int64(pub.E)).Bytes())
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{{"kty": "RSA", "kid": "k1", "alg": "RS256", "n": n, "e": e}}})
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()
	serverURL = ts.URL
	sign := func(claims map[string]any) string {
		head, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": "k1"})
		payload, _ := json.Marshal(claims)
		signing := b64u(head) + "." + b64u(payload)
		sum := sha256.Sum256([]byte(signing))
		sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		return signing + "." + b64u(sig)
	}
	cfg := testConfig()
	cfg.Auth = &config.AuthConfig{OIDC: &config.OIDCAuth{Providers: map[string]*config.OIDCProvider{
		"corp": {
			Issuer: serverURL, ClientID: "arca-fw", JWKSURL: serverURL + "/jwks",
			UsernameClaim: "preferred_username", GroupsClaim: "groups",
			GroupRoles: map[string]string{"netops": "operator"},
		},
	}}}
	svc := NewService(func() config.Config { return cfg })
	token := sign(map[string]any{
		"iss": serverURL, "aud": "arca-fw", "exp": time.Now().Add(time.Hour).Unix(),
		"preferred_username": "carol", "groups": []string{"netops"},
	})
	id, err := svc.AuthenticateBearer(token)
	if err != nil {
		t.Fatalf("oidc auth: %v", err)
	}
	if id.User != "carol" || id.Role != "operator" || id.Provider != "oidc:corp" {
		t.Fatalf("unexpected oidc identity: %+v", id)
	}
	expired := sign(map[string]any{
		"iss": serverURL, "aud": "arca-fw", "exp": time.Now().Add(-time.Hour).Unix(),
		"preferred_username": "carol", "groups": []string{"netops"},
	})
	if _, err := svc.AuthenticateBearer(expired); err == nil {
		t.Fatal("expired OIDC token accepted")
	}
	badAud := sign(map[string]any{
		"iss": serverURL, "aud": "other", "exp": time.Now().Add(time.Hour).Unix(),
		"preferred_username": "carol", "groups": []string{"netops"},
	})
	if _, err := svc.AuthenticateBearer(badAud); err == nil {
		t.Fatal("wrong audience OIDC token accepted")
	}
}

func TestAPITokenScopesRevocationAndExpiry(t *testing.T) {
	cfg := testConfig()
	tok := &config.APIToken{Token: "ci-token-secret-123", Role: "operator", Scopes: []string{"read", "configure"}, ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}
	cfg.Auth = &config.AuthConfig{APITokens: map[string]*config.APIToken{"ci": tok}}
	svc := NewService(func() config.Config { return cfg })
	id, err := svc.AuthenticateBearer("ci-token-secret-123")
	if err != nil {
		t.Fatal(err)
	}
	if id.User != "token:ci" || id.Role != "operator" || id.Provider != "api-token" {
		t.Fatalf("unexpected token identity: %+v", id)
	}
	if !ScopeAllows(id.Scopes, "show") || !ScopeAllows(id.Scopes, "set") || ScopeAllows(id.Scopes, "commit") {
		t.Fatalf("scope mapping wrong: %+v", id.Scopes)
	}
	if _, err := svc.AuthenticateBearer("wrong-token"); err == nil {
		t.Fatal("wrong token accepted")
	}
	tok.Revoked = true
	if _, err := svc.AuthenticateBearer("ci-token-secret-123"); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("revoked token accepted: %v", err)
	}
	tok.Revoked = false
	tok.ExpiresAt = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	if _, err := svc.AuthenticateBearer("ci-token-secret-123"); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired token accepted: %v", err)
	}
}

func makeTestCAAndClient(t *testing.T) (*x509.Certificate, *rsa.PrivateKey, *x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "arca-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	clientKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	clientTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "dave", OrganizationalUnit: []string{"netops"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	clientDER, err := x509.CreateCertificate(rand.Reader, clientTmpl, caCert, &clientKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	clientCert, err := x509.ParseCertificate(clientDER)
	if err != nil {
		t.Fatal(err)
	}
	return caCert, caKey, clientCert, clientKey
}

func TestMTLSAuthenticationAndCRLRevocation(t *testing.T) {
	caCert, caKey, clientCert, _ := makeTestCAAndClient(t)
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pem")
	crlFile := filepath.Join(dir, "ca.crl")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caCert.Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := testConfig()
	cfg.Auth = &config.AuthConfig{MTLS: &config.MTLSAuth{
		CAFile: caFile, GroupRoles: map[string]string{"netops": "operator"},
	}}
	svc := NewService(func() config.Config { return cfg })
	id, err := svc.AuthenticateMTLS(clientCert)
	if err != nil {
		t.Fatalf("mtls auth: %v", err)
	}
	if id.User != "dave" || id.Role != "operator" || id.Provider != "mtls" {
		t.Fatalf("unexpected mtls identity: %+v", id)
	}
	// Revoke client serial via CRL and verify access is rejected.
	crlTmpl := &x509.RevocationList{
		Number:                    big.NewInt(1),
		ThisUpdate:                time.Now().Add(-time.Minute),
		NextUpdate:                time.Now().Add(time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{{SerialNumber: clientCert.SerialNumber, RevocationTime: time.Now().Add(-time.Minute)}},
	}
	crlDER, err := x509.CreateRevocationList(rand.Reader, crlTmpl, caCert, caKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(crlFile, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: crlDER}), 0600); err != nil {
		t.Fatal(err)
	}
	cfg.Auth.MTLS.CRLFile = crlFile
	if _, err := svc.AuthenticateMTLS(clientCert); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("revoked client certificate accepted: %v", err)
	}
}
