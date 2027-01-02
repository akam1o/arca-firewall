package grpcapi

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/akam1o/arca-firewall/internal/auth"
	"github.com/akam1o/arca-firewall/internal/config"
)

const executeMethod = "/arca.firewall.v1.Firewall/Execute"

type fakeEngine struct {
	mu                                                     sync.Mutex
	calls                                                  int
	lastOwner, lastAuthor, lastLine, lastMode, lastContent string
	lastContext                                            []string
	output                                                 string
	err                                                    error
	authorizeErr                                           error
	authorized                                             []string
	external                                               map[string]string
}

func (f *fakeEngine) ExecuteForAuthorContext(owner, author, line, mode string, ctx []string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.lastOwner, f.lastAuthor, f.lastLine, f.lastMode = owner, author, line, mode
	f.lastContext = ctx
	return f.output, f.err
}

func (f *fakeEngine) LoadForAuthor(owner, author, line, content string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.lastOwner, f.lastAuthor, f.lastLine, f.lastContent = owner, author, line, content
	return f.output, f.err
}

func (f *fakeEngine) RestoreForAuthor(owner, author, content string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.lastOwner, f.lastAuthor, f.lastLine, f.lastContent = owner, author, "restore", content
	return f.output, f.err
}

func (f *fakeEngine) GRPCAuthorize(author, line string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.authorized = append(f.authorized, author+" "+line)
	return f.authorizeErr
}

func (f *fakeEngine) SetExternalIdentity(author, role string, scopes []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.external == nil {
		f.external = map[string]string{}
	}
	f.external[author] = role
}

func (f *fakeEngine) touched() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls + len(f.authorized)
}

func tokenConfig() *config.Config {
	cfg := config.NewDefault()
	cfg.Auth = &config.AuthConfig{APITokens: map[string]*config.APIToken{
		"ci": {Token: "grpc-token-secret-123", Role: "operator"},
	}}
	return &cfg
}

func startServer(t *testing.T, eng *fakeEngine, cfg *config.Config) *grpc.ClientConn {
	t.Helper()
	srv := NewServer("127.0.0.1:0", eng, log.New(io.Discard, "", 0))
	if cfg != nil {
		srv.SetAuthService(auth.NewService(func() config.Config { return *cfg }))
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	conn, err := grpc.NewClient(srv.Addr(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func execute(conn *grpc.ClientConn, authorization string, fields map[string]any, extra ...string) (*structpb.Struct, error) {
	req, err := structpb.NewStruct(fields)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if authorization != "" {
		ctx = metadata.AppendToOutgoingContext(ctx, "authorization", authorization)
	}
	if len(extra) > 0 {
		ctx = metadata.AppendToOutgoingContext(ctx, extra...)
	}
	var resp structpb.Struct
	if err := conn.Invoke(ctx, executeMethod, req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func TestGRPCExecuteRunsAsAuthenticatedToken(t *testing.T) {
	eng := &fakeEngine{output: "ok-output"}
	conn := startServer(t, eng, tokenConfig())
	const bearer = "Bearer grpc-token-secret-123"

	resp, err := execute(conn, bearer, map[string]any{
		"line":    "show system status",
		"mode":    "operational",
		"context": []any{"security", "policies"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !resp.Fields["ok"].GetBoolValue() || resp.Fields["output"].GetStringValue() != "ok-output" || resp.Fields["user"].GetStringValue() != "token:ci" {
		t.Fatalf("unexpected response: %v", resp.Fields)
	}
	if eng.lastAuthor != "token:ci" || eng.lastOwner != "grpc-token:ci" || eng.lastLine != "show system status" || eng.lastMode != "operational" || strings.Join(eng.lastContext, ",") != "security,policies" {
		t.Fatalf("unexpected engine call: %+v", eng)
	}

	// A command error is returned in the response fields.
	eng.err = errors.New("permission denied")
	resp, err = execute(conn, bearer, map[string]any{"line": "set zone x", "mode": "configure"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Fields["ok"].GetBoolValue() || !strings.Contains(resp.Fields["error"].GetStringValue(), "permission denied") {
		t.Fatalf("unexpected error response: %v", resp.Fields)
	}

	eng.err = nil
	eng.output = "loaded"
	resp, err = execute(conn, bearer, map[string]any{"line": "load merge", "content": "set zone x"})
	if err != nil {
		t.Fatal(err)
	}
	if eng.lastLine != "load merge" || eng.lastContent != "set zone x" || eng.lastAuthor != "token:ci" || resp.Fields["output"].GetStringValue() != "loaded" {
		t.Fatalf("load routing failed: %+v", eng)
	}
	if _, err = execute(conn, bearer, map[string]any{"line": "restore", "content": "backup-data"}); err != nil {
		t.Fatal(err)
	}
	if eng.lastLine != "restore" || eng.lastContent != "backup-data" || eng.lastAuthor != "token:ci" {
		t.Fatalf("restore routing failed: %+v", eng)
	}
}

func TestGRPCIgnoresSelfDeclaredUser(t *testing.T) {
	eng := &fakeEngine{output: "ok"}
	conn := startServer(t, eng, tokenConfig())
	resp, err := execute(conn, "Bearer grpc-token-secret-123",
		map[string]any{"line": "commit", "mode": "configure", "user": "admin"},
		"x-arca-user", "root")
	if err != nil {
		t.Fatal(err)
	}
	if got := resp.Fields["user"].GetStringValue(); got != "token:ci" {
		t.Fatalf("response user = %q, want the token identity", got)
	}
	if eng.lastAuthor != "token:ci" || eng.lastOwner != "grpc-token:ci" {
		t.Fatalf("engine ran as author %q owner %q", eng.lastAuthor, eng.lastOwner)
	}
	if len(eng.authorized) != 1 || eng.authorized[0] != "token:ci commit" {
		t.Fatalf("authorization checked for %v", eng.authorized)
	}

	// The same self-declared names without credentials do not reach the engine.
	before := eng.touched()
	_, err = execute(conn, "", map[string]any{"line": "commit", "user": "admin"}, "x-arca-user", "root")
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("unauthenticated call with user field: %v", err)
	}
	if eng.touched() != before {
		t.Fatal("engine was called for an unauthenticated request")
	}
}

func TestGRPCRejectsUnauthenticated(t *testing.T) {
	revoked := tokenConfig()
	revoked.Auth.APITokens["ci"].Revoked = true
	expired := tokenConfig()
	expired.Auth.APITokens["ci"].ExpiresAt = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	empty := config.NewDefault()
	rbacOnly := config.NewDefault()
	rbacOnly.RBAC = &config.RBACConfig{Enabled: true, DefaultRole: "admin", Users: map[string]string{"admin": "admin"}}
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:grpc-token-secret-123"))

	cases := []struct {
		name          string
		cfg           *config.Config
		authorization string
	}{
		{"no auth service", nil, "Bearer grpc-token-secret-123"},
		{"no authentication configured", &empty, "Bearer grpc-token-secret-123"},
		{"RBAC users without authentication", &rbacOnly, basic},
		{"missing credentials", tokenConfig(), ""},
		{"wrong token", tokenConfig(), "Bearer grpc-token-secret-124"},
		{"token name instead of secret", tokenConfig(), "Bearer ci"},
		{"unsupported scheme", tokenConfig(), "Token grpc-token-secret-123"},
		{"basic without external authentication", tokenConfig(), basic},
		{"malformed basic", tokenConfig(), "Basic !!!"},
		{"revoked token", revoked, "Bearer grpc-token-secret-123"},
		{"expired token", expired, "Bearer grpc-token-secret-123"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			eng := &fakeEngine{output: "ok"}
			conn := startServer(t, eng, tc.cfg)
			for _, line := range []string{"show system status", "commit"} {
				resp, err := execute(conn, tc.authorization, map[string]any{"line": line, "user": "admin"}, "x-arca-user", "admin")
				if status.Code(err) != codes.Unauthenticated {
					t.Fatalf("%q: err = %v resp = %v, want Unauthenticated", line, err, resp)
				}
			}
			if eng.touched() != 0 {
				t.Fatalf("engine was reached: %+v", eng)
			}
		})
	}
}

func TestGRPCAuthorizationDenialStopsExecution(t *testing.T) {
	eng := &fakeEngine{output: "committed", authorizeErr: errors.New("gRPC configuration changes require RBAC to be enabled")}
	conn := startServer(t, eng, tokenConfig())
	resp, err := execute(conn, "Bearer grpc-token-secret-123", map[string]any{"line": "commit", "mode": "configure"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Fields["ok"].GetBoolValue() || !strings.Contains(resp.Fields["error"].GetStringValue(), "require RBAC") || resp.Fields["output"].GetStringValue() != "" {
		t.Fatalf("unexpected response: %v", resp.Fields)
	}
	if eng.calls != 0 {
		t.Fatalf("command executed despite denial: %+v", eng)
	}
	for _, fields := range []map[string]any{
		{"line": "load override", "content": "set zone x"},
		{"line": "restore", "content": "backup"},
	} {
		resp, err := execute(conn, "Bearer grpc-token-secret-123", fields)
		if err != nil {
			t.Fatal(err)
		}
		if resp.Fields["ok"].GetBoolValue() || eng.calls != 0 {
			t.Fatalf("%v executed despite denial: %v", fields, resp.Fields)
		}
	}
}

// startRADIUS runs a RADIUS server that accepts any user presenting password.
func startRADIUS(t *testing.T, secret, password string) int {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			req := append([]byte(nil), buf[:n]...)
			if len(req) < 20 {
				continue
			}
			code := byte(3)
			for pos := 20; pos+2 <= len(req); {
				l := int(req[pos+1])
				if l < 2 || pos+l > len(req) {
					break
				}
				if enc := req[pos+2 : pos+l]; req[pos] == 2 && len(enc)%16 == 0 {
					dec := make([]byte, len(enc))
					prev := req[4:20]
					for i := 0; i < len(enc); i += 16 {
						h := md5.New()
						h.Write([]byte(secret))
						h.Write(prev)
						b := h.Sum(nil)
						for j := 0; j < 16; j++ {
							dec[i+j] = enc[i+j] ^ b[j]
						}
						prev = enc[i : i+16]
					}
					if strings.TrimRight(string(dec), "\x00") == password {
						code = 2
					}
				}
				pos += l
			}
			resp := make([]byte, 38)
			resp[0], resp[1] = code, req[1]
			binary.BigEndian.PutUint16(resp[2:4], 38)
			copy(resp[4:20], req[4:20])
			resp[20], resp[21] = 80, 18
			mac := hmac.New(md5.New, []byte(secret))
			mac.Write(resp)
			copy(resp[22:38], mac.Sum(nil))
			h := md5.New()
			h.Write(resp)
			h.Write([]byte(secret))
			copy(resp[4:20], h.Sum(nil))
			_, _ = conn.WriteToUDP(resp, addr)
		}
	}()
	return conn.LocalAddr().(*net.UDPAddr).Port
}

func TestGRPCExternalIdentity(t *testing.T) {
	port := startRADIUS(t, "radsecret", "secretpass")
	cfg := config.NewDefault()
	cfg.Auth = &config.AuthConfig{
		APITokens: map[string]*config.APIToken{"ci": {Token: "grpc-token-secret-123", Role: "admin"}},
		RADIUS: &config.RadiusAuth{
			Servers:   []config.AuthServer{{Host: "127.0.0.1", Port: port, Secret: "radsecret", Timeout: 2}},
			UserRoles: map[string]string{"alice": "operator"},
		},
	}
	eng := &fakeEngine{output: "ok"}
	conn := startServer(t, eng, &cfg)
	basic := func(user, pass string) string {
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
	}

	resp, err := execute(conn, basic("alice", "secretpass"), map[string]any{"line": "show system status"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Fields["user"].GetStringValue() != "alice" || eng.lastAuthor != "alice" || eng.external["alice"] != "operator" {
		t.Fatalf("external identity not applied: resp=%v engine=%+v", resp.Fields, eng)
	}

	before := eng.touched()
	if _, err := execute(conn, basic("alice", "wrongpass"), map[string]any{"line": "show system status"}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("wrong password: %v", err)
	}
	if eng.touched() != before {
		t.Fatal("engine was reached by a rejected request")
	}
}

func TestGRPCRejectsExternalAccountNamedLikeToken(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	b64u := base64.RawURLEncoding.EncodeToString
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{{
			"kty": "RSA", "kid": "k1", "alg": "RS256",
			"n": b64u(key.N.Bytes()), "e": b64u(big.NewInt(int64(key.E)).Bytes()),
		}}})
	}))
	t.Cleanup(issuer.Close)
	sign := func(user string) string {
		head, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": "k1"})
		payload, _ := json.Marshal(map[string]any{
			"iss": issuer.URL, "aud": "arca-fw", "exp": time.Now().Add(time.Hour).Unix(), "preferred_username": user,
		})
		signing := b64u(head) + "." + b64u(payload)
		sum := sha256.Sum256([]byte(signing))
		sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		return "Bearer " + signing + "." + b64u(sig)
	}
	cfg := config.NewDefault()
	cfg.Auth = &config.AuthConfig{
		APITokens: map[string]*config.APIToken{"ci": {Token: "grpc-token-secret-123", Role: "read-only"}},
		OIDC: &config.OIDCAuth{Providers: map[string]*config.OIDCProvider{"corp": {
			Issuer: issuer.URL, ClientID: "arca-fw", JWKSURL: issuer.URL,
			UserRoles: map[string]string{"carol": "operator", "token:ci": "admin"},
		}}},
	}
	eng := &fakeEngine{output: "ok"}
	conn := startServer(t, eng, &cfg)

	if _, err := execute(conn, sign("carol"), map[string]any{"line": "show system status"}); err != nil {
		t.Fatal(err)
	}
	if eng.lastAuthor != "carol" || eng.external["carol"] != "operator" {
		t.Fatalf("OIDC identity not applied: %+v", eng)
	}
	before := eng.touched()
	if _, err := execute(conn, sign("token:ci"), map[string]any{"line": "commit"}); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("external account named like a token: %v", err)
	}
	if eng.touched() != before {
		t.Fatal("engine was reached by a rejected request")
	}
	if _, ok := eng.external["token:ci"]; ok {
		t.Fatal("token name registered as an external identity")
	}
}

func writeCert(t *testing.T, dir string, serial int64) (certFile, keyFile string, pool *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: "arca-firewall-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile = filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		t.Fatal(err)
	}
	// Make the replacement visible even on a coarse filesystem clock.
	stamp := time.Now().Add(time.Duration(serial) * time.Minute)
	if err := os.Chtimes(certFile, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool = x509.NewCertPool()
	pool.AddCert(cert)
	return certFile, keyFile, pool
}

func loopbackTarget(t *testing.T, addr string) string {
	t.Helper()
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	return net.JoinHostPort("127.0.0.1", port)
}

func TestGRPCRefusesNonLoopbackWithoutTLS(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:0", ":0", "[::]:0"} {
		srv := NewServer(addr, &fakeEngine{}, log.New(io.Discard, "", 0))
		srv.SetAuthService(auth.NewService(func() config.Config { return *tokenConfig() }))
		err := srv.Start()
		if err == nil {
			srv.Close()
			t.Fatalf("%s: plaintext listener started on a non-loopback address", addr)
		}
		if !strings.Contains(err.Error(), "non-loopback") {
			t.Fatalf("%s: unexpected error: %v", addr, err)
		}
		if srv.Addr() != "" {
			t.Fatalf("%s: listener left open at %s", addr, srv.Addr())
		}
	}

	dir := t.TempDir()
	certFile, keyFile, _ := writeCert(t, dir, 1)
	for _, pair := range [][2]string{{certFile, ""}, {"", keyFile}, {certFile, filepath.Join(dir, "missing.key")}} {
		srv := NewServer("127.0.0.1:0", &fakeEngine{}, log.New(io.Discard, "", 0))
		srv.SetTLS(pair[0], pair[1])
		if err := srv.Start(); err == nil {
			srv.Close()
			t.Fatalf("listener started with certificate %q key %q", pair[0], pair[1])
		}
	}
}

func TestGRPCTLSListener(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile, pool := writeCert(t, dir, 1)
	eng := &fakeEngine{output: "ok"}
	srv := NewServer("0.0.0.0:0", eng, log.New(io.Discard, "", 0))
	srv.SetAuthService(auth.NewService(func() config.Config { return *tokenConfig() }))
	srv.SetTLS(certFile, keyFile)
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	target := loopbackTarget(t, srv.Addr())
	dial := func(creds credentials.TransportCredentials) *grpc.ClientConn {
		conn, err := grpc.NewClient(target, grpc.WithTransportCredentials(creds))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	fields := map[string]any{"line": "show system status"}

	resp, err := execute(dial(credentials.NewTLS(&tls.Config{RootCAs: pool})), "Bearer grpc-token-secret-123", fields)
	if err != nil {
		t.Fatal(err)
	}
	if !resp.Fields["ok"].GetBoolValue() || eng.lastAuthor != "token:ci" {
		t.Fatalf("unexpected TLS response: %v", resp.Fields)
	}
	if _, err := execute(dial(credentials.NewTLS(&tls.Config{RootCAs: pool})), "", fields); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("TLS without credentials: %v", err)
	}
	calls := eng.calls
	if _, err := execute(dial(insecure.NewCredentials()), "Bearer grpc-token-secret-123", fields); err == nil {
		t.Fatal("plaintext client was served by the TLS listener")
	}
	if eng.calls != calls {
		t.Fatal("plaintext request reached the engine")
	}

	// A replaced certificate is served to new connections without a restart.
	_, _, newPool := writeCert(t, dir, 2)
	if _, err := execute(dial(credentials.NewTLS(&tls.Config{RootCAs: newPool})), "Bearer grpc-token-secret-123", fields); err != nil {
		t.Fatalf("replaced certificate not served: %v", err)
	}
	if _, err := execute(dial(credentials.NewTLS(&tls.Config{RootCAs: pool})), "Bearer grpc-token-secret-123", fields); err == nil {
		t.Fatal("previous certificate still served after replacement")
	}

	// A broken replacement keeps the last good certificate.
	if err := os.WriteFile(certFile, []byte("not a certificate"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := execute(dial(credentials.NewTLS(&tls.Config{RootCAs: newPool})), "Bearer grpc-token-secret-123", fields); err != nil {
		t.Fatalf("listener stopped serving after a broken certificate replacement: %v", err)
	}
}
