package webui

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/akam1o/arca-firewall/internal/auth"
	"github.com/akam1o/arca-firewall/internal/config"
)

func postRoutes(t *testing.T, srv *Server) []string {
	t.Helper()
	var paths []string
	for _, pattern := range srv.patterns {
		method, path, ok := strings.Cut(pattern, " ")
		if !ok {
			t.Fatalf("route %q has no method", pattern)
		}
		if method == "GET" {
			continue
		}
		if method != "POST" {
			t.Fatalf("route %q: unexpected method", pattern)
		}
		// The trace query changes nothing.
		if path == "/api/trace" {
			continue
		}
		paths = append(paths, path)
	}
	if len(paths) < 10 {
		t.Fatalf("only %d state-changing routes found", len(paths))
	}
	return paths
}

func TestEveryStateChangingRouteRejectsBadCSRFToken(t *testing.T) {
	eng := &fakeEngine{snap: testSnapshot("admin", true)}
	srv := NewServer("127.0.0.1:0", "", "", map[string]string{"admin": "pw", "bob": "pw2"}, eng, log.New(io.Discard, "", 0))
	admin, ts := newTLSClient(t, srv)
	defer ts.Close()
	bob, ts2 := newTLSClient(t, srv)
	defer ts2.Close()
	adminInfo := getSessionInfo(t, admin, ts.URL, "admin", "pw")
	bobInfo := getSessionInfo(t, bob, ts2.URL, "bob", "pw2")
	bobCSRF := bobInfo["csrf"].(string)
	bobSession := strings.TrimPrefix(bobInfo["owner"].(string), "web-")

	send := func(path, header, form string, cookie string) *http.Response {
		t.Helper()
		var body io.Reader
		if form != "" {
			body = strings.NewReader(url.Values{"_csrf": {form}, "commands": {"set zone evil"}, "expected_hash": {"hash-initial"}}.Encode())
		}
		req, err := http.NewRequest("POST", ts.URL+path, body)
		if err != nil {
			t.Fatal(err)
		}
		req.SetBasicAuth("admin", "pw")
		if header != "" {
			req.Header.Set("X-CSRF-Token", header)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		client := admin
		if cookie != "" {
			// Present another session's cookie instead of the jar's.
			client = &http.Client{Transport: admin.Transport}
			req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: cookie})
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	attempts := 0
	for _, path := range postRoutes(t, srv) {
		for name, resp := range map[string]*http.Response{
			"missing token":             send(path, "", "", ""),
			"wrong header token":        send(path, "0123456789abcdef", "", ""),
			"wrong form token":          send(path, "", "0123456789abcdef", ""),
			"other user's token":        send(path, bobCSRF, "", ""),
			"other user's form token":   send(path, "", bobCSRF, ""),
			"other user's session":      send(path, bobCSRF, "", bobSession),
			"token of unknown session":  send(path, adminInfo["csrf"].(string), "", "ffffffffffffffffffffffffffffffffffffffffffffffff"),
			"prefix of the right token": send(path, adminInfo["csrf"].(string)[:40], "", ""),
		} {
			body := readBodyString(t, resp)
			attempts++
			if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "invalid CSRF token") {
				t.Errorf("POST %s with %s: status %d body %.80q", path, name, resp.StatusCode, body)
			}
		}
	}
	if calls := eng.recorded(); len(calls) != 0 {
		t.Fatalf("requests without a valid CSRF token reached the engine: %v", calls)
	}
	eng.mu.Lock()
	audited := 0
	for _, entry := range eng.audit {
		if strings.Contains(entry, ":web-csrf:") {
			audited++
		}
	}
	eng.mu.Unlock()
	if audited != attempts {
		t.Fatalf("%d of %d rejected requests were audited", audited, attempts)
	}

	// The same requests pass the CSRF check with the session's own token.
	for _, path := range postRoutes(t, srv) {
		csrf := getSessionInfo(t, admin, ts.URL, "admin", "pw")["csrf"].(string)
		resp := send(path, csrf, "", "")
		body := readBodyString(t, resp)
		if resp.StatusCode == http.StatusForbidden || strings.Contains(body, "invalid CSRF token") {
			t.Errorf("POST %s with the valid token: status %d body %.80q", path, resp.StatusCode, body)
		}
	}
	if len(eng.recorded()) == 0 {
		t.Fatal("valid requests never reached the engine")
	}
}

func TestSessionCookieFlags(t *testing.T) {
	srv, _, _ := newSessionTestServer(t)
	client, ts := newTLSClient(t, srv)
	defer ts.Close()
	client.Jar = nil
	for _, path := range []string{"/", "/api/session"} {
		resp := authReq(t, client, "GET", ts.URL+path, "admin", "pw", nil, "")
		resp.Body.Close()
		cookies := resp.Cookies()
		if len(cookies) != 1 {
			t.Fatalf("%s: cookies %v", path, cookies)
		}
		c := cookies[0]
		if c.Name != sessionCookieName || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.Domain != "" {
			t.Fatalf("%s: cookie flags %+v", path, c)
		}
		if c.MaxAge != int(sessionMaxLifetime/time.Second) {
			t.Fatalf("%s: cookie max-age %d", path, c.MaxAge)
		}
		if len(c.Value) != 48 {
			t.Fatalf("%s: session id %q is not 192 random bits", path, c.Value)
		}
	}
}

func TestSecurityHeadersOnEveryResponse(t *testing.T) {
	srv, _, _ := newSessionTestServer(t)
	client, ts := newTLSClient(t, srv)
	defer ts.Close()
	check := func(name string, resp *http.Response, status int) {
		t.Helper()
		resp.Body.Close()
		if resp.StatusCode != status {
			t.Errorf("%s: status %d, want %d", name, resp.StatusCode, status)
		}
		for header, want := range map[string]string{
			"X-Content-Type-Options": "nosniff",
			"X-Frame-Options":        "DENY",
			"Referrer-Policy":        "no-referrer",
			"Cache-Control":          "no-store",
		} {
			if got := resp.Header.Get(header); got != want {
				t.Errorf("%s: %s = %q, want %q", name, header, got, want)
			}
		}
		csp := resp.Header.Get("Content-Security-Policy")
		for _, directive := range []string{"default-src 'self'", "frame-ancestors 'none'", "base-uri 'none'", "form-action 'self'"} {
			if !strings.Contains(csp, directive) {
				t.Errorf("%s: Content-Security-Policy %q lacks %q", name, csp, directive)
			}
		}
	}
	get := func(path string) *http.Response {
		resp, err := client.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	check("unauthenticated page", get("/"), http.StatusUnauthorized)
	check("unauthenticated API", get("/api/snapshot"), http.StatusUnauthorized)
	check("unknown path", get("/no/such/page"), http.StatusNotFound)
	check("page", authReq(t, client, "GET", ts.URL+"/", "admin", "pw", nil, ""), http.StatusOK)
	check("API", authReq(t, client, "GET", ts.URL+"/api/snapshot", "admin", "pw", nil, ""), http.StatusOK)
	check("CSRF failure", authReq(t, client, "POST", ts.URL+"/api/commit", "admin", "pw", nil, "bad"), http.StatusForbidden)
	check("wrong method", authReq(t, client, "DELETE", ts.URL+"/api/snapshot", "admin", "pw", nil, ""), http.StatusMethodNotAllowed)
	for i := 0; i < loginFreeFailures; i++ {
		check("failed login", authReq(t, client, "GET", ts.URL+"/", "admin", "bad", nil, ""), http.StatusUnauthorized)
	}
	check("throttled login", authReq(t, client, "GET", ts.URL+"/", "admin", "pw", nil, ""), http.StatusTooManyRequests)
}

// The cookie never authenticates by itself and a session id chosen by someone
// else is never adopted, so a planted cookie gives no access to the victim's
// session.
func TestSessionCookieIsNeverAdopted(t *testing.T) {
	srv, eng, _ := newSessionTestServer(t)
	client, ts := newTLSClient(t, srv)
	defer ts.Close()
	client.Jar = nil
	do := func(method, path, user, pass, cookie, csrf string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(method, ts.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if user != "" {
			req.SetBasicAuth(user, pass)
		}
		if cookie != "" {
			req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: cookie})
		}
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	sessionInfo := func(user, pass, cookie string) (map[string]any, []*http.Cookie) {
		t.Helper()
		resp := do("GET", "/api/session", user, pass, cookie, "")
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("session status %d", resp.StatusCode)
		}
		var m map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
			t.Fatal(err)
		}
		return m, resp.Cookies()
	}

	// A planted session id is replaced by a server-generated one.
	const planted = "0000000000000000000000000000000000000000000000ff"
	info, cookies := sessionInfo("admin", "pw", planted)
	if len(cookies) != 1 || cookies[0].Value == planted || info["owner"] == "web-"+planted {
		t.Fatalf("planted session id adopted: owner %v cookies %v", info["owner"], cookies)
	}
	srv.mu.Lock()
	_, stored := srv.sessions[planted]
	srv.mu.Unlock()
	if stored {
		t.Fatal("planted session id stored")
	}
	adminID, adminCSRF := cookies[0].Value, info["csrf"].(string)

	// A valid session cookie without credentials is not a login.
	for _, path := range []string{"/", "/api/session", "/api/snapshot"} {
		resp := do("GET", path, "", "", adminID, "")
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("GET %s with only a session cookie: status %d", path, resp.StatusCode)
		}
	}
	resp := do("POST", "/api/lock", "", "", adminID, adminCSRF)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("POST with only a session cookie and its token: status %d", resp.StatusCode)
	}
	resp = do("POST", "/api/lock", "admin", "wrong", adminID, adminCSRF)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("POST with a session cookie and a wrong password: status %d", resp.StatusCode)
	}

	// Another user presenting that cookie gets a session of their own.
	bobInfo, bobCookies := sessionInfo("bob", "pw2", adminID)
	if bobInfo["user"] != "bob" || bobInfo["owner"] == info["owner"] || bobInfo["csrf"] == adminCSRF || len(bobCookies) != 1 || bobCookies[0].Value == adminID {
		t.Fatalf("bob adopted admin's session: %v", bobInfo)
	}
	resp = do("POST", "/api/lock", "bob", "pw2", adminID, adminCSRF)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("bob used admin's session and token: status %d", resp.StatusCode)
	}
	if calls := eng.recorded(); len(calls) != 0 {
		t.Fatalf("engine reached: %v", calls)
	}
	// The rightful owner still has the session.
	again, cookies := sessionInfo("admin", "pw", adminID)
	if again["owner"] != info["owner"] || again["csrf"] != adminCSRF || len(cookies) != 0 {
		t.Fatalf("admin's session changed: %v cookies %v", again, cookies)
	}
}

func TestReturnLinkStaysOnSessionsPage(t *testing.T) {
	srv, _, _ := newSessionTestServer(t)
	client, ts := newTLSClient(t, srv)
	defer ts.Close()
	page := func(path, ret string) string {
		t.Helper()
		resp := authReq(t, client, "GET", ts.URL+path+"&return="+url.QueryEscape(ret), "admin", "pw", nil, "")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s: status %d", path, resp.StatusCode)
		}
		return readBodyString(t, resp)
	}
	for _, path := range []string{"/policies?key=trust/untrust/allow-web", "/nat?name=snat1"} {
		for _, ret := range []string{
			"https://evil.example/sessions",
			"//evil.example/sessions",
			"/\\evil.example/sessions",
			"/sessions/../../evil.example",
			"/sessions@evil.example",
			"/sessionsevil.example",
			"http:/sessions",
			"javascript:alert(1)//evil.example",
			" /sessions?x=evil.example",
		} {
			body := page(path, ret)
			if strings.Contains(body, "evil.example") || strings.Contains(body, "Back to sessions") {
				t.Errorf("%s rendered a return link for %q", path, ret)
			}
		}
		body := page(path, "/sessions?protocol=tcp&id=s1")
		if !strings.Contains(body, `href="/sessions?protocol=tcp&amp;id=s1">Back to sessions`) {
			t.Errorf("%s lost the sessions return link:\n%s", path, body)
		}
	}
}

func TestOversizedBodyIsRejected(t *testing.T) {
	srv, eng, _ := newSessionTestServer(t)
	client, ts := newTLSClient(t, srv)
	defer ts.Close()
	info := getSessionInfo(t, client, ts.URL, "admin", "pw")
	u, _ := url.Parse(ts.URL)
	cookie := strings.TrimPrefix(info["owner"].(string), "web-")

	// A declared length over the limit is refused before the body is sent.
	conn, err := tls.Dial("tcp", u.Host, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	req, _ := http.NewRequest("POST", ts.URL+"/api/candidate", nil)
	req.SetBasicAuth("admin", "pw")
	fmt.Fprintf(conn, "POST /api/candidate HTTP/1.1\r\nHost: %s\r\nAuthorization: %s\r\nCookie: %s=%s\r\nX-CSRF-Token: %s\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n",
		u.Host, req.Header.Get("Authorization"), sessionCookieName, cookie, info["csrf"], maxBodyBytes+1)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	body := readBodyString(t, resp)
	if resp.StatusCode != http.StatusRequestEntityTooLarge || !strings.Contains(body, "request body exceeds 8 MiB") {
		t.Fatalf("oversized declared body: status %d body %q", resp.StatusCode, body)
	}

	// A body of unknown length is cut off at the limit and none of it is applied.
	for _, contentType := range []string{"application/x-www-form-urlencoded", "application/json"} {
		payload := "commands=set+zone+oversized" + strings.Repeat("+", maxBodyBytes)
		if contentType == "application/json" {
			payload = `{"commands":"set zone oversized` + strings.Repeat(" ", maxBodyBytes) + `"}`
		}
		req, _ := http.NewRequest("POST", ts.URL+"/api/candidate", io.MultiReader(strings.NewReader(payload)))
		req.SetBasicAuth("admin", "pw")
		req.Header.Set("X-CSRF-Token", info["csrf"].(string))
		req.Header.Set("Content-Type", contentType)
		resp, err := client.Do(req)
		if err == nil {
			resp.Body.Close()
		}
	}
	for _, call := range eng.recorded() {
		if strings.Contains(call, "oversized") {
			t.Fatalf("oversized body applied: %.60q", call)
		}
	}

	// A body just under the limit is still accepted.
	payload := "commands=set+zone+fits" + strings.Repeat("+", maxBodyBytes-len("commands=set+zone+fits"))
	resp = authReq(t, client, "POST", ts.URL+"/api/candidate", "admin", "pw", strings.NewReader(payload), info["csrf"].(string))
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("body at the limit: status %d", resp.StatusCode)
	}
	applied := false
	for _, call := range eng.recorded() {
		applied = applied || strings.HasPrefix(call, "apply:set zone fits")
	}
	if !applied {
		t.Fatalf("body at the limit not applied: %.80q", eng.recorded())
	}
}

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newTestCA(t *testing.T, cn string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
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
	return &testCA{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func (ca *testCA) clientCert(t *testing.T, cn string, serial int64) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func (ca *testCA) crl(t *testing.T, revoked ...int64) []byte {
	t.Helper()
	tmpl := &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: time.Now().Add(-time.Minute), NextUpdate: time.Now().Add(time.Hour)}
	for _, serial := range revoked {
		tmpl.RevokedCertificateEntries = append(tmpl.RevokedCertificateEntries, x509.RevocationListEntry{SerialNumber: big.NewInt(serial), RevocationTime: time.Now().Add(-time.Minute)})
	}
	der, err := x509.CreateRevocationList(rand.Reader, tmpl, ca.cert, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})
}

func TestWebUIClientCertificateAuthentication(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "web.pem"), filepath.Join(dir, "web.key")
	writeServerCert(t, certPath, keyPath, "web", 1)
	ca := newTestCA(t, "client-ca")
	otherCA := newTestCA(t, "other-ca")
	caFile, crlFile := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "crl.pem")
	if err := os.WriteFile(caFile, ca.pem, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(crlFile, ca.crl(t, 200), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{Auth: &config.AuthConfig{MTLS: &config.MTLSAuth{CAFile: caFile, CRLFile: crlFile}}}

	for name, users := range map[string]map[string]string{"with local users": {"admin": "pw"}, "certificates only": nil} {
		t.Run(name, func(t *testing.T) {
			eng := &fakeEngine{snap: testSnapshot("admin", true)}
			srv := NewServer("127.0.0.1:0", certPath, keyPath, users, eng, log.New(io.Discard, "", 0))
			srv.SetAuthService(auth.NewService(func() config.Config { return cfg }))
			if err := srv.Start(); err != nil {
				t.Fatal(err)
			}
			defer srv.Close()
			get := func(cert *tls.Certificate, user, pass string) (*http.Response, error) {
				tlsCfg := &tls.Config{InsecureSkipVerify: true}
				if cert != nil {
					// Present the certificate even when the server does not list its CA.
					tlsCfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return cert, nil }
				}
				client := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsCfg}, Timeout: 10 * time.Second}
				defer client.CloseIdleConnections()
				req, err := http.NewRequest("GET", "https://"+srv.Addr()+"/api/session", nil)
				if err != nil {
					t.Fatal(err)
				}
				if user != "" {
					req.SetBasicAuth(user, pass)
				}
				return client.Do(req)
			}

			valid := ca.clientCert(t, "alice", 100)
			resp, err := get(&valid, "", "")
			if err != nil {
				t.Fatal(err)
			}
			var info map[string]any
			if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK || info["user"] != "alice" {
				t.Fatalf("valid client certificate: status %d session %v", resp.StatusCode, info)
			}

			foreign := otherCA.clientCert(t, "alice", 100)
			if resp, err := get(&foreign, "", ""); err == nil {
				resp.Body.Close()
				t.Fatalf("certificate from another CA: status %d", resp.StatusCode)
			} else if !strings.Contains(err.Error(), "tls:") {
				t.Fatalf("certificate from another CA: unexpected error %v", err)
			}

			revoked := ca.clientCert(t, "alice", 200)
			resp, err = get(&revoked, "", "")
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("revoked client certificate: status %d", resp.StatusCode)
			}
			resp, err = get(&revoked, "alice", "pw")
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("revoked client certificate with a guessed password: status %d", resp.StatusCode)
			}

			resp, err = get(nil, "", "")
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("no client certificate: status %d", resp.StatusCode)
			}
			if n := srv.sessionCount(); n != 1 {
				t.Fatalf("%d sessions stored, want only the valid certificate's", n)
			}
		})
	}
}
