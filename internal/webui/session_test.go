package webui

import (
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"
)

func newSessionTestServer(t *testing.T) (*Server, *fakeEngine, *fakeClock) {
	t.Helper()
	eng := &fakeEngine{snap: testSnapshot("admin", true)}
	srv := NewServer("127.0.0.1:0", "", "", map[string]string{"admin": "pw", "bob": "pw2"}, eng, log.New(io.Discard, "", 0))
	clock := newFakeClock()
	srv.now = clock.Now
	srv.guard.now = clock.Now
	return srv, eng, clock
}

func (s *Server) sessionCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sessions)
}

func (f *fakeEngine) recorded() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

func (f *fakeEngine) lockedBy() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lockOwner
}

func TestRequestsWithoutCookieDoNotAccumulateSessions(t *testing.T) {
	srv, _, _ := newSessionTestServer(t)
	client, ts := newTLSClient(t, srv)
	defer ts.Close()
	client.Jar = nil

	for i := 0; i < 200; i++ {
		for _, path := range []string{"/api/snapshot", "/api/policies", "/"} {
			resp, err := client.Get(ts.URL + path)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized || len(resp.Cookies()) != 0 {
				t.Fatalf("unauthenticated %s: status %d cookies %v", path, resp.StatusCode, resp.Cookies())
			}
		}
		resp := authReq(t, client, "GET", ts.URL+"/api/snapshot", "admin", "pw", nil, "")
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || len(resp.Cookies()) != 0 {
			t.Fatalf("API read: status %d cookies %v", resp.StatusCode, resp.Cookies())
		}
		resp = authReq(t, client, "POST", ts.URL+"/api/trace?from_zone=trust&to_zone=untrust&source=192.0.2.1&destination=198.51.100.1", "admin", "pw", nil, "")
		resp.Body.Close()
		if len(resp.Cookies()) != 0 {
			t.Fatalf("API POST set a cookie: %v", resp.Cookies())
		}
	}
	if n := srv.sessionCount(); n != 0 {
		t.Fatalf("%d sessions stored for requests that never asked for one", n)
	}

	// Pages keep one session per browser.
	jarClient, ts2 := newTLSClient(t, srv)
	defer ts2.Close()
	for i := 0; i < 5; i++ {
		resp := authReq(t, jarClient, "GET", ts2.URL+"/", "admin", "pw", nil, "")
		resp.Body.Close()
		if (i == 0) != (len(resp.Cookies()) == 1) {
			t.Fatalf("request %d: cookies %v", i, resp.Cookies())
		}
	}
	if n := srv.sessionCount(); n != 1 {
		t.Fatalf("%d sessions for one browser", n)
	}
}

func TestSessionTableIsCapped(t *testing.T) {
	srv, eng, clock := newSessionTestServer(t)
	client, ts := newTLSClient(t, srv)
	defer ts.Close()
	client.Jar = nil

	// The first session of the user holds the configuration lock.
	info := getSessionInfo(t, client, ts.URL, "admin", "pw")
	first := info["owner"].(string)
	req, _ := http.NewRequest("POST", ts.URL+"/api/lock", nil)
	req.SetBasicAuth("admin", "pw")
	req.Header.Set("X-CSRF-Token", info["csrf"].(string))
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: first[len("web-"):]})
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || eng.lockedBy() != first {
		t.Fatalf("lock: status %d owner %q", resp.StatusCode, eng.lockedBy())
	}

	for i := 0; i < 3*sessionMaxPerUser; i++ {
		clock.Advance(time.Second)
		resp := authReq(t, client, "GET", ts.URL+"/", "admin", "pw", nil, "")
		resp.Body.Close()
	}
	if n := srv.sessionCount(); n != sessionMaxPerUser {
		t.Fatalf("user holds %d sessions, want %d", n, sessionMaxPerUser)
	}
	// The evicted oldest session gave its lock back.
	if eng.lockedBy() != "" || !slices.Contains(eng.recorded(), "unlock:"+first+":admin") {
		t.Fatalf("evicted session kept the lock: owner %q calls %v", eng.lockedBy(), eng.recorded())
	}

	for i := 0; i < sessionMaxTotal+200; i++ {
		clock.Advance(time.Millisecond)
		sess, stored := srv.session(httptest.NewRequest("GET", "/", nil), fmt.Sprintf("user-%d", i))
		if !stored || sess == nil {
			t.Fatalf("session %d not stored", i)
		}
	}
	if n := srv.sessionCount(); n != sessionMaxTotal {
		t.Fatalf("%d sessions stored, want %d", n, sessionMaxTotal)
	}
	// The newest session survives, the oldest ones are gone.
	srv.mu.Lock()
	users := map[string]bool{}
	for _, sess := range srv.sessions {
		users[sess.User] = true
	}
	srv.mu.Unlock()
	if !users[fmt.Sprintf("user-%d", sessionMaxTotal+199)] || users["user-0"] || users["admin"] {
		t.Fatal("eviction did not remove the least recently used sessions")
	}
}

func TestSessionIdleTimeoutEndsSessionAndReleasesLock(t *testing.T) {
	srv, eng, clock := newSessionTestServer(t)
	client, ts := newTLSClient(t, srv)
	defer ts.Close()

	info := getSessionInfo(t, client, ts.URL, "admin", "pw")
	owner, csrf := info["owner"].(string), info["csrf"].(string)
	resp := authReq(t, client, "POST", ts.URL+"/api/lock", "admin", "pw", nil, csrf)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || eng.lockedBy() != owner {
		t.Fatalf("lock: status %d owner %q", resp.StatusCode, eng.lockedBy())
	}

	// Activity inside the idle timeout keeps the session.
	clock.Advance(sessionIdleTimeout - time.Second)
	if got := getSessionInfo(t, client, ts.URL, "admin", "pw")["owner"]; got != owner {
		t.Fatalf("active session replaced: %v", got)
	}
	clock.Advance(sessionIdleTimeout)

	// The old CSRF token and lock owner no longer work.
	before := len(eng.recorded())
	resp = authReq(t, client, "POST", ts.URL+"/api/candidate", "admin", "pw", nil, csrf)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expired session token accepted: status %d", resp.StatusCode)
	}
	calls := eng.recorded()[before:]
	if len(calls) != 1 || calls[0] != "unlock:"+owner+":admin" || eng.lockedBy() != "" {
		t.Fatalf("expired session: calls %v lock owner %q", calls, eng.lockedBy())
	}
	if n := srv.sessionCount(); n != 0 {
		t.Fatalf("%d sessions left", n)
	}
	info = getSessionInfo(t, client, ts.URL, "admin", "pw")
	if info["owner"] == owner || info["csrf"] == csrf {
		t.Fatal("expired session was reused")
	}
}

func TestSessionAbsoluteLifetime(t *testing.T) {
	srv, _, clock := newSessionTestServer(t)
	client, ts := newTLSClient(t, srv)
	defer ts.Close()

	owner := getSessionInfo(t, client, ts.URL, "admin", "pw")["owner"]
	step := sessionIdleTimeout - time.Minute
	for elapsed := step; elapsed < sessionMaxLifetime; elapsed += step {
		clock.Advance(step)
		if got := getSessionInfo(t, client, ts.URL, "admin", "pw")["owner"]; got != owner {
			t.Fatalf("session replaced after %s of activity", elapsed)
		}
	}
	clock.Advance(step)
	if got := getSessionInfo(t, client, ts.URL, "admin", "pw")["owner"]; got == owner {
		t.Fatalf("session outlived %s", sessionMaxLifetime)
	}
	if n := srv.sessionCount(); n != 1 {
		t.Fatalf("%d sessions stored", n)
	}
}

func TestSweepRemovesAbandonedSessions(t *testing.T) {
	srv, eng, clock := newSessionTestServer(t)
	client, ts := newTLSClient(t, srv)
	defer ts.Close()

	info := getSessionInfo(t, client, ts.URL, "admin", "pw")
	owner := info["owner"].(string)
	resp := authReq(t, client, "POST", ts.URL+"/api/lock", "admin", "pw", nil, info["csrf"].(string))
	resp.Body.Close()
	bob, ts2 := newTLSClient(t, srv)
	defer ts2.Close()
	getSessionInfo(t, bob, ts2.URL, "bob", "pw2")

	clock.Advance(sessionIdleTimeout / 2)
	getSessionInfo(t, bob, ts2.URL, "bob", "pw2")
	srv.sweepSessions()
	if n := srv.sessionCount(); n != 2 {
		t.Fatalf("sweep removed a live session: %d left", n)
	}
	clock.Advance(sessionIdleTimeout / 2)
	srv.sweepSessions()
	srv.mu.Lock()
	var left []string
	for _, sess := range srv.sessions {
		left = append(left, sess.User)
	}
	srv.mu.Unlock()
	if len(left) != 1 || left[0] != "bob" {
		t.Fatalf("sessions after sweep: %v", left)
	}
	if eng.lockedBy() != "" || !slices.Contains(eng.recorded(), "unlock:"+owner+":admin") {
		t.Fatalf("abandoned session kept the lock: %q %v", eng.lockedBy(), eng.recorded())
	}
}

func TestLogoutDeletesSession(t *testing.T) {
	srv, eng, _ := newSessionTestServer(t)
	client, ts := newTLSClient(t, srv)
	defer ts.Close()

	info := getSessionInfo(t, client, ts.URL, "admin", "pw")
	owner, csrf := info["owner"].(string), info["csrf"].(string)
	resp := authReq(t, client, "POST", ts.URL+"/api/lock", "admin", "pw", nil, csrf)
	resp.Body.Close()
	resp = authReq(t, client, "POST", ts.URL+"/api/logout", "admin", "pw", nil, csrf)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("logout status %d", resp.StatusCode)
	}
	cookies := resp.Cookies()
	if len(cookies) != 1 || cookies[0].Name != sessionCookieName || cookies[0].MaxAge >= 0 || cookies[0].Value != "" {
		t.Fatalf("logout did not clear the cookie: %v", cookies)
	}
	if n := srv.sessionCount(); n != 0 {
		t.Fatalf("%d sessions after logout", n)
	}
	if eng.lockedBy() != "" {
		t.Fatalf("lock still held by %s", eng.lockedBy())
	}
	// The logged-out session id cannot be resumed.
	req, _ := http.NewRequest("POST", ts.URL+"/api/lock", nil)
	req.SetBasicAuth("admin", "pw")
	req.Header.Set("X-CSRF-Token", csrf)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: owner[len("web-"):]})
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || eng.lockedBy() != "" {
		t.Fatalf("logged-out session resumed: status %d lock %q", resp.StatusCode, eng.lockedBy())
	}
}
