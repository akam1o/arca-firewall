package webui

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// Output of `htpasswd -nbB -C 10 alice 'correct horse'`.
const htpasswdLine = "alice:$2y$10$LJzyzJkzkhFlzm0iRJFG/uxhjPw3qqWUGcxedvtiilArG4LIdCMc."

func bcryptHash(t *testing.T, pass string) string {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte(pass), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	return string(hash)
}

func writeUsersFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "users")
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{now: time.Unix(1700000000, 0)} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func newTestGuard(users map[string]string) (*LoginGuard, *fakeClock) {
	clock := newFakeClock()
	g := NewLoginGuard(users)
	g.now = clock.Now
	return g, clock
}

func TestLoadUsersAcceptsBcryptAndLegacyEntries(t *testing.T) {
	sum := sha256.Sum256([]byte("hashed"))
	path := writeUsersFile(t, strings.Join([]string{
		"# web users",
		htpasswdLine,
		"bob:" + bcryptHash(t, "bob-secret"),
		fmt.Sprintf("carol:sha256:%x", sum),
		"dave:plain:text",
		"",
	}, "\n"))
	users, err := LoadUsers(path)
	if err != nil {
		t.Fatal(err)
	}
	for user, pass := range map[string]string{"alice": "correct horse", "bob": "bob-secret", "carol": "hashed", "dave": "plain:text"} {
		if !verifyStoredPassword(users[user], pass) {
			t.Errorf("user %s: correct password rejected", user)
		}
		if verifyStoredPassword(users[user], pass+"x") {
			t.Errorf("user %s: wrong password accepted", user)
		}
	}
	// A password equal to the stored hash text must not log in.
	if verifyStoredPassword(users["alice"], users["alice"]) || verifyStoredPassword(users["carol"], users["carol"]) {
		t.Fatal("stored hash accepted as password")
	}

	warnings := strings.Join(UserWarnings(users), "\n")
	for _, want := range []string{`user "carol" has a legacy unsalted sha256 password`, `user "dave" has a legacy plaintext password`, `user "bob" has a bcrypt hash with cost 4`} {
		if !strings.Contains(warnings, want) {
			t.Errorf("warnings missing %q:\n%s", want, warnings)
		}
	}
	if strings.Contains(warnings, `"alice"`) {
		t.Errorf("bcrypt cost 10 entry should not warn:\n%s", warnings)
	}
}

func TestLoadUsersRejectsBrokenHashes(t *testing.T) {
	good := bcryptHash(t, "pw")
	for name, tc := range map[string]struct{ line, want string }{
		"truncated bcrypt": {"alice:" + good[:30], "web users line 1: invalid bcrypt password hash"},
		"bcrypt cost":      {"alice:$2a$20$" + good[7:], "web users line 1: bcrypt cost 20 exceeds the maximum of 16"},
		"sha256 not hex":   {"alice:sha256:zz", "web users line 1: invalid sha256 password"},
		"sha256 too short": {"alice:sha256:abcd", "web users line 1: invalid sha256 password"},
	} {
		_, err := LoadUsers(writeUsersFile(t, tc.line+"\n"))
		if err == nil || err.Error() != tc.want {
			t.Errorf("%s: got error %v, want %q", name, err, tc.want)
		}
	}
}

func TestHashPasswordOutputLogsIn(t *testing.T) {
	hash, err := HashPassword("s3cret pass")
	if err != nil {
		t.Fatal(err)
	}
	if cost, err := bcrypt.Cost([]byte(hash)); err != nil || cost != PasswordHashCost {
		t.Fatalf("hash cost %d err %v", cost, err)
	}
	if _, err := HashPassword(""); err == nil {
		t.Fatal("empty password should be refused")
	}
	users, err := LoadUsers(writeUsersFile(t, "admin:"+hash+"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if w := UserWarnings(users); len(w) != 0 {
		t.Fatalf("unexpected warnings: %v", w)
	}
	srv := NewServer("127.0.0.1:0", "", "", users, &fakeEngine{snap: testSnapshot("admin", true)}, log.New(io.Discard, "", 0))
	client, ts := newTLSClient(t, srv)
	defer ts.Close()
	resp := authReq(t, client, "GET", ts.URL+"/api/session", "admin", "wrong", nil, "")
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong password status %d", resp.StatusCode)
	}
	resp = authReq(t, client, "GET", ts.URL+"/api/session", "admin", "s3cret pass", nil, "")
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("correct password status %d", resp.StatusCode)
	}
}

func TestNewServerWarnsAboutLegacyUsers(t *testing.T) {
	var buf bytes.Buffer
	NewServer("127.0.0.1:0", "", "", map[string]string{
		"legacy": "plaintext",
		"hashed": fmt.Sprintf("sha256:%x", sha256.Sum256([]byte("x"))),
		"strong": "$2y$10$LJzyzJkzkhFlzm0iRJFG/uxhjPw3qqWUGcxedvtiilArG4LIdCMc.",
	}, &fakeEngine{}, log.New(&buf, "", 0))
	out := buf.String()
	if !strings.Contains(out, `user "legacy" has a legacy plaintext password`) || !strings.Contains(out, `user "hashed" has a legacy unsalted sha256 password`) {
		t.Fatalf("legacy warnings missing:\n%s", out)
	}
	if strings.Contains(out, "strong") || strings.Contains(out, "plaintext\"") {
		t.Fatalf("unexpected warning content:\n%s", out)
	}
}

func attempt(g *LoginGuard, addr, user, pass string) LoginResult {
	return g.Password(context.Background(), addr, user, pass, nil)
}

func TestLoginGuardLocksOutAfterRepeatedFailures(t *testing.T) {
	g, clock := newTestGuard(map[string]string{"alice": "secret", "bob": "hunter2"})
	for i := 1; i < loginFreeFailures; i++ {
		if res := attempt(g, "192.0.2.10:1000", "alice", "bad"); res.Outcome != LoginRejected || res.Lockout != "" {
			t.Fatalf("failure %d: %+v", i, res)
		}
	}
	res := attempt(g, "192.0.2.10:1001", "alice", "bad")
	if res.Outcome != LoginRejected || !strings.Contains(res.Lockout, "source 192.0.2.10 locked out for 30s") || !strings.Contains(res.Lockout, `user "alice" locked out for 30s`) {
		t.Fatalf("lockout not reported: %+v", res)
	}
	// Even the correct password is refused while locked out, from the same
	// source and for the same user from elsewhere.
	if res := attempt(g, "192.0.2.10:1002", "alice", "secret"); res.Outcome != LoginThrottled || res.RetryAfter != loginLockBase {
		t.Fatalf("locked source: %+v", res)
	}
	if res := attempt(g, "192.0.2.10:1002", "bob", "hunter2"); res.Outcome != LoginThrottled {
		t.Fatalf("other user from locked source: %+v", res)
	}
	if res := attempt(g, "192.0.2.99:1", "alice", "secret"); res.Outcome != LoginThrottled {
		t.Fatalf("locked user from another source: %+v", res)
	}
	if res := attempt(g, "192.0.2.99:1", "bob", "hunter2"); res.Outcome != LoginLocal {
		t.Fatalf("unrelated user and source: %+v", res)
	}
	clock.Advance(loginLockBase - time.Second)
	if res := attempt(g, "192.0.2.10:1", "alice", "secret"); res.Outcome != LoginThrottled || res.RetryAfter != time.Second {
		t.Fatalf("just before expiry: %+v", res)
	}
	clock.Advance(time.Second)
	if res := attempt(g, "192.0.2.10:1", "alice", "secret"); res.Outcome != LoginLocal {
		t.Fatalf("after lockout: %+v", res)
	}
	// Success clears the counters.
	for i := 1; i < loginFreeFailures; i++ {
		if res := attempt(g, "192.0.2.77:1", "alice", "bad"); res.Lockout != "" {
			t.Fatalf("counter not reset, failure %d: %+v", i, res)
		}
	}
}

func TestLoginGuardBackoffDoublesAndIsCapped(t *testing.T) {
	g, clock := newTestGuard(map[string]string{"alice": "secret"})
	for i := 1; i < loginFreeFailures; i++ {
		attempt(g, "192.0.2.10:1", "alice", "bad")
	}
	want := []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 15 * time.Minute, 15 * time.Minute, 15 * time.Minute}
	for i, lock := range want {
		res := attempt(g, "192.0.2.10:1", "alice", "bad")
		if !strings.Contains(res.Lockout, fmt.Sprintf("source 192.0.2.10 locked out for %s ", lock)) && !strings.Contains(res.Lockout, fmt.Sprintf("source 192.0.2.10 locked out for %s,", lock)) {
			t.Fatalf("step %d: want %s, got %+v", i, lock, res)
		}
		if got := g.Blocked("192.0.2.10:9"); got != lock {
			t.Fatalf("step %d: blocked for %s, want %s", i, got, lock)
		}
		clock.Advance(lock)
	}
	// The record is forgotten once the failure window has passed.
	clock.Advance(loginFailureWindow + time.Second)
	if res := attempt(g, "192.0.2.10:1", "alice", "bad"); res.Lockout != "" {
		t.Fatalf("old failures still counted: %+v", res)
	}
}

func TestLoginGuardUserLockoutSparesEstablishedSource(t *testing.T) {
	g, _ := newTestGuard(map[string]string{"alice": "secret"})
	if res := attempt(g, "198.51.100.5:1", "alice", "secret"); res.Outcome != LoginLocal {
		t.Fatalf("login: %+v", res)
	}
	// Guesses from many other sources lock the user name.
	for i := 0; i < loginFreeFailures; i++ {
		attempt(g, fmt.Sprintf("203.0.113.%d:1", i+1), "alice", "guess")
	}
	if res := attempt(g, "203.0.113.200:1", "alice", "secret"); res.Outcome != LoginThrottled {
		t.Fatalf("user should be locked for new sources: %+v", res)
	}
	if res := attempt(g, "198.51.100.5:2", "alice", "secret"); res.Outcome != LoginLocal {
		t.Fatalf("established source locked out: %+v", res)
	}
	// The exemption does not let that source guess freely.
	for i := 0; i < loginFreeFailures; i++ {
		if res := attempt(g, "198.51.100.5:3", "alice", "guess"); res.Outcome != LoginRejected {
			t.Fatalf("guess %d from established source: %+v", i, res)
		}
	}
	if res := attempt(g, "198.51.100.5:4", "alice", "secret"); res.Outcome != LoginThrottled {
		t.Fatalf("established source should be locked after its own failures: %+v", res)
	}
}

func TestLoginGuardGroupsIPv6ByPrefix(t *testing.T) {
	g, _ := newTestGuard(map[string]string{"alice": "secret"})
	for i := 0; i < loginFreeFailures; i++ {
		attempt(g, fmt.Sprintf("[2001:db8:1:2::%x]:443", i+1), fmt.Sprintf("user%d", i), "bad")
	}
	if d := g.Blocked("[2001:db8:1:2:ffff::1]:5"); d == 0 {
		t.Fatal("address in the same /64 is not locked")
	}
	if d := g.Blocked("[2001:db8:1:3::1]:5"); d != 0 {
		t.Fatal("address in another /64 is locked")
	}
	if got, want := loginSourceKey("[::ffff:192.0.2.1]:80"), loginSourceKey("192.0.2.1:81"); got != want {
		t.Fatalf("IPv4-mapped address keyed as %q, want %q", got, want)
	}
}

func TestLoginGuardTablesAreBounded(t *testing.T) {
	g, clock := newTestGuard(map[string]string{"alice": "secret"})
	// One locked-out source that must survive the flood below.
	for i := 0; i < loginFreeFailures+5; i++ {
		attempt(g, "192.0.2.10:1", "victim", "bad")
		clock.Advance(time.Second)
	}
	clock.Advance(-10 * time.Second)
	for i := 0; i < loginMaxEntries; i++ {
		addr := fmt.Sprintf("10.%d.%d.%d:1", i>>16&0xff, i>>8&0xff, i&0xff)
		attempt(g, addr, fmt.Sprintf("name-%d", i), "bad")
	}
	g.mu.Lock()
	failures, verified, slots := len(g.failures), len(g.verified), len(g.slots)
	g.mu.Unlock()
	if failures > loginMaxEntries {
		t.Fatalf("failure table grew to %d entries", failures)
	}
	if slots != 0 {
		t.Fatalf("%d in-flight slots left behind", slots)
	}
	if g.Blocked("192.0.2.10:2") == 0 {
		t.Fatal("locked-out source was evicted by unrelated failures")
	}
	users := map[string]string{}
	for i := 0; i < 2*loginVerifiedMax; i++ {
		users[fmt.Sprintf("u%d", i)] = "pw"
	}
	g, _ = newTestGuard(users)
	for name := range users {
		if res := attempt(g, "192.0.2.1:1", name, "pw"); res.Outcome != LoginLocal {
			t.Fatalf("login %s: %+v", name, res)
		}
	}
	g.mu.Lock()
	verified = len(g.verified)
	g.mu.Unlock()
	if verified > loginVerifiedMax {
		t.Fatalf("verified table grew to %d entries", verified)
	}
}

func TestLoginGuardParallelGuessesCannotOutrunCounter(t *testing.T) {
	g, _ := newTestGuard(nil)
	var verified atomic.Int64
	external := func() bool {
		verified.Add(1)
		time.Sleep(time.Millisecond)
		return false
	}
	var wg sync.WaitGroup
	var throttled atomic.Int64
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			res := g.Password(context.Background(), fmt.Sprintf("192.0.2.%d:1", i+1), "alice", fmt.Sprintf("guess-%d", i), external)
			if res.Outcome == LoginThrottled {
				throttled.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if got := verified.Load(); got != loginFreeFailures {
		t.Fatalf("%d guesses were verified, want %d", got, loginFreeFailures)
	}
	if got := throttled.Load(); got != 64-loginFreeFailures {
		t.Fatalf("%d guesses were throttled, want %d", got, 64-loginFreeFailures)
	}
}

func TestLoginGuardExternalLogin(t *testing.T) {
	g, _ := newTestGuard(map[string]string{"local": "pw"})
	calls := 0
	accept := func() bool { calls++; return true }
	if res := g.Password(context.Background(), "192.0.2.1:1", "radius-user", "pw", accept); res.Outcome != LoginExternal {
		t.Fatalf("external login: %+v", res)
	}
	// External logins are verified on every request.
	if res := g.Password(context.Background(), "192.0.2.1:1", "radius-user", "pw", accept); res.Outcome != LoginExternal || calls != 2 {
		t.Fatalf("second external login: %+v calls=%d", res, calls)
	}
	// A matching local entry wins without asking the external service.
	if res := g.Password(context.Background(), "192.0.2.1:1", "local", "pw", accept); res.Outcome != LoginLocal || calls != 2 {
		t.Fatalf("local login: %+v calls=%d", res, calls)
	}
}

func TestLoginGuardCanceledRequestIsNotCounted(t *testing.T) {
	g, _ := newTestGuard(nil)
	started := make(chan struct{})
	release := make(chan struct{})
	go g.Password(context.Background(), "192.0.2.1:1", "alice", "x", func() bool {
		close(started)
		<-release
		return false
	})
	<-started
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if res := g.Password(ctx, "192.0.2.1:2", "alice", "y", func() bool { t.Error("verified after cancel"); return false }); res.Outcome != LoginRejected || res.Lockout != "" {
		t.Fatalf("canceled attempt: %+v", res)
	}
	close(release)
}

func TestWebUILoginThrottleOverHTTPS(t *testing.T) {
	eng := &fakeEngine{snap: testSnapshot("admin", true)}
	var logs bytes.Buffer
	srv := NewServer("127.0.0.1:0", "", "", map[string]string{"admin": bcryptHash(t, "pw")}, eng, log.New(&logs, "", 0))
	clock := newFakeClock()
	srv.guard.now = clock.Now
	client, ts := newTLSClient(t, srv)
	defer ts.Close()

	// Requests without credentials are the browser's first challenge and
	// are never counted.
	for i := 0; i < 3*loginFreeFailures; i++ {
		resp, err := client.Get(ts.URL + "/")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("WWW-Authenticate") == "" {
			t.Fatalf("unauthenticated request %d: status %d", i, resp.StatusCode)
		}
	}
	for i := 0; i < loginFreeFailures; i++ {
		resp := authReq(t, client, "GET", ts.URL+"/", "admin", "guess", nil, "")
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("failed login %d: status %d", i, resp.StatusCode)
		}
	}
	resp := authReq(t, client, "GET", ts.URL+"/", "admin", "pw", nil, "")
	body := readBodyString(t, resp)
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") != "30" || resp.Header.Get("WWW-Authenticate") != "" {
		t.Fatalf("locked-out login: status %d retry-after %q body %s", resp.StatusCode, resp.Header.Get("Retry-After"), body)
	}
	if strings.Contains(body, "fw-test") {
		t.Fatalf("locked-out response leaked page content: %s", body)
	}
	eng.mu.Lock()
	audit := strings.Join(eng.audit, "\n")
	eng.mu.Unlock()
	if !strings.Contains(audit, "admin:web-login:source 127.0.0.1 locked out for 30s") {
		t.Fatalf("lockout not audited: %q", audit)
	}
	if !strings.Contains(logs.String(), "Web UI login throttled: source 127.0.0.1 locked out for 30s") {
		t.Fatalf("lockout not logged: %q", logs.String())
	}
	clock.Advance(31 * time.Second)
	resp = authReq(t, client, "GET", ts.URL+"/", "admin", "pw", nil, "")
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login after lockout: status %d", resp.StatusCode)
	}
}
