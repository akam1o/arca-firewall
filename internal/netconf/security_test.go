package netconf

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

type logBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

type testServer struct {
	*Server
	eng *fakeEngine
	log *logBuffer
}

func startServer(t *testing.T, cfg Config, authorizedKeys string) *testServer {
	t.Helper()
	dir := t.TempDir()
	cfg.Addr = "127.0.0.1:0"
	cfg.HostKeyPath = filepath.Join(dir, "hostkey")
	if authorizedKeys != "" {
		cfg.AuthorizedKeysPath = filepath.Join(dir, "authorized_keys")
		if err := os.WriteFile(cfg.AuthorizedKeysPath, []byte(authorizedKeys), 0600); err != nil {
			t.Fatal(err)
		}
	}
	ts := &testServer{eng: newFakeEngine(testConfig()), log: &logBuffer{}}
	ts.Server = NewServer(cfg, ts.eng, log.New(ts.log, "", 0))
	if err := ts.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ts.Close() })
	return ts
}

func (ts *testServer) connections() int {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return len(ts.conns)
}

// waitLog waits for a server log line, which may be written after the client
// has already seen the connection end.
func (ts *testServer) waitLog(t *testing.T, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(ts.log.String(), want) {
		if time.Now().After(deadline) {
			t.Fatalf("server log lacks %q:\n%s", want, ts.log)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (ts *testServer) dial(user string, auth ...ssh.AuthMethod) (*ssh.Client, error) {
	return ssh.Dial("tcp", ts.Addr(), &ssh.ClientConfig{
		User:            user,
		Auth:            auth,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
}

func (ts *testServer) mustDial(t *testing.T, user string, auth ...ssh.AuthMethod) *ssh.Client {
	t.Helper()
	client, err := ts.dial(user, auth...)
	if err != nil {
		t.Fatalf("login as %q: %v\nserver log:\n%s", user, err, ts.log)
	}
	t.Cleanup(func() { client.Close() })
	return client
}

func (f *fakeEngine) authorizedCalls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.authorized...)
}

func (f *fakeEngine) auditRecords() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.audits...)
}

func (f *fakeEngine) lockHolder() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lockOwner
}

// newKey returns a client key and its authorized_keys entry without options.
func newKey(t *testing.T) (ssh.Signer, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return signer, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
}

type ncSession struct {
	in io.WriteCloser
	r  *bufio.Reader
	w  *bufio.Writer
}

const testHello = `<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><capabilities><capability>urn:ietf:params:netconf:base:1.1</capability></capabilities></hello>`

func startSubsystem(client *ssh.Client) (*ncSession, error) {
	sess, err := client.NewSession()
	if err != nil {
		return nil, err
	}
	in, err := sess.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := sess.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := sess.RequestSubsystem("netconf"); err != nil {
		sess.Close()
		return nil, err
	}
	return &ncSession{in: in, r: bufio.NewReader(out), w: bufio.NewWriter(in)}, nil
}

func openSession(t *testing.T, client *ssh.Client) *ncSession {
	t.Helper()
	n, err := startSubsystem(client)
	if err != nil {
		t.Fatal(err)
	}
	if hello, err := n.read(); err != nil || !strings.Contains(hello, "<hello") {
		t.Fatalf("server hello: %q, %v", hello, err)
	}
	if err := writeMessage(n.w, testHello); err != nil {
		t.Fatal(err)
	}
	return n
}

// read returns the next message, failing instead of hanging when the server
// neither answers nor closes the session.
func (n *ncSession) read() (string, error) {
	type result struct {
		msg string
		err error
	}
	done := make(chan result, 1)
	go func() {
		msg, err := readMessage(n.r)
		done <- result{msg, err}
	}()
	select {
	case res := <-done:
		return res.msg, res.err
	case <-time.After(10 * time.Second):
		return "", fmt.Errorf("no message and no end of session within 10s")
	}
}

func rpcMessageText(id, body string) string {
	return fmt.Sprintf(`<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="%s">%s</rpc>`, id, body)
}

func (n *ncSession) rpc(t *testing.T, id, body string) string {
	t.Helper()
	if err := writeMessage(n.w, rpcMessageText(id, body)); err != nil {
		t.Fatal(err)
	}
	reply, err := n.read()
	if err != nil {
		t.Fatalf("rpc %s: %v", id, err)
	}
	return reply
}

func (n *ncSession) expectClosed(t *testing.T) {
	t.Helper()
	if msg, err := n.read(); err == nil || strings.Contains(err.Error(), "within 10s") {
		t.Fatalf("session still open: %q, %v", msg, err)
	}
}

const (
	getRunning    = `<get-config><source><running/></source></get-config>`
	lockCandidate = `<lock><target><candidate/></target></lock>`
)

func TestUnknownKeyIsRejected(t *testing.T) {
	known, knownLine := newKey(t)
	unknown, _ := newKey(t)
	ts := startServer(t, Config{}, knownLine+"\n")

	if client, err := ts.dial(DefaultUser, ssh.PublicKeys(unknown)); err == nil {
		client.Close()
		t.Fatal("key that is not in the authorized keys file logged in")
	}
	if client, err := ts.dial(DefaultUser, ssh.PublicKeys(unknown, known)); err != nil {
		t.Fatalf("authorized key offered after an unknown one: %v", err)
	} else {
		client.Close()
	}
	if calls := ts.eng.authorizedCalls(); len(calls) != 0 {
		t.Fatalf("engine reached without a session: %v", calls)
	}
}

func TestKeyLogsInOnlyAsItsBoundUsers(t *testing.T) {
	alice, aliceLine := newKey(t)
	ops, opsLine := newKey(t)
	plain, plainLine := newKey(t)
	dave, daveLine := newKey(t)
	ts := startServer(t, Config{}, strings.Join([]string{
		"# controller keys",
		`principals="alice" ` + aliceLine + " alice@controller",
		`principals="bob,carol" ` + opsLine,
		plainLine + " legacy",
		`restrict,principals="dave" ` + daveLine,
		"",
	}, "\n"))
	keys := map[string]ssh.Signer{"alice": alice, "ops": ops, "plain": plain, "dave": dave}

	for _, tc := range []struct {
		key, user string
		ok        bool
	}{
		{"alice", "alice", true},
		{"alice", "bob", false},
		{"alice", "carol", false},
		{"alice", "dave", false},
		{"alice", DefaultUser, false},
		{"alice", "admin", false},
		{"alice", "Alice", false},
		{"ops", "bob", true},
		{"ops", "carol", true},
		{"ops", "alice", false},
		{"ops", "bob,carol", false},
		{"ops", DefaultUser, false},
		{"plain", DefaultUser, true},
		{"plain", "alice", false},
		{"plain", "admin", false},
		{"plain", "root", false},
		{"plain", "token:reader", false},
		{"plain", "", false},
		{"dave", "dave", true},
		{"dave", "alice", false},
	} {
		t.Run(tc.key+" as "+tc.user, func(t *testing.T) {
			before := len(ts.eng.authorizedCalls())
			client, err := ts.dial(tc.user, ssh.PublicKeys(keys[tc.key]))
			if !tc.ok {
				if err == nil {
					client.Close()
					t.Fatalf("key %s logged in as %q", tc.key, tc.user)
				}
				if calls := ts.eng.authorizedCalls(); len(calls) != before {
					t.Fatalf("rejected login reached the engine: %v", calls[before:])
				}
				return
			}
			if err != nil {
				t.Fatalf("login: %v\nserver log:\n%s", err, ts.log)
			}
			defer client.Close()
			n := openSession(t, client)
			if reply := n.rpc(t, "1", getRunning); !strings.Contains(reply, "<hostname>fw1</hostname>") {
				t.Fatalf("get-config: %s", reply)
			}
			calls := ts.eng.authorizedCalls()
			if len(calls) != before+1 || calls[before] != tc.user+":show" {
				t.Fatalf("request authorized as %v, want %s:show", calls[before:], tc.user)
			}
		})
	}

	for _, want := range []string{
		`is not bound to user "bob"`,
		`netconf login as "admin" from 127.0.0.1:`,
		`line 4 has no principals option; the key can log in only as "netconf"`,
	} {
		ts.waitLog(t, want)
	}
	if logged := ts.log.String(); strings.Contains(logged, "line 2 has no principals") || strings.Contains(logged, "line 5 has no principals") {
		t.Errorf("bound key reported as unbound:\n%s", logged)
	}
}

func TestKeyOptionsThatCannotBeEnforcedDisableTheKey(t *testing.T) {
	lines := []string{
		`from="192.0.2.1" %s`,
		`command="/bin/false" %s`,
		`cert-authority %s`,
		`expiry-time="20200101" %s`,
		`principals="token:reader" %s`,
		`principals="" %s`,
		`principals="alice,bad name" %s`,
		`principals="alice",environment="A=b" %s`,
	}
	var file strings.Builder
	signers := make([]ssh.Signer, len(lines))
	for i, format := range lines {
		signer, line := newKey(t)
		signers[i] = signer
		fmt.Fprintf(&file, format+"\n", line)
	}
	good, goodLine := newKey(t)
	fmt.Fprintf(&file, "principals=\"alice\" %s\n", goodLine)
	ts := startServer(t, Config{}, file.String())

	for i, signer := range signers {
		for _, user := range []string{DefaultUser, "alice", "token:reader", "bad name"} {
			if client, err := ts.dial(user, ssh.PublicKeys(signer)); err == nil {
				client.Close()
				t.Errorf("key on line %d (%s) logged in as %q", i+1, lines[i], user)
			}
		}
		if want := fmt.Sprintf("line %d ignored: ", i+1); !strings.Contains(ts.log.String(), want) {
			t.Errorf("start-up log lacks %q:\n%s", want, ts.log)
		}
	}
	ts.mustDial(t, "alice", ssh.PublicKeys(good))
}

func TestAuthorizedKeysAreReadAtLogin(t *testing.T) {
	signer, line := newKey(t)
	ts := startServer(t, Config{}, "# empty\n")
	if client, err := ts.dial("alice", ssh.PublicKeys(signer)); err == nil {
		client.Close()
		t.Fatal("logged in before the key was authorized")
	}
	if err := os.WriteFile(ts.cfg.AuthorizedKeysPath, []byte(`principals="alice" `+line+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	ts.mustDial(t, "alice", ssh.PublicKeys(signer)).Close()
	if err := os.WriteFile(ts.cfg.AuthorizedKeysPath, []byte(`principals="bob" `+line+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if client, err := ts.dial("alice", ssh.PublicKeys(signer)); err == nil {
		client.Close()
		t.Fatal("logged in as alice after the key was rebound to bob")
	}
}

func TestPasswordLogsInOnlyAsDefaultUser(t *testing.T) {
	ts := startServer(t, Config{Password: "s3cret-pass"}, "")
	for _, tc := range []struct{ user, pass string }{
		{"admin", "s3cret-pass"},
		{"token:admin", "s3cret-pass"},
		{"Netconf", "s3cret-pass"},
		{"", "s3cret-pass"},
	} {
		if client, err := ts.dial(tc.user, ssh.Password(tc.pass)); err == nil {
			client.Close()
			t.Errorf("password login as %q succeeded", tc.user)
		}
	}
	if calls := ts.eng.authorizedCalls(); len(calls) != 0 {
		t.Fatalf("rejected logins reached the engine: %v", calls)
	}
	n := openSession(t, ts.mustDial(t, DefaultUser, ssh.Password("s3cret-pass")))
	if reply := n.rpc(t, "1", getRunning); !strings.Contains(reply, "<hostname>fw1</hostname>") {
		t.Fatalf("get-config: %s", reply)
	}
	if calls := ts.eng.authorizedCalls(); !slices.Equal(calls, []string{"netconf:show"}) {
		t.Fatalf("request authorized as %v", calls)
	}
	ts.waitLog(t, `password login is only available to user "netconf"`)
}

func TestPasswordIsNotOfferedWithoutConfiguredPassword(t *testing.T) {
	_, line := newKey(t)
	ts := startServer(t, Config{}, line+"\n")
	asked := 0
	client, err := ts.dial(DefaultUser, ssh.PasswordCallback(func() (string, error) {
		asked++
		return "", nil
	}))
	if err == nil {
		client.Close()
		t.Fatal("empty password logged in")
	}
	if asked != 0 {
		t.Fatalf("server offered password authentication: asked %d times, %v", asked, err)
	}
}

func TestRepeatedWrongPasswordsLockOutTheSource(t *testing.T) {
	signer, line := newKey(t)
	ts := startServer(t, Config{Password: "s3cret-pass"}, line+"\n")
	for i := 0; i < 5; i++ {
		if client, err := ts.dial(DefaultUser, ssh.Password(fmt.Sprintf("guess-%d", i))); err == nil {
			client.Close()
			t.Fatal("wrong password logged in")
		}
		if i < 4 && len(ts.eng.auditRecords()) != 0 {
			t.Fatalf("locked out after %d failures: %v", i+1, ts.eng.auditRecords())
		}
	}
	if client, err := ts.dial(DefaultUser, ssh.Password("s3cret-pass")); err == nil {
		client.Close()
		t.Fatal("correct password accepted during the lockout")
	}
	audits := ts.eng.auditRecords()
	if len(audits) != 1 || !strings.HasPrefix(audits[0], "netconf:netconf-login:source 127.0.0.1 locked out for 30s") {
		t.Fatalf("audit records: %v", audits)
	}
	ts.waitLog(t, "password logins are locked out for")
	n := openSession(t, ts.mustDial(t, DefaultUser, ssh.PublicKeys(signer)))
	if reply := n.rpc(t, "1", getRunning); !strings.Contains(reply, "<hostname>fw1</hostname>") {
		t.Fatalf("key login during a password lockout: %s", reply)
	}
}

func TestTooManyAuthenticationAttemptsDisconnect(t *testing.T) {
	ts := startServer(t, Config{Password: "s3cret-pass"}, "")
	asked := 0
	client, err := ts.dial(DefaultUser, ssh.RetryableAuthMethod(ssh.PasswordCallback(func() (string, error) {
		asked++
		if asked > maxAuthTries {
			return "s3cret-pass", nil
		}
		return "wrong", nil
	}), 10))
	if err == nil {
		client.Close()
		t.Fatalf("logged in on attempt %d", asked)
	}
	if asked != maxAuthTries {
		t.Fatalf("server accepted %d authentication attempts on one connection, want %d: %v", asked, maxAuthTries, err)
	}
	if !strings.Contains(err.Error(), "too many authentication failures") {
		t.Fatalf("connection ended with %v", err)
	}
	waitFor(t, "connection release", func() bool { return ts.connections() == 0 })

	var signers []ssh.Signer
	for i := 0; i < 12; i++ {
		signer, _ := newKey(t)
		signers = append(signers, signer)
	}
	offered := 0
	client, err = ts.dial(DefaultUser, ssh.PublicKeysCallback(func() ([]ssh.Signer, error) {
		offered++
		return signers, nil
	}))
	if err == nil {
		client.Close()
		t.Fatal("unauthorized keys logged in")
	}
	if !strings.Contains(err.Error(), "too many authentication failures") {
		t.Fatalf("offering 12 unauthorized keys ended with %v", err)
	}
}

func TestSlowHandshakeTimesOut(t *testing.T) {
	signer, line := newKey(t)
	ts := startServer(t, Config{HandshakeTimeout: 300 * time.Millisecond}, line+"\n")

	for name, greeting := range map[string]string{
		"silent client":        "",
		"version then silence": "SSH-2.0-slow\r\n",
		"partial version":      "SSH-2.0-sl",
	} {
		t.Run(name, func(t *testing.T) {
			conn, err := net.Dial("tcp", ts.Addr())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			start := time.Now()
			if _, err := io.WriteString(conn, greeting); err != nil {
				t.Fatal(err)
			}
			_ = conn.SetReadDeadline(start.Add(5 * time.Second))
			if _, err := io.Copy(io.Discard, conn); err != nil {
				t.Fatalf("server kept the connection open: %v", err)
			}
			if elapsed := time.Since(start); elapsed < 250*time.Millisecond {
				t.Fatalf("connection closed after %s, before the handshake timeout", elapsed)
			}
			waitFor(t, "connection release", func() bool { return ts.connections() == 0 })
		})
	}
	if got := strings.Count(ts.log.String(), "SSH handshake not completed within 300ms"); got != 3 {
		t.Fatalf("handshake timeout logged %d times:\n%s", got, ts.log)
	}

	// The deadline covers the handshake only.
	n := openSession(t, ts.mustDial(t, DefaultUser, ssh.PublicKeys(signer)))
	time.Sleep(600 * time.Millisecond)
	if reply := n.rpc(t, "1", getRunning); !strings.Contains(reply, "<hostname>fw1</hostname>") {
		t.Fatalf("get-config after the handshake timeout: %s", reply)
	}
}

func TestOversizedMessagesEndTheSession(t *testing.T) {
	const limit = 64 << 10
	signer, line := newKey(t)
	small := startServer(t, Config{MaxMessageBytes: limit}, line+"\n")
	standard := startServer(t, Config{}, line+"\n")
	filler := strings.Repeat("<!-- padding padding padding padding padding padding padding -->\n", 2*limit/64)

	for _, tc := range []struct {
		name  string
		ts    *testServer
		limit int
		send  string
	}{
		{"chunk header of 2 GiB", standard, defaultMaxMessageBytes, "\n#2147483647\n<rpc"},
		{"chunk header of 4 GiB", standard, defaultMaxMessageBytes, "\n#4294967295\n<rpc"},
		{"chunk header one byte over the default", standard, defaultMaxMessageBytes, fmt.Sprintf("\n#%d\n<rpc", defaultMaxMessageBytes+1)},
		{"chunk header one byte over", small, limit, fmt.Sprintf("\n#%d\n<rpc", limit+1)},
		{"chunks adding up", small, limit, fmt.Sprintf("\n#%d\n%s\n#%d\n%s\n#2\n<r", limit/2, filler[:limit/2], limit/2, filler[:limit/2])},
		{"end-of-message framing", small, limit, filler},
		{"line without end", small, limit, strings.Repeat("a", limit+8192)},
		{"chunk header without end", small, limit, "\n#" + strings.Repeat("1", limit+8192)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := openSession(t, tc.ts.mustDial(t, DefaultUser, ssh.PublicKeys(signer)))
			if reply := n.rpc(t, "1", lockCandidate); !strings.Contains(reply, "<ok/>") {
				t.Fatalf("lock: %s", reply)
			}
			before := tc.ts.eng.authorizedCalls()
			go io.WriteString(n.in, tc.send)
			reply, err := n.read()
			if err != nil {
				t.Fatalf("no error reply: %v", err)
			}
			want := fmt.Sprintf("message exceeds the limit of %d bytes", tc.limit)
			if !strings.Contains(reply, "<error-tag>too-big</error-tag>") || !strings.Contains(reply, want) {
				t.Fatalf("reply: %s", reply)
			}
			n.expectClosed(t)
			waitFor(t, "lock release", func() bool { return tc.ts.eng.lockHolder() == "" })
			if after := tc.ts.eng.authorizedCalls(); len(after) != len(before) {
				t.Fatalf("oversized message reached the engine: %v", after[len(before):])
			}
			tc.ts.waitLog(t, want)
		})
	}

	t.Run("oversized client hello", func(t *testing.T) {
		n, err := startSubsystem(small.mustDial(t, DefaultUser, ssh.PublicKeys(signer)))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := n.read(); err != nil {
			t.Fatal(err)
		}
		go fmt.Fprintf(n.in, "\n#%d\n<hello", limit+1)
		if reply, err := n.read(); err != nil || !strings.Contains(reply, "too-big") {
			t.Fatalf("reply: %q, %v", reply, err)
		}
		n.expectClosed(t)
	})

	// Messages of exactly the limit are served in both framings.
	n := openSession(t, small.mustDial(t, DefaultUser, ssh.PublicKeys(signer)))
	exact := func(id string) string {
		msg := rpcMessageText(id, getRunning)
		return msg + strings.Repeat(" ", limit-len(msg))
	}
	if err := writeMessage(n.w, exact("chunked")); err != nil {
		t.Fatal(err)
	}
	if reply, err := n.read(); err != nil || !strings.Contains(reply, `message-id="chunked"`) || !strings.Contains(reply, "<hostname>fw1</hostname>") {
		t.Fatalf("chunked message at the limit: %q, %v", reply, err)
	}
	msg := exact("split")
	if _, err := fmt.Fprintf(n.in, "\n#%d\n%s\n#%d\n%s\n##\n", 100, msg[:100], len(msg)-100, msg[100:]); err != nil {
		t.Fatal(err)
	}
	if reply, err := n.read(); err != nil || !strings.Contains(reply, `message-id="split"`) {
		t.Fatalf("two chunks at the limit: %q, %v", reply, err)
	}
	if _, err := io.WriteString(n.in, exact("eom")+"]]>]]>\n"); err != nil {
		t.Fatal(err)
	}
	if reply, err := n.read(); err != nil || !strings.Contains(reply, `message-id="eom"`) {
		t.Fatalf("end-of-message framing at the limit: %q, %v", reply, err)
	}
}

func TestChunkHeaderDoesNotReserveDeclaredSize(t *testing.T) {
	allocated := func(input string) (uint64, error) {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		_, err := readMessage(bufio.NewReader(strings.NewReader(input)))
		runtime.ReadMemStats(&after)
		return after.TotalAlloc - before.TotalAlloc, err
	}
	for _, input := range []string{
		"\n#2147483647\n<rpc/>",
		"\n#4294967295\n<rpc/>",
		fmt.Sprintf("\n#%d\n<rpc/>", defaultMaxMessageBytes),
		fmt.Sprintf("\n#%d\n<rpc/>", defaultMaxMessageBytes-1),
		"\n#99999999999999999999\n<rpc/>",
		"\n#-5\n<rpc/>",
	} {
		bytes, err := allocated(input)
		if err == nil {
			t.Errorf("%q: message accepted", input[:16])
		}
		if bytes > 1<<20 {
			t.Errorf("%q: allocated %d bytes for a %d-byte input", input[:16], bytes, len(input))
		}
	}
}

func TestIdleConnectionIsClosed(t *testing.T) {
	signer, line := newKey(t)
	ts := startServer(t, Config{IdleTimeout: 500 * time.Millisecond}, line+"\n")

	client := ts.mustDial(t, DefaultUser, ssh.PublicKeys(signer))
	n := openSession(t, client)
	if reply := n.rpc(t, "lock", lockCandidate); !strings.Contains(reply, "<ok/>") {
		t.Fatalf("lock: %s", reply)
	}
	// Requests keep the connection alive for longer than the timeout.
	for i := 0; i < 6; i++ {
		time.Sleep(200 * time.Millisecond)
		if reply := n.rpc(t, fmt.Sprint(i), getRunning); !strings.Contains(reply, "<hostname>fw1</hostname>") {
			t.Fatalf("request %d: %s", i, reply)
		}
	}
	if holder := ts.eng.lockHolder(); holder == "" {
		t.Fatal("lock lost while the session was active")
	}
	// SSH keepalives are not requests.
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(100 * time.Millisecond):
				_, _, _ = client.SendRequest("keepalive@openssh.com", true, nil)
			}
		}
	}()
	start := time.Now()
	n.expectClosed(t)
	if elapsed := time.Since(start); elapsed < 400*time.Millisecond {
		t.Fatalf("session closed after %s of inactivity", elapsed)
	}
	waitFor(t, "lock release", func() bool { return ts.eng.lockHolder() == "" })
	waitFor(t, "connection release", func() bool { return ts.connections() == 0 })
	ts.waitLog(t, "closed after 500ms without a request")

	// A connection that never starts a session is closed as well.
	quiet := ts.mustDial(t, DefaultUser, ssh.PublicKeys(signer))
	done := make(chan error, 1)
	go func() { done <- quiet.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("authenticated connection without a session stayed open")
	}
}

func TestConnectionLimits(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  Config
		want string
	}{
		{"per source", Config{MaxConnections: 10, MaxConnectionsPerSource: 2}, "limit of 2 connections per source reached"},
		{"total", Config{MaxConnections: 2, MaxConnectionsPerSource: 10}, "limit of 2 connections reached"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			signer, line := newKey(t)
			ts := startServer(t, tc.cfg, line+"\n")
			held := ts.mustDial(t, DefaultUser, ssh.PublicKeys(signer))
			stalled, err := net.Dial("tcp", ts.Addr())
			if err != nil {
				t.Fatal(err)
			}
			defer stalled.Close()
			waitFor(t, "two tracked connections", func() bool { return ts.connections() == 2 })

			for i := 0; i < 3; i++ {
				extra, err := net.Dial("tcp", ts.Addr())
				if err != nil {
					t.Fatal(err)
				}
				_ = extra.SetReadDeadline(time.Now().Add(5 * time.Second))
				banner, err := io.ReadAll(extra)
				extra.Close()
				if err != nil || len(banner) != 0 {
					t.Fatalf("connection over the limit got %q, %v", banner, err)
				}
			}
			if client, err := ts.dial(DefaultUser, ssh.PublicKeys(signer)); err == nil {
				client.Close()
				t.Fatal("login over the connection limit succeeded")
			}
			if got := strings.Count(ts.log.String(), tc.want); got != 1 {
				t.Fatalf("refusal logged %d times:\n%s", got, ts.log)
			}
			if got := ts.connections(); got != 2 {
				t.Fatalf("%d connections tracked", got)
			}

			held.Close()
			waitFor(t, "connection release", func() bool { return ts.connections() == 1 })
			n := openSession(t, ts.mustDial(t, DefaultUser, ssh.PublicKeys(signer)))
			if reply := n.rpc(t, "1", getRunning); !strings.Contains(reply, "<hostname>fw1</hostname>") {
				t.Fatalf("get-config after a slot was freed: %s", reply)
			}
		})
	}
}

func TestSessionLimits(t *testing.T) {
	signer, line := newKey(t)
	ts := startServer(t, Config{MaxSessions: 1}, line+"\n")
	first := ts.mustDial(t, DefaultUser, ssh.PublicKeys(signer))
	second := ts.mustDial(t, DefaultUser, ssh.PublicKeys(signer))
	n := openSession(t, first)
	if reply := n.rpc(t, "1", lockCandidate); !strings.Contains(reply, "<ok/>") {
		t.Fatalf("lock: %s", reply)
	}
	if _, err := startSubsystem(second); err == nil {
		t.Fatal("second NETCONF session started over the limit")
	}
	if _, err := startSubsystem(first); err == nil {
		t.Fatal("second NETCONF session on the same connection started over the limit")
	}
	ts.waitLog(t, "limit of 1 sessions reached")
	if reply := n.rpc(t, "2", getRunning); !strings.Contains(reply, "<hostname>fw1</hostname>") {
		t.Fatalf("established session disturbed by the refusals: %s", reply)
	}
	if reply := n.rpc(t, "3", "<close-session/>"); !strings.Contains(reply, "<ok/>") {
		t.Fatalf("close-session: %s", reply)
	}
	waitFor(t, "lock release", func() bool { return ts.eng.lockHolder() == "" })
	waitFor(t, "session slot", func() bool {
		next, err := startSubsystem(second)
		if err != nil {
			return false
		}
		_, err = next.read()
		return err == nil
	})

	// One connection cannot hold more than a few session channels.
	hoarder := ts.mustDial(t, DefaultUser, ssh.PublicKeys(signer))
	for i := 0; i < maxChannelsPerConnection; i++ {
		if _, err := hoarder.NewSession(); err != nil {
			t.Fatalf("session channel %d: %v", i+1, err)
		}
	}
	if _, err := hoarder.NewSession(); err == nil {
		t.Fatalf("session channel %d opened", maxChannelsPerConnection+1)
	}
}

func TestCloseEndsOpenSessions(t *testing.T) {
	signer, line := newKey(t)
	ts := startServer(t, Config{}, line+"\n")
	n := openSession(t, ts.mustDial(t, DefaultUser, ssh.PublicKeys(signer)))
	if reply := n.rpc(t, "1", lockCandidate); !strings.Contains(reply, "<ok/>") {
		t.Fatalf("lock: %s", reply)
	}
	if err := ts.Close(); err != nil {
		t.Fatal(err)
	}
	n.expectClosed(t)
	waitFor(t, "lock release", func() bool { return ts.eng.lockHolder() == "" })
	if conn, err := net.DialTimeout("tcp", ts.Addr(), time.Second); err == nil {
		conn.Close()
		t.Fatal("listener still accepts connections")
	}
}
