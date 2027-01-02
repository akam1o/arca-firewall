package auth

import (
	"bytes"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
)

// tacacsTestPad builds the whole RFC 8907 pseudo-pad up front. It is written
// separately from tacacsObfuscate so that the test server does not share the
// client's implementation.
func tacacsTestPad(key string, session []byte, version, seq byte, n int) []byte {
	seed := append(append(append([]byte{}, session...), key...), version, seq)
	block := md5.Sum(seed)
	var pad []byte
	for len(pad) < n {
		pad = append(pad, block[:]...)
		block = md5.Sum(append(append([]byte{}, seed...), block[:]...))
	}
	return pad[:n]
}

func tacacsTestXOR(key string, session []byte, version, seq byte, body []byte) []byte {
	pad := tacacsTestPad(key, session, version, seq, len(body))
	out := make([]byte, len(body))
	for i := range body {
		out[i] = body[i] ^ pad[i]
	}
	return out
}

func tacacsTestReply(status byte, msg string) []byte {
	b := make([]byte, 6+len(msg))
	b[0] = status
	binary.BigEndian.PutUint16(b[2:4], uint16(len(msg)))
	copy(b[6:], msg)
	return b
}

// tacacsTestServer is an ASCII login server that checks every packet the
// client sends against the RFC 8907 layouts.
type tacacsTestServer struct {
	key   string
	users map[string]string
	// passMsg is the server_msg sent with a PASS reply.
	passMsg string
	// blindPass answers the START with PASS without decoding the request.
	blindPass bool
	// clearReply sends reply bodies without obfuscation.
	clearReply bool
	// tamper edits a complete reply packet before it is sent.
	tamper func(pkt []byte) []byte

	mu   sync.Mutex
	wire []byte
	errs []error
}

func (s *tacacsTestServer) fail(err error) error {
	s.mu.Lock()
	s.errs = append(s.errs, err)
	s.mu.Unlock()
	return err
}

func (s *tacacsTestServer) protocolErrors() []error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]error(nil), s.errs...)
}

func (s *tacacsTestServer) received() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.wire...)
}

func (s *tacacsTestServer) read(conn net.Conn, wantSeq byte, session []byte) ([]byte, []byte, error) {
	hdr := make([]byte, 12)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return nil, nil, err
	}
	if hdr[0] != 0xc0 || hdr[1] != 0x01 || hdr[2] != wantSeq || hdr[3] != 0 {
		return nil, nil, s.fail(fmt.Errorf("client header % x: want version c0, type 1, seq %d, flags 0", hdr, wantSeq))
	}
	if session != nil && !bytes.Equal(hdr[4:8], session) {
		return nil, nil, s.fail(errors.New("client changed the session id"))
	}
	n := binary.BigEndian.Uint32(hdr[8:12])
	if n > 4096 {
		return nil, nil, s.fail(fmt.Errorf("client body length %d", n))
	}
	raw := make([]byte, n)
	if _, err := io.ReadFull(conn, raw); err != nil {
		return nil, nil, err
	}
	s.mu.Lock()
	s.wire = append(s.wire, raw...)
	s.mu.Unlock()
	return hdr, tacacsTestXOR(s.key, hdr[4:8], hdr[0], hdr[2], raw), nil
}

func (s *tacacsTestServer) write(conn net.Conn, session []byte, seq byte, body []byte) {
	pkt := make([]byte, 12, 12+len(body))
	pkt[0] = 0xc0
	pkt[1] = 0x01
	pkt[2] = seq
	copy(pkt[4:8], session)
	binary.BigEndian.PutUint32(pkt[8:12], uint32(len(body)))
	if s.clearReply {
		pkt = append(pkt, body...)
	} else {
		pkt = append(pkt, tacacsTestXOR(s.key, session, 0xc0, seq, body)...)
	}
	if s.tamper != nil {
		pkt = s.tamper(pkt)
	}
	_, _ = conn.Write(pkt)
}

func (s *tacacsTestServer) serve(conn net.Conn) {
	defer conn.Close()
	hdr, start, err := s.read(conn, 1, nil)
	if err != nil {
		return
	}
	session := hdr[4:8]
	if s.blindPass {
		s.write(conn, session, 2, tacacsTestReply(0x01, s.passMsg))
		return
	}
	if len(start) < 8 || 8+int(start[4])+int(start[5])+int(start[6])+int(start[7]) != len(start) {
		s.fail(fmt.Errorf("START field lengths do not add up to the body length %d", len(start)))
		return
	}
	if start[0] != 0x01 || start[2] != 0x01 || start[3] != 0x01 {
		s.fail(fmt.Errorf("START action/type/service = %d/%d/%d, want login/ascii/login", start[0], start[2], start[3]))
		return
	}
	user := string(start[8 : 8+int(start[4])])
	s.write(conn, session, 2, tacacsTestReply(0x05, "Password: "))
	_, cont, err := s.read(conn, 3, session)
	if err != nil {
		return
	}
	if len(cont) < 5 {
		s.fail(errors.New("short CONTINUE"))
		return
	}
	msgLen := int(binary.BigEndian.Uint16(cont[0:2]))
	dataLen := int(binary.BigEndian.Uint16(cont[2:4]))
	if 5+msgLen+dataLen != len(cont) || cont[4] != 0 {
		s.fail(fmt.Errorf("CONTINUE field lengths do not add up to the body length %d", len(cont)))
		return
	}
	pass := string(cont[5 : 5+msgLen])
	if want, ok := s.users[user]; ok && want == pass {
		s.write(conn, session, 4, tacacsTestReply(0x01, s.passMsg))
		return
	}
	s.write(conn, session, 4, tacacsTestReply(0x02, "denied for "+user))
}

func startTACACSTestServer(t *testing.T, s *tacacsTestServer) config.AuthServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(conn)
		}
	}()
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	return config.AuthServer{Host: host, Port: mustAtoi(t, port), Secret: "tacsecret", Timeout: 2}
}

// The expected values were computed outside this package with
// MD5(session_id || key || version || seq_no [|| previous block]) for
// session_id 0x0a1b2c3d, key "tacacs-known-answer-key", version 0xc0 and
// seq_no 1: e545291aa2e0dc97528e0c61b8745a28, 2acef90d46ae1a2d432a4f581779015d
// and f52f0edca349d250c33c421516a4e5a3.
func TestTACACSObfuscationKnownAnswer(t *testing.T) {
	body := make([]byte, 40)
	for i := range body {
		body[i] = byte(i)
	}
	const want = "e5442b19a6e5da905a87066ab4795427" + "3adfeb1e52bb0c3a5b3355430b641f42" + "d50e2cff876cf477"
	got := tacacsObfuscate([]byte("tacacs-known-answer-key"), 0xc0, 1, 0x0a1b2c3d, body)
	if hex.EncodeToString(got) != want {
		t.Fatalf("obfuscated body = %x, want %s", got, want)
	}
	if back := tacacsObfuscate([]byte("tacacs-known-answer-key"), 0xc0, 1, 0x0a1b2c3d, got); !bytes.Equal(back, body) {
		t.Fatalf("de-obfuscation did not restore the body: %x", back)
	}
	if other := tacacsObfuscate([]byte("tacacs-known-answer-key"), 0xc0, 3, 0x0a1b2c3d, body); bytes.Equal(other[:16], got[:16]) {
		t.Fatal("pad does not depend on the sequence number")
	}
	if other := tacacsObfuscate([]byte("tacacs-known-answer-key"), 0xc0, 1, 0x0a1b2c3e, body); bytes.Equal(other[:16], got[:16]) {
		t.Fatal("pad does not depend on the session id")
	}
}

func tacacsTestService(t *testing.T, s *tacacsTestServer) *Service {
	t.Helper()
	srv := startTACACSTestServer(t, s)
	cfg := testConfig()
	cfg.Auth = &config.AuthConfig{TACACS: &config.TacacsAuth{
		Servers:    []config.AuthServer{srv},
		UserRoles:  map[string]string{"bob": "operator"},
		GroupRoles: map[string]string{"netadmins": "admin"},
	}}
	return NewService(func() config.Config { return cfg })
}

func TestTACACSLoginPassAndFail(t *testing.T) {
	s := &tacacsTestServer{key: "tacsecret", users: map[string]string{"bob": "tacpass", "erin": "erinpass"}, passMsg: "netadmins"}
	svc := tacacsTestService(t, s)
	id, err := svc.AuthenticateBasic("bob", "tacpass")
	if err != nil {
		t.Fatalf("tacacs auth: %v", err)
	}
	if id.User != "bob" || id.Role != "operator" || id.Provider != "tacacs" {
		t.Fatalf("unexpected tacacs identity: %+v", id)
	}
	id, err = svc.AuthenticateBasic("erin", "erinpass")
	if err != nil {
		t.Fatalf("tacacs auth: %v", err)
	}
	if id.Role != "admin" || len(id.Groups) != 1 || id.Groups[0] != "netadmins" {
		t.Fatalf("group from the PASS reply was not mapped: %+v", id)
	}
	_, err = svc.AuthenticateBasic("bob", "wrong-password")
	if err == nil {
		t.Fatal("tacacs accepted a wrong password")
	}
	if !strings.Contains(err.Error(), "tacacs: authentication failed") {
		t.Fatalf("FAIL reply was not reported as an authentication failure: %v", err)
	}
	if strings.Contains(err.Error(), "wrong-password") || strings.Contains(err.Error(), "tacsecret") {
		t.Fatalf("error leaks a credential: %v", err)
	}
	if _, err := svc.AuthenticateBasic("mallory", "tacpass"); err == nil {
		t.Fatal("tacacs accepted an unknown user")
	}
	if errs := s.protocolErrors(); len(errs) != 0 {
		t.Fatalf("client sent packets the server could not accept: %v", errs)
	}
	wire := s.received()
	for _, clear := range []string{"bob", "tacpass", "erinpass", "wrong-password", "arca-fw"} {
		if bytes.Contains(wire, []byte(clear)) {
			t.Fatalf("%q was sent in cleartext", clear)
		}
	}
}

func TestTACACSRejectsUntrustedReplies(t *testing.T) {
	users := map[string]string{"bob": "tacpass"}
	cases := []struct {
		name    string
		server  *tacacsTestServer
		wantErr string
	}{
		{
			name:    "server uses a different secret",
			server:  &tacacsTestServer{key: "another-secret", users: users},
			wantErr: "tacacs:",
		},
		{
			name:    "pass obfuscated with a different secret",
			server:  &tacacsTestServer{key: "another-secret", blindPass: true},
			wantErr: "shared secret mismatch",
		},
		{
			name:    "cleartext pass without the unencrypted flag",
			server:  &tacacsTestServer{key: "tacsecret", blindPass: true, clearReply: true},
			wantErr: "shared secret mismatch",
		},
		{
			name: "cleartext pass with the unencrypted flag",
			server: &tacacsTestServer{key: "tacsecret", blindPass: true, clearReply: true, tamper: func(pkt []byte) []byte {
				pkt[3] |= 0x01
				return pkt
			}},
			wantErr: "unobfuscated reply",
		},
		{
			name: "bad session id",
			server: &tacacsTestServer{key: "tacsecret", users: users, tamper: func(pkt []byte) []byte {
				pkt[7] ^= 0x01
				return pkt
			}},
			wantErr: "session id mismatch",
		},
		{
			name: "oversized length",
			server: &tacacsTestServer{key: "tacsecret", users: users, tamper: func(pkt []byte) []byte {
				binary.BigEndian.PutUint32(pkt[8:12], 1<<16+1)
				return pkt
			}},
			wantErr: "invalid body length 65537",
		},
		{
			name: "maximum length field",
			server: &tacacsTestServer{key: "tacsecret", users: users, tamper: func(pkt []byte) []byte {
				binary.BigEndian.PutUint32(pkt[8:12], 0xffffffff)
				return pkt
			}},
			wantErr: "invalid body length 4294967295",
		},
		{
			name: "length shorter than a reply",
			server: &tacacsTestServer{key: "tacsecret", users: users, tamper: func(pkt []byte) []byte {
				binary.BigEndian.PutUint32(pkt[8:12], 5)
				return pkt[:17]
			}},
			wantErr: "invalid body length 5",
		},
		{
			name: "field lengths exceed the body",
			server: &tacacsTestServer{key: "tacsecret", blindPass: true, passMsg: "netadmins", tamper: func(pkt []byte) []byte {
				binary.BigEndian.PutUint32(pkt[8:12], uint32(len(pkt)-12-1))
				return pkt[:len(pkt)-1]
			}},
			wantErr: "field lengths do not match",
		},
		{
			name: "wrong sequence number",
			server: &tacacsTestServer{key: "tacsecret", users: users, tamper: func(pkt []byte) []byte {
				pkt[2]++
				return pkt
			}},
			wantErr: "unexpected sequence number",
		},
		{
			name: "wrong version",
			server: &tacacsTestServer{key: "tacsecret", users: users, tamper: func(pkt []byte) []byte {
				pkt[0] = 0xc1
				return pkt
			}},
			wantErr: "unexpected version",
		},
		{
			name: "wrong packet type",
			server: &tacacsTestServer{key: "tacsecret", users: users, tamper: func(pkt []byte) []byte {
				pkt[1] = 0x02
				return pkt
			}},
			wantErr: "unexpected packet type",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc := tacacsTestService(t, tc.server)
			id, err := svc.AuthenticateBasic("bob", "tacpass")
			if err == nil {
				t.Fatalf("authentication succeeded: %+v", id)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want it to contain %q", err, tc.wantErr)
			}
			if strings.Contains(err.Error(), "tacsecret") || strings.Contains(err.Error(), "tacpass") {
				t.Fatalf("error leaks a credential: %v", err)
			}
		})
	}
}

func TestTACACSRefusesServerWithoutSecret(t *testing.T) {
	s := &tacacsTestServer{key: "", users: map[string]string{"bob": "tacpass"}}
	srv := startTACACSTestServer(t, s)
	srv.Secret = ""
	if _, err := tacacsAuthenticate(srv, "bob", "tacpass"); err == nil || !strings.Contains(err.Error(), "no shared secret") {
		t.Fatalf("login without a shared secret was not refused: %v", err)
	}
	if len(s.received()) != 0 {
		t.Fatal("client sent a packet without a shared secret")
	}
}
