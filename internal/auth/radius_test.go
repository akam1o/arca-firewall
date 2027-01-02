package auth

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"

	"github.com/akam1o/arca-firewall/internal/config"
)

// radiusTestServer answers Access-Requests and checks the request's
// Message-Authenticator. It builds and signs packets in place rather than
// through the client's helpers.
type radiusTestServer struct {
	secret string
	users  map[string]string
	// replies turns the genuine reply into the datagrams actually sent.
	replies func(s *radiusTestServer, req, genuine []byte) [][]byte

	mu   sync.Mutex
	errs []error
}

func (s *radiusTestServer) fail(err error) {
	s.mu.Lock()
	s.errs = append(s.errs, err)
	s.mu.Unlock()
}

func (s *radiusTestServer) protocolErrors() []error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]error(nil), s.errs...)
}

func radiusTestAttrs(pkt []byte) (map[byte][]byte, map[byte]int, error) {
	vals := map[byte][]byte{}
	offs := map[byte]int{}
	for pos := 20; pos < len(pkt); {
		if pos+2 > len(pkt) || int(pkt[pos+1]) < 2 || pos+int(pkt[pos+1]) > len(pkt) {
			return nil, nil, errors.New("malformed attribute")
		}
		vals[pkt[pos]] = pkt[pos+2 : pos+int(pkt[pos+1])]
		offs[pkt[pos]] = pos + 2
		pos += int(pkt[pos+1])
	}
	return vals, offs, nil
}

// radiusTestSign fills in Message-Authenticator (when the packet carries one)
// and then the Response Authenticator of a reply to req.
func (s *radiusTestServer) radiusTestSign(req, resp []byte, withMessageAuthenticator bool) {
	copy(resp[4:20], req[4:20])
	if withMessageAuthenticator {
		_, offs, _ := radiusTestAttrs(resp)
		off := offs[80]
		copy(resp[off:off+16], make([]byte, 16))
		mac := hmac.New(md5.New, []byte(s.secret))
		mac.Write(resp)
		copy(resp[off:off+16], mac.Sum(nil))
	}
	sum := md5.Sum(append(append([]byte{}, resp...), s.secret...))
	copy(resp[4:20], sum[:])
}

func (s *radiusTestServer) build(req []byte, code byte, withMessageAuthenticator bool, attrs ...[]byte) []byte {
	resp := make([]byte, 20)
	resp[0] = code
	resp[1] = req[1]
	if withMessageAuthenticator {
		resp = append(resp, 80, 18)
		resp = append(resp, make([]byte, 16)...)
	}
	for _, a := range attrs {
		resp = append(resp, a...)
	}
	binary.BigEndian.PutUint16(resp[2:4], uint16(len(resp)))
	s.radiusTestSign(req, resp, withMessageAuthenticator)
	return resp
}

func (s *radiusTestServer) handle(req []byte) [][]byte {
	if len(req) < 20 || req[0] != 1 || int(binary.BigEndian.Uint16(req[2:4])) != len(req) {
		s.fail(fmt.Errorf("not a well-formed Access-Request: % x", req))
		return nil
	}
	vals, offs, err := radiusTestAttrs(req)
	if err != nil {
		s.fail(err)
		return nil
	}
	ma, ok := vals[80]
	if !ok || len(ma) != 16 {
		s.fail(errors.New("Access-Request has no Message-Authenticator"))
		return nil
	}
	if req[20] != 80 {
		s.fail(errors.New("Message-Authenticator is not the first attribute"))
	}
	zeroed := append([]byte(nil), req...)
	copy(zeroed[offs[80]:offs[80]+16], make([]byte, 16))
	mac := hmac.New(md5.New, []byte(s.secret))
	mac.Write(zeroed)
	if !hmac.Equal(mac.Sum(nil), ma) {
		s.fail(errors.New("Access-Request Message-Authenticator does not verify"))
		return nil
	}
	enc := vals[2]
	if len(enc) == 0 || len(enc)%16 != 0 {
		s.fail(errors.New("User-Password is not a multiple of 16 octets"))
		return nil
	}
	dec := make([]byte, len(enc))
	prev := req[4:20]
	for i := 0; i < len(enc); i += 16 {
		b := md5.Sum(append(append([]byte{}, s.secret...), prev...))
		for j := 0; j < 16; j++ {
			dec[i+j] = enc[i+j] ^ b[j]
		}
		prev = enc[i : i+16]
	}
	user := string(vals[1])
	var genuine []byte
	if want, ok := s.users[user]; ok && want == strings.TrimRight(string(dec), "\x00") {
		genuine = s.build(req, 2, true, append([]byte{11, byte(2 + len("netops"))}, "netops"...))
	} else {
		genuine = s.build(req, 3, true)
	}
	if s.replies != nil {
		return s.replies(s, req, genuine)
	}
	return [][]byte{genuine}
}

func radiusTestService(t *testing.T, s *radiusTestServer) *Service {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			for _, pkt := range s.handle(append([]byte(nil), buf[:n]...)) {
				_, _ = conn.WriteToUDP(pkt, addr)
			}
		}
	}()
	cfg := testConfig()
	cfg.Auth = &config.AuthConfig{RADIUS: &config.RadiusAuth{
		Servers:    []config.AuthServer{{Host: "127.0.0.1", Port: conn.LocalAddr().(*net.UDPAddr).Port, Secret: "radsecret", Timeout: 1}},
		GroupRoles: map[string]string{"netops": "operator"},
	}}
	return NewService(func() config.Config { return cfg })
}

func TestRADIUSAcceptAndReject(t *testing.T) {
	s := &radiusTestServer{secret: "radsecret", users: map[string]string{"alice": "secretpass", "erin": "a-password-longer-than-16"}}
	svc := radiusTestService(t, s)
	id, err := svc.AuthenticateBasic("alice", "secretpass")
	if err != nil {
		t.Fatalf("radius auth: %v", err)
	}
	if id.User != "alice" || id.Role != "operator" || id.Provider != "radius" || len(id.Groups) != 1 || id.Groups[0] != "netops" {
		t.Fatalf("unexpected radius identity: %+v", id)
	}
	_, err = svc.AuthenticateBasic("alice", "wrong-password")
	if err == nil {
		t.Fatal("radius accepted a wrong password")
	}
	if !strings.Contains(err.Error(), "radius: access rejected") {
		t.Fatalf("Access-Reject was not reported as a rejection: %v", err)
	}
	if strings.Contains(err.Error(), "wrong-password") || strings.Contains(err.Error(), "radsecret") {
		t.Fatalf("error leaks a credential: %v", err)
	}
	if _, err := svc.AuthenticateBasic("mallory", "secretpass"); err == nil {
		t.Fatal("radius accepted an unknown user")
	}
	// A 17..32 octet password uses the second cipher block.
	if _, err := svc.AuthenticateBasic("erin", "a-password-longer-than-16"); err != nil {
		t.Fatalf("radius auth with a two-block password: %v", err)
	}
	if errs := s.protocolErrors(); len(errs) != 0 {
		t.Fatalf("client sent requests the server could not accept: %v", errs)
	}
}

func TestRADIUSRejectsUnauthenticatedReplies(t *testing.T) {
	accept := func(s *radiusTestServer, req []byte, messageAuthenticator bool) []byte {
		return s.build(req, 2, messageAuthenticator, append([]byte{11, byte(2 + len("netops"))}, "netops"...))
	}
	cases := []struct {
		name    string
		secret  string
		replies func(s *radiusTestServer, req, genuine []byte) [][]byte
		wantErr string
	}{
		{
			name:   "accept without Message-Authenticator",
			secret: "radsecret",
			replies: func(s *radiusTestServer, req, genuine []byte) [][]byte {
				return [][]byte{accept(s, req, false)}
			},
			wantErr: "response has no Message-Authenticator",
		},
		{
			name:   "accept with wrong Message-Authenticator",
			secret: "radsecret",
			replies: func(s *radiusTestServer, req, genuine []byte) [][]byte {
				resp := accept(s, req, true)
				resp[22] ^= 0x01
				s.radiusTestSign(req, resp, false)
				return [][]byte{resp}
			},
			wantErr: "invalid Message-Authenticator",
		},
		{
			name:   "accept with wrong response authenticator",
			secret: "radsecret",
			replies: func(s *radiusTestServer, req, genuine []byte) [][]byte {
				resp := accept(s, req, true)
				resp[4] ^= 0x01
				return [][]byte{resp}
			},
			wantErr: "invalid response authenticator",
		},
		{
			name:   "accept for another request id",
			secret: "radsecret",
			replies: func(s *radiusTestServer, req, genuine []byte) [][]byte {
				other := append([]byte(nil), req...)
				other[1]++
				return [][]byte{accept(s, other, true)}
			},
			wantErr: "response id mismatch",
		},
		{
			name:   "accept truncated below its length field",
			secret: "radsecret",
			replies: func(s *radiusTestServer, req, genuine []byte) [][]byte {
				resp := accept(s, req, true)
				return [][]byte{resp[:len(resp)-3]}
			},
			wantErr: "invalid length",
		},
		{
			name:   "forged accept ahead of the genuine reject",
			secret: "radsecret",
			replies: func(s *radiusTestServer, req, genuine []byte) [][]byte {
				return [][]byte{accept(s, req, false), genuine}
			},
			wantErr: "radius: access rejected",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := &radiusTestServer{secret: tc.secret, users: map[string]string{"alice": "secretpass"}, replies: tc.replies}
			svc := radiusTestService(t, s)
			id, err := svc.AuthenticateBasic("alice", "not-the-password")
			if err == nil {
				t.Fatalf("authentication succeeded: %+v", id)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want it to contain %q", err, tc.wantErr)
			}
			if strings.Contains(err.Error(), "radsecret") || strings.Contains(err.Error(), "not-the-password") {
				t.Fatalf("error leaks a credential: %v", err)
			}
			if errs := s.protocolErrors(); len(errs) != 0 {
				t.Fatalf("client sent requests the server could not accept: %v", errs)
			}
		})
	}
}

func TestRADIUSIgnoresForgedReplyBeforeGenuineAccept(t *testing.T) {
	s := &radiusTestServer{secret: "radsecret", users: map[string]string{"alice": "secretpass"}}
	s.replies = func(s *radiusTestServer, req, genuine []byte) [][]byte {
		return [][]byte{s.build(req, 3, false), genuine}
	}
	svc := radiusTestService(t, s)
	id, err := svc.AuthenticateBasic("alice", "secretpass")
	if err != nil {
		t.Fatalf("an unauthenticated reject pre-empted the genuine accept: %v", err)
	}
	if id.Role != "operator" {
		t.Fatalf("unexpected radius identity: %+v", id)
	}
}

func TestRADIUSRejectsRepliesSignedWithAnotherSecret(t *testing.T) {
	s := &radiusTestServer{secret: "radsecret", users: map[string]string{"alice": "secretpass"}}
	s.replies = func(s *radiusTestServer, req, genuine []byte) [][]byte {
		other := &radiusTestServer{secret: "another-secret"}
		return [][]byte{other.build(req, 2, true)}
	}
	svc := radiusTestService(t, s)
	if id, err := svc.AuthenticateBasic("alice", "secretpass"); err == nil {
		t.Fatalf("reply signed with another secret was accepted: %+v", id)
	}
}

// The request below was assembled by hand for secret "radsecret", identifier
// 0x2a, request authenticator 00..0f, user "alice" and password "secretpass";
// the expected User-Password and Message-Authenticator octets were computed
// outside this package with MD5 and HMAC-MD5 as defined in RFC 2865 section
// 5.2 and RFC 3579 section 3.2.
func TestRADIUSRequestKnownAnswer(t *testing.T) {
	requestAuth, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	got := radiusBuildRequest([]byte("radsecret"), requestAuth, 0x2a, "alice", "secretpass")
	want, err := hex.DecodeString(radiusKnownAnswerRequest)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("Access-Request =\n%x\nwant\n%x", got, want)
	}
}

const radiusKnownAnswerRequest = "012a004e" + "000102030405060708090a0b0c0d0e0f" +
	"5012" + "95eb08ef0083a704d6b9fa662b845c38" +
	"0107" + "616c696365" +
	"0212" + "75a09a390fd9754683f5bed3ea6cc087" +
	"200f" + "617263612d6669726577616c6c"
