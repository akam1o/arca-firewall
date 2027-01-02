package snmp

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"hash"
	"net"
	"testing"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
)

const testEngineID = "80001f8880a1b2c3d4e5f6"

// testManager is the manager side of USM. Its localized keys are constants
// computed outside this package from the passwords "authpass123" and
// "privpass123" and testEngineID (RFC 3414 A.2 password-to-key followed by
// Kul = H(Ku || engineID || Ku)), and it computes the authentication tag and
// the AES-CFB transform directly with the standard library, so it does not
// share the agent's key derivation, tag length or digest code.
type testManager struct {
	user    string
	newHash func() hash.Hash
	tagLen  int
	authKey []byte
	privKey []byte
	// priv makes synchronise use authPriv, as the user's level requires.
	priv bool
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func shaManager(t *testing.T, user string) *testManager {
	return &testManager{
		user: user, newHash: sha1.New, tagLen: 12,
		authKey: mustHex(t, "655cbbcd91f27556547e62b7df833a7a9950abad"),
		privKey: mustHex(t, "fa16ff0233f6de442cf719a253b3a684c85ca052")[:16],
	}
}

func sha256Manager(t *testing.T, user string) *testManager {
	return &testManager{
		user: user, newHash: sha256.New, tagLen: 24,
		authKey: mustHex(t, "4d27848204a531c48c784265a0174243a82e0839889851a501534d9afbf102c8"),
		privKey: mustHex(t, "e0855dcfc0a9534821e60bf8f2904f188013115e13ee7c42eb77c293c9ee7715")[:16],
	}
}

func (m *testManager) iv(boots, engineTime uint32, salt []byte) []byte {
	iv := make([]byte, 16)
	binary.BigEndian.PutUint32(iv[0:4], boots)
	binary.BigEndian.PutUint32(iv[4:8], engineTime)
	copy(iv[8:], salt)
	return iv
}

// tag returns the authentication tag of msg, whose authentication parameters
// occupy msg[start:end].
func (m *testManager) tag(msg []byte, start, end int) []byte {
	zeroed := append([]byte(nil), msg...)
	copy(zeroed[start:end], make([]byte, end-start))
	mac := hmac.New(m.newHash, m.authKey)
	mac.Write(zeroed)
	return mac.Sum(nil)[:m.tagLen]
}

type testRequest struct {
	engineID   []byte
	boots      uint32
	engineTime uint32
	msgID      int64
	pduTag     byte
	oids       []string
	auth, priv bool
	// tamper edits the authentication parameters after they are computed.
	tamper func(tag []byte) []byte
}

func authParamBounds(t *testing.T, raw []byte) (int, int) {
	t.Helper()
	root, err := parseTLV(raw, 0)
	if err != nil {
		t.Fatal(err)
	}
	ch, err := parseChildren(raw, root)
	if err != nil || len(ch) < 4 {
		t.Fatalf("malformed message: %v", err)
	}
	secO := ch[2]
	secB := raw[secO.contentStart:secO.contentEnd]
	secR, err := parseTLV(secB, 0)
	if err != nil {
		t.Fatal(err)
	}
	secC, err := parseChildren(secB, secR)
	if err != nil || len(secC) < 6 {
		t.Fatalf("malformed security parameters: %v", err)
	}
	return secO.contentStart + secC[4].contentStart, secO.contentStart + secC[4].contentEnd
}

func (m *testManager) request(t *testing.T, r testRequest) []byte {
	t.Helper()
	var vbList []byte
	for _, oid := range r.oids {
		oidEnc, err := encodeOID(oid)
		if err != nil {
			t.Fatal(err)
		}
		vbList = append(vbList, encodeTLV(tagSequence, append(oidEnc, encodeTLV(tagNull, nil)...))...)
	}
	var pduBody []byte
	pduBody = append(pduBody, encodeInt(r.msgID)...)
	pduBody = append(pduBody, encodeInt(0)...)
	pduBody = append(pduBody, encodeInt(0)...)
	pduBody = append(pduBody, encodeTLV(tagSequence, vbList)...)
	scopedBody := append(encodeTLV(tagOctetString, r.engineID), encodeTLV(tagOctetString, nil)...)
	scopedBody = append(scopedBody, encodeTLV(r.pduTag, pduBody)...)
	scoped := encodeTLV(tagSequence, scopedBody)
	var flags byte
	if r.auth {
		flags |= 0x01
	}
	if r.priv {
		flags |= 0x02
	}
	msgData := scoped
	var privParams []byte
	if r.priv {
		privParams = []byte{0, 0, 0, 0, 0, 0, 0, byte(r.msgID)}
		block, err := aes.NewCipher(m.privKey)
		if err != nil {
			t.Fatal(err)
		}
		enc := make([]byte, len(scoped))
		cipher.NewCFBEncrypter(block, m.iv(r.boots, r.engineTime, privParams)).XORKeyStream(enc, scoped)
		msgData = encodeTLV(tagOctetString, enc)
	}
	build := func(authParams []byte) []byte {
		var secBody []byte
		secBody = append(secBody, encodeTLV(tagOctetString, r.engineID)...)
		secBody = append(secBody, encodeInt(int64(r.boots))...)
		secBody = append(secBody, encodeInt(int64(r.engineTime))...)
		secBody = append(secBody, encodeTLV(tagOctetString, []byte(m.user))...)
		secBody = append(secBody, encodeTLV(tagOctetString, authParams)...)
		secBody = append(secBody, encodeTLV(tagOctetString, privParams)...)
		var globalBody []byte
		globalBody = append(globalBody, encodeInt(r.msgID)...)
		globalBody = append(globalBody, encodeInt(65507)...)
		globalBody = append(globalBody, encodeTLV(tagOctetString, []byte{flags})...)
		globalBody = append(globalBody, encodeInt(3)...)
		msgBody := append(encodeInt(3), encodeTLV(tagSequence, globalBody)...)
		msgBody = append(msgBody, encodeTLV(tagOctetString, encodeTLV(tagSequence, secBody))...)
		msgBody = append(msgBody, msgData...)
		return encodeTLV(tagSequence, msgBody)
	}
	if !r.auth {
		return build(nil)
	}
	raw := build(make([]byte, m.tagLen))
	start, end := authParamBounds(t, raw)
	tag := m.tag(raw, start, end)
	if r.tamper != nil {
		return build(r.tamper(tag))
	}
	copy(raw[start:end], tag)
	return raw
}

type testReply struct {
	flags      byte
	engineID   []byte
	boots      uint32
	engineTime uint32
	user       string
	authParams []byte
	pduTag     byte
	errStatus  int64
	errIndex   int64
	vars       map[string]Value
	order      []string
}

// parse decodes a message from the agent. When the message claims to be
// authenticated its tag is recomputed with the manager's key and must match.
func (m *testManager) parse(t *testing.T, raw []byte) testReply {
	t.Helper()
	root, err := parseTLV(raw, 0)
	if err != nil {
		t.Fatal(err)
	}
	ch, err := parseChildren(raw, root)
	if err != nil || len(ch) < 4 {
		t.Fatalf("malformed reply: %v", err)
	}
	global, _ := parseChildren(raw, ch[1])
	var out testReply
	out.flags = raw[global[2].contentStart]
	secO := ch[2]
	secB := raw[secO.contentStart:secO.contentEnd]
	secR, _ := parseTLV(secB, 0)
	secC, _ := parseChildren(secB, secR)
	out.engineID = append([]byte(nil), secB[secC[0].contentStart:secC[0].contentEnd]...)
	boots, _ := decodeInt(secB, secC[1])
	etime, _ := decodeInt(secB, secC[2])
	out.boots, out.engineTime = uint32(boots), uint32(etime)
	out.user = string(secB[secC[3].contentStart:secC[3].contentEnd])
	out.authParams = append([]byte(nil), secB[secC[4].contentStart:secC[4].contentEnd]...)
	privParams := secB[secC[5].contentStart:secC[5].contentEnd]
	if out.flags&0x01 != 0 {
		start, end := authParamBounds(t, raw)
		if end-start != m.tagLen {
			t.Fatalf("reply carries a %d octet authentication tag, want %d", end-start, m.tagLen)
		}
		if !hmac.Equal(m.tag(raw, start, end), out.authParams) {
			t.Fatalf("reply authentication tag %x does not verify", out.authParams)
		}
	}
	msgData := ch[3]
	scoped := raw[msgData.start:msgData.end]
	if out.flags&0x02 != 0 {
		block, err := aes.NewCipher(m.privKey)
		if err != nil {
			t.Fatal(err)
		}
		enc := raw[msgData.contentStart:msgData.contentEnd]
		scoped = make([]byte, len(enc))
		cipher.NewCFBDecrypter(block, m.iv(out.boots, out.engineTime, privParams)).XORKeyStream(scoped, enc)
	}
	sr, err := parseTLV(scoped, 0)
	if err != nil {
		t.Fatalf("scoped PDU: %v", err)
	}
	sc, err := parseChildren(scoped, sr)
	if err != nil || len(sc) < 3 {
		t.Fatalf("scoped PDU: %v", err)
	}
	pdu := sc[2]
	out.pduTag = pdu.tag
	pc, err := parseChildren(scoped, pdu)
	if err != nil || len(pc) < 4 {
		t.Fatalf("PDU: %v", err)
	}
	out.errStatus, _ = decodeInt(scoped, pc[1])
	out.errIndex, _ = decodeInt(scoped, pc[2])
	vbList, _ := parseChildren(scoped, pc[3])
	out.vars = map[string]Value{}
	for _, vb := range vbList {
		vbc, _ := parseChildren(scoped, vb)
		oid, _ := decodeOID(scoped, vbc[0])
		out.order = append(out.order, oid)
		valNode := vbc[1]
		switch valNode.tag {
		case tagOctetString:
			out.vars[oid] = StringValue(string(scoped[valNode.contentStart:valNode.contentEnd]))
		case tagCounter32, tagGauge32, tagCounter64, tagTimeTicks:
			v, _ := decodeInt(scoped, valNode)
			out.vars[oid] = Value{Tag: valNode.tag, Uint: uint64(v)}
		case tagInteger:
			v, _ := decodeInt(scoped, valNode)
			out.vars[oid] = IntegerValue(v)
		default:
			out.vars[oid] = Value{Tag: valNode.tag}
		}
	}
	return out
}

func testSNMPConfig() *config.SNMPConfig {
	return &config.SNMPConfig{
		Enabled: true, Listen: "127.0.0.1:0", EngineID: testEngineID,
		Users: map[string]*config.SNMPUser{
			"sha-auth":    {AuthProtocol: "SHA", AuthPassword: "authpass123", PrivProtocol: "NONE", SecurityLevel: "authNoPriv"},
			"sha-priv":    {AuthProtocol: "SHA", AuthPassword: "authpass123", PrivProtocol: "AES", PrivPassword: "privpass123", SecurityLevel: "authPriv"},
			"sha256-auth": {AuthProtocol: "SHA-256", AuthPassword: "authpass123", PrivProtocol: "NONE", SecurityLevel: "authNoPriv"},
			"sha256-priv": {AuthProtocol: "SHA-256", AuthPassword: "authpass123", PrivProtocol: "AES", PrivPassword: "privpass123", SecurityLevel: "authPriv"},
		},
	}
}

func testSNMPData() map[string]Value {
	return map[string]Value{
		"1.3.6.1.4.1.32473.1.1.0": StringValue("arca-firewall"),
		"1.3.6.1.4.1.32473.2.1.0": Gauge32Value(7),
		"1.3.6.1.4.1.32473.2.2.0": Counter32Value(42),
	}
}

// testAgentUptime is how long the test agents have been running when they
// start listening, so that snmpEngineTime is well away from zero.
const testAgentUptime = time.Hour

func startTestAgent(t *testing.T, cfg *config.SNMPConfig) (*Agent, net.Conn) {
	t.Helper()
	agent := NewAgent(testSNMPData)
	agent.started = agent.started.Add(-testAgentUptime)
	if err := agent.Update(cfg, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(agent.Close)
	conn, err := net.Dial("udp", agent.Addr())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return agent, conn
}

func exchange(t *testing.T, conn net.Conn, req []byte) []byte {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(req); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("no reply from the agent: %v", err)
	}
	return buf[:n]
}

func reportOID(t *testing.T, r testReply) string {
	t.Helper()
	if r.pduTag != tagReport || len(r.order) != 1 {
		t.Fatalf("expected a Report with one variable, got PDU 0x%x %v", r.pduTag, r.order)
	}
	return "." + r.order[0]
}

// synchronise performs the RFC 3414 section 4 discovery: an unauthenticated
// probe learns the engine ID and an authenticated request with zero boots and
// time is answered with an authenticated notInTimeWindow Report carrying the
// agent's boots and time.
func (m *testManager) synchronise(t *testing.T, conn net.Conn) (engineID []byte, boots, engineTime uint32) {
	t.Helper()
	probe := (&testManager{}).request(t, testRequest{msgID: 1, pduTag: tagGetRequest})
	r := m.parse(t, exchange(t, conn, probe))
	if got := reportOID(t, r); got != oidUnknownEngineIDs {
		t.Fatalf("discovery Report carries %s, want usmStatsUnknownEngineIDs", got)
	}
	if r.flags != 0 || len(r.engineID) == 0 {
		t.Fatalf("discovery Report: flags=%#x engineID=%x", r.flags, r.engineID)
	}
	engineID = r.engineID
	sync := m.request(t, testRequest{engineID: engineID, msgID: 2, pduTag: tagGetRequest, auth: true, priv: m.priv})
	r = m.parse(t, exchange(t, conn, sync))
	if got := reportOID(t, r); got != oidNotInTimeWindows {
		t.Fatalf("time synchronisation Report carries %s, want usmStatsNotInTimeWindows", got)
	}
	if r.flags != 0x01 || r.user != m.user {
		t.Fatalf("notInTimeWindow Report must be authNoPriv for %q: flags=%#x user=%q", m.user, r.flags, r.user)
	}
	if r.boots == 0 || r.engineTime < uint32(testAgentUptime/time.Second) {
		t.Fatalf("agent reports snmpEngineBoots %d and snmpEngineTime %d", r.boots, r.engineTime)
	}
	return engineID, r.boots, r.engineTime
}

// RFC 3414 A.3.2 gives the SHA-1 values. RFC 7860 has no test vectors; the
// SHA-256 values were computed outside this package with the same algorithm
// (SHA-256 over the password repeated to 1 MiB, then H(Ku || engineID || Ku)).
func TestUSMKeyLocalizationKnownAnswers(t *testing.T) {
	engineID := mustHex(t, "000000000000000000000002")
	cases := []struct {
		name    string
		newHash func() hash.Hash
		ku, kul string
	}{
		{"SHA", sha1.New, "9fb5cc0381497b3793528939ff788d5d79145211", "6695febc9288e36282235fc7151f128497b38f3f"},
		{"SHA-256", sha256.New, "ab51014d1e077f6017df2b12bee5f5aa72993177e9bb569c4dff5a4ca0b4afac", "8982e0e549e866db361a6b625d84cccc11162d453ee8ce3a6445c2d6776f0f8b"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := hex.EncodeToString(passwordToKey(tc.newHash, "maplesyrup")); got != tc.ku {
				t.Fatalf("Ku = %s, want %s", got, tc.ku)
			}
			if got := hex.EncodeToString(localizeKey(tc.newHash, "maplesyrup", engineID)); got != tc.kul {
				t.Fatalf("Kul = %s, want %s", got, tc.kul)
			}
			u, err := buildUSMUser("u", &config.SNMPUser{AuthProtocol: tc.name, AuthPassword: "maplesyrup", PrivProtocol: "AES", PrivPassword: "maplesyrup"}, engineID)
			if err != nil {
				t.Fatal(err)
			}
			if hex.EncodeToString(u.authKey) != tc.kul || hex.EncodeToString(u.privKey) != tc.kul[:32] {
				t.Fatalf("user keys: auth=%x priv=%x", u.authKey, u.privKey)
			}
		})
	}
}

// The message is octets 0..63, the zeroed authentication parameters, then
// octets 64..99, keyed with the localized "maplesyrup" keys above. The
// expected tags are HMAC-SHA-1 truncated to 96 bits (RFC 3414) and
// HMAC-SHA-256 truncated to 192 bits (RFC 7860), computed outside this
// package.
func TestUSMAuthenticationParameterKnownAnswers(t *testing.T) {
	engineID := mustHex(t, "000000000000000000000002")
	cases := []struct {
		protocol string
		want     string
	}{
		{"SHA", "c24b3675a72e68290c18eca9"},
		{"SHA-256", "ed6169973bca34fc9f3c4e6cffc00b213f32ee5406e560fd"},
	}
	for _, tc := range cases {
		t.Run(tc.protocol, func(t *testing.T) {
			u, err := buildUSMUser("u", &config.SNMPUser{AuthProtocol: tc.protocol, AuthPassword: "maplesyrup", PrivProtocol: "NONE"}, engineID)
			if err != nil {
				t.Fatal(err)
			}
			tagLen := len(tc.want) / 2
			var msg []byte
			for i := 0; i < 64; i++ {
				msg = append(msg, byte(i))
			}
			// Non-zero placeholder: the digest must be computed over zeros.
			msg = append(msg, bytes.Repeat([]byte{0xff}, tagLen)...)
			for i := 64; i < 100; i++ {
				msg = append(msg, byte(i))
			}
			got, err := usmAuthDigest(u, msg, 64, 64+tagLen)
			if err != nil {
				t.Fatal(err)
			}
			if hex.EncodeToString(got) != tc.want {
				t.Fatalf("authentication parameters = %x, want %s", got, tc.want)
			}
		})
	}
}

func TestSNMPv3RoundTripPerAuthProtocol(t *testing.T) {
	_, conn := startTestAgent(t, testSNMPConfig())
	cases := []struct {
		name string
		mgr  *testManager
		priv bool
	}{
		{"SHA authNoPriv", shaManager(t, "sha-auth"), false},
		{"SHA authPriv", shaManager(t, "sha-priv"), true},
		{"SHA-256 authNoPriv", sha256Manager(t, "sha256-auth"), false},
		{"SHA-256 authPriv", sha256Manager(t, "sha256-priv"), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.mgr.priv = tc.priv
			engineID, boots, etime := tc.mgr.synchronise(t, conn)
			if hex.EncodeToString(engineID) != testEngineID {
				t.Fatalf("engine ID %x", engineID)
			}
			get := tc.mgr.request(t, testRequest{
				engineID: engineID, boots: boots, engineTime: etime, msgID: 10, pduTag: tagGetRequest,
				oids: []string{"1.3.6.1.4.1.32473.1.1.0", "1.3.6.1.4.1.32473.2.1.0", "1.3.6.1.4.1.32473.9.9.0"},
				auth: true, priv: tc.priv,
			})
			r := tc.mgr.parse(t, exchange(t, conn, get))
			wantFlags := byte(0x01)
			if tc.priv {
				wantFlags = 0x03
			}
			if r.pduTag != tagResponse || r.flags != wantFlags || len(r.authParams) != tc.mgr.tagLen {
				t.Fatalf("reply: pdu=0x%x flags=%#x tag=%d octets", r.pduTag, r.flags, len(r.authParams))
			}
			if r.vars["1.3.6.1.4.1.32473.1.1.0"].Str != "arca-firewall" || r.vars["1.3.6.1.4.1.32473.2.1.0"].Uint != 7 {
				t.Fatalf("unexpected get values: %+v", r.vars)
			}
			if r.vars["1.3.6.1.4.1.32473.9.9.0"].Tag != tagNoSuchObject {
				t.Fatalf("unknown OID: %+v", r.vars["1.3.6.1.4.1.32473.9.9.0"])
			}
			next := tc.mgr.request(t, testRequest{
				engineID: engineID, boots: boots, engineTime: etime, msgID: 11, pduTag: tagGetNextRequest,
				oids: []string{"1.3.6.1.4.1.32473.1.1.0"}, auth: true, priv: tc.priv,
			})
			r = tc.mgr.parse(t, exchange(t, conn, next))
			if r.pduTag != tagResponse || r.vars["1.3.6.1.4.1.32473.2.1.0"].Uint != 7 {
				t.Fatalf("getnext: pdu=0x%x %+v", r.pduTag, r.vars)
			}
		})
	}
}

func TestSNMPv3RejectsWrongAuthenticationTag(t *testing.T) {
	agent, conn := startTestAgent(t, testSNMPConfig())
	oids := []string{"1.3.6.1.4.1.32473.1.1.0"}
	cases := []struct {
		name   string
		mgr    *testManager
		priv   bool
		tamper func(tag []byte) []byte
	}{
		{"SHA flipped bit", shaManager(t, "sha-auth"), false, func(tag []byte) []byte { tag[len(tag)-1] ^= 0x01; return tag }},
		{"SHA-256 flipped bit", sha256Manager(t, "sha256-auth"), false, func(tag []byte) []byte { tag[len(tag)-1] ^= 0x01; return tag }},
		{"SHA-256 flipped first bit with privacy", sha256Manager(t, "sha256-priv"), true, func(tag []byte) []byte { tag[0] ^= 0x80; return tag }},
		{"SHA-256 tag truncated to 128 bits", sha256Manager(t, "sha256-auth"), false, func(tag []byte) []byte { return tag[:16] }},
		{"SHA tag extended to 192 bits", shaManager(t, "sha-auth"), false, func(tag []byte) []byte { return append(tag, make([]byte, 12)...) }},
		{"SHA empty tag", shaManager(t, "sha-auth"), false, func(tag []byte) []byte { return nil }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.mgr.priv = tc.priv
			engineID, boots, etime := tc.mgr.synchronise(t, conn)
			before := agent.stats.wrongDigests.Load()
			req := tc.mgr.request(t, testRequest{
				engineID: engineID, boots: boots, engineTime: etime, msgID: 20, pduTag: tagGetRequest,
				oids: oids, auth: true, priv: tc.priv, tamper: tc.tamper,
			})
			r := tc.mgr.parse(t, exchange(t, conn, req))
			if got := reportOID(t, r); got != oidWrongDigests {
				t.Fatalf("Report carries %s, want usmStatsWrongDigests", got)
			}
			if r.flags != 0 {
				t.Fatalf("wrong-digest Report must be unauthenticated, flags=%#x", r.flags)
			}
			if len(r.vars) != 1 || r.vars[r.order[0]].Uint != uint64(before)+1 {
				t.Fatalf("usmStatsWrongDigests = %+v, want %d", r.vars, before+1)
			}
		})
	}
	t.Run("another user's key", func(t *testing.T) {
		mgr := sha256Manager(t, "sha256-auth")
		engineID, boots, etime := mgr.synchronise(t, conn)
		mgr.authKey = shaManager(t, "sha256-auth").authKey
		req := mgr.request(t, testRequest{engineID: engineID, boots: boots, engineTime: etime, msgID: 21, pduTag: tagGetRequest, oids: oids, auth: true})
		r := (&testManager{}).parse(t, exchange(t, conn, req))
		if got := reportOID(t, r); got != oidWrongDigests {
			t.Fatalf("Report carries %s, want usmStatsWrongDigests", got)
		}
	})
}

func TestSNMPv3SecurityLevelAndUserChecks(t *testing.T) {
	_, conn := startTestAgent(t, testSNMPConfig())
	oids := []string{"1.3.6.1.4.1.32473.1.1.0"}
	mgr := shaManager(t, "sha-priv")
	mgr.priv = true
	engineID, boots, etime := mgr.synchronise(t, conn)
	cases := []struct {
		name string
		mgr  *testManager
		req  testRequest
		want string
	}{
		{"authPriv user without privacy", mgr, testRequest{auth: true}, oidUnsupportedSecLevels},
		{"authPriv user without authentication", mgr, testRequest{}, oidUnsupportedSecLevels},
		{"authNoPriv user without authentication", shaManager(t, "sha-auth"), testRequest{}, oidUnsupportedSecLevels},
		{"authNoPriv user asking for privacy", shaManager(t, "sha-auth"), testRequest{auth: true, priv: true}, oidUnsupportedSecLevels},
		{"unknown user", shaManager(t, "nobody"), testRequest{auth: true}, oidUnknownUserNames},
		{"unknown engine ID", mgr, testRequest{engineID: mustHex(t, "80001f8880ffffffffffff"), auth: true, priv: true}, oidUnknownEngineIDs},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := tc.req
			if req.engineID == nil {
				req.engineID = engineID
			}
			req.boots, req.engineTime, req.msgID, req.pduTag, req.oids = boots, etime, int64(30+i), tagGetRequest, oids
			r := (&testManager{}).parse(t, exchange(t, conn, tc.mgr.request(t, req)))
			if got := reportOID(t, r); got != tc.want {
				t.Fatalf("Report carries %s, want %s", got, tc.want)
			}
		})
	}
}

func TestSNMPv3TimeWindow(t *testing.T) {
	_, conn := startTestAgent(t, testSNMPConfig())
	mgr := sha256Manager(t, "sha256-auth")
	engineID, boots, etime := mgr.synchronise(t, conn)
	oids := []string{"1.3.6.1.4.1.32473.1.1.0"}
	send := func(boots, etime uint32) testReply {
		req := mgr.request(t, testRequest{engineID: engineID, boots: boots, engineTime: etime, msgID: 40, pduTag: tagGetRequest, oids: oids, auth: true})
		return mgr.parse(t, exchange(t, conn, req))
	}
	if r := send(boots, etime+usmTimeWindow-5); r.pduTag != tagResponse {
		t.Fatalf("request inside the time window was refused: pdu=0x%x", r.pduTag)
	}
	if r := send(boots, etime-usmTimeWindow+5); r.pduTag != tagResponse {
		t.Fatalf("request inside the time window was refused: pdu=0x%x", r.pduTag)
	}
	for name, r := range map[string]testReply{
		// A captured request replayed after the window has passed.
		"time behind the window":   send(boots, etime-usmTimeWindow-5),
		"time ahead of the window": send(boots, etime+usmTimeWindow+5),
		"earlier boots":            send(boots-1, etime),
		"later boots":              send(boots+1, etime),
	} {
		if got := reportOID(t, r); got != oidNotInTimeWindows {
			t.Fatalf("%s: Report carries %s, want usmStatsNotInTimeWindows", name, got)
		}
		if r.flags != 0x01 || r.boots != boots || r.engineTime < etime {
			t.Fatalf("%s: Report flags=%#x boots=%d time=%d, want authenticated with boots %d and time >= %d", name, r.flags, r.boots, r.engineTime, boots, etime)
		}
	}
}

func TestSNMPEngineBootsAndTimeSurviveListenerRestart(t *testing.T) {
	cfg := testSNMPConfig()
	agent, conn := startTestAgent(t, cfg)
	_, boots, etime := shaManager(t, "sha-auth").synchronise(t, conn)
	disabled := *cfg
	disabled.Enabled = false
	if err := agent.Update(&disabled, nil); err != nil {
		t.Fatal(err)
	}
	if agent.Addr() != "" {
		t.Fatal("agent still listening after it was disabled")
	}
	if err := agent.Update(cfg, nil); err != nil {
		t.Fatal(err)
	}
	conn2, err := net.Dial("udp", agent.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.Close()
	// synchronise fails if the engine time restarted from zero.
	_, boots2, etime2 := shaManager(t, "sha-auth").synchronise(t, conn2)
	if boots2 != boots || etime2 < etime {
		t.Fatalf("after a listener restart boots=%d time=%d, want boots %d and time >= %d", boots2, etime2, boots, etime)
	}
}

func TestSNMPEngineBootsIncreaseAcrossRestarts(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	first := engineBoots(now)
	if later := engineBoots(now.Add(time.Second)); later <= first {
		t.Fatalf("boots %d after a restart one second later, was %d", later, first)
	}
	if first < 1 || first > 2147483646 {
		t.Fatalf("boots %d outside 1..2147483646", first)
	}
	if got := engineBoots(time.Date(1999, 1, 1, 0, 0, 0, 0, time.UTC)); got != 1 {
		t.Fatalf("boots with a clock before the epoch = %d, want 1", got)
	}
	if got := engineBoots(time.Date(2200, 1, 1, 0, 0, 0, 0, time.UTC)); got != 2147483646 {
		t.Fatalf("boots with a far future clock = %d, want 2147483646", got)
	}
	a, b := NewAgent(nil), NewAgent(nil)
	if a.salt == b.salt {
		t.Fatal("two agents start from the same privacy salt")
	}
}

func TestSNMPKeysAreDerivedOnConfigurationOnly(t *testing.T) {
	cfg := testSNMPConfig()
	before := usmKeyDerivations.Load()
	agent, conn := startTestAgent(t, cfg)
	// Two users with authentication only, two with authentication and privacy.
	if got := usmKeyDerivations.Load() - before; got != 6 {
		t.Fatalf("%d key derivations when users were configured, want 6", got)
	}
	configured := usmKeyDerivations.Load()
	oids := []string{"1.3.6.1.4.1.32473.1.1.0"}
	for _, mgr := range []*testManager{shaManager(t, "sha-auth"), shaManager(t, "sha-priv"), sha256Manager(t, "sha256-auth"), sha256Manager(t, "sha256-priv")} {
		priv := mgr.user == "sha-priv" || mgr.user == "sha256-priv"
		mgr.priv = priv
		engineID, boots, etime := mgr.synchronise(t, conn)
		for i := 0; i < 5; i++ {
			req := mgr.request(t, testRequest{engineID: engineID, boots: boots, engineTime: etime, msgID: int64(50 + i), pduTag: tagGetRequest, oids: oids, auth: true, priv: priv})
			if r := mgr.parse(t, exchange(t, conn, req)); r.pduTag != tagResponse {
				t.Fatalf("%s: pdu=0x%x", mgr.user, r.pduTag)
			}
			bad := mgr.request(t, testRequest{engineID: engineID, boots: boots, engineTime: etime, msgID: int64(60 + i), pduTag: tagGetRequest, oids: oids, auth: true, priv: priv,
				tamper: func(tag []byte) []byte { tag[0] ^= 0x01; return tag }})
			exchange(t, conn, bad)
		}
	}
	if got := usmKeyDerivations.Load() - configured; got != 0 {
		t.Fatalf("%d key derivations while handling packets, want 0", got)
	}
	// Re-applying the same configuration reuses the keys.
	if err := agent.Update(cfg, nil); err != nil {
		t.Fatal(err)
	}
	if got := usmKeyDerivations.Load() - configured; got != 0 {
		t.Fatalf("%d key derivations when the same configuration was applied again, want 0", got)
	}
	// A changed password re-derives that user's key only, and the old key
	// stops working.
	changed := testSNMPConfig()
	changed.Users["sha256-auth"].AuthPassword = "another-password"
	if err := agent.Update(changed, nil); err != nil {
		t.Fatal(err)
	}
	if got := usmKeyDerivations.Load() - configured; got != 1 {
		t.Fatalf("%d key derivations after one password change, want 1", got)
	}
	mgr := sha256Manager(t, "sha256-auth")
	probe := (&testManager{}).request(t, testRequest{msgID: 70, pduTag: tagGetRequest})
	engineID := mgr.parse(t, exchange(t, conn, probe)).engineID
	req := mgr.request(t, testRequest{engineID: engineID, msgID: 71, pduTag: tagGetRequest, oids: oids, auth: true})
	r := (&testManager{}).parse(t, exchange(t, conn, req))
	if got := reportOID(t, r); got != oidWrongDigests {
		t.Fatalf("old key after a password change: Report carries %s, want usmStatsWrongDigests", got)
	}
	// Removing a user removes its key.
	delete(changed.Users, "sha-auth")
	if err := agent.Update(changed, nil); err != nil {
		t.Fatal(err)
	}
	gone := shaManager(t, "sha-auth")
	req = gone.request(t, testRequest{engineID: engineID, msgID: 72, pduTag: tagGetRequest, oids: oids, auth: true})
	r = (&testManager{}).parse(t, exchange(t, conn, req))
	if got := reportOID(t, r); got != oidUnknownUserNames {
		t.Fatalf("removed user: Report carries %s, want usmStatsUnknownUserNames", got)
	}
}

func TestSNMPv3SetIsRefused(t *testing.T) {
	_, conn := startTestAgent(t, testSNMPConfig())
	mgr := shaManager(t, "sha-priv")
	mgr.priv = true
	engineID, boots, etime := mgr.synchronise(t, conn)
	req := mgr.request(t, testRequest{engineID: engineID, boots: boots, engineTime: etime, msgID: 80, pduTag: tagSetRequest, oids: []string{"1.3.6.1.4.1.32473.1.1.0"}, auth: true, priv: true})
	r := mgr.parse(t, exchange(t, conn, req))
	if r.pduTag != tagResponse || r.errStatus != 6 || r.errIndex != 1 {
		t.Fatalf("set: pdu=0x%x error-status=%d error-index=%d, want a Response with noAccess(6) for variable 1", r.pduTag, r.errStatus, r.errIndex)
	}
	if len(r.order) != 1 || r.order[0] != "1.3.6.1.4.1.32473.1.1.0" {
		t.Fatalf("set: bindings %v", r.order)
	}
}
