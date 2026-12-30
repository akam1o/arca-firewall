package snmp

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
)

func buildSNMPRequest(t *testing.T, u *usmUser, engineID []byte, boots, engineTime uint32, msgID int64, pduTag byte, oids []string, auth, priv bool) []byte {
	t.Helper()
	var vbList []byte
	for _, oid := range oids {
		oidEnc, err := encodeOID(oid)
		if err != nil {
			t.Fatal(err)
		}
		vb := append(oidEnc, encodeTLV(tagNull, nil)...)
		vbList = append(vbList, encodeTLV(tagSequence, vb)...)
	}
	var pduBody []byte
	pduBody = append(pduBody, encodeInt(msgID)...)
	pduBody = append(pduBody, encodeInt(0)...)
	pduBody = append(pduBody, encodeInt(0)...)
	pduBody = append(pduBody, encodeTLV(tagSequence, vbList)...)
	pdu := encodeTLV(pduTag, pduBody)
	scopedBody := append(encodeTLV(tagOctetString, engineID), encodeTLV(tagOctetString, nil)...)
	scopedBody = append(scopedBody, pdu...)
	scoped := encodeTLV(tagSequence, scopedBody)
	var flags byte
	if auth {
		flags |= 0x01
	}
	if priv {
		flags |= 0x02
	}
	var msgData []byte
	var privParams []byte
	if priv {
		privParams = []byte{0, 0, 0, 0, 0, 0, 0, 9}
		iv := usmIV(boots, engineTime, privParams)
		enc, err := usmEncrypt(u, scoped, iv)
		if err != nil {
			t.Fatal(err)
		}
		msgData = encodeTLV(tagOctetString, enc)
	} else {
		msgData = scoped
	}
	authLen := 0
	if auth {
		authLen = u.authHashLen
	}
	var secBody []byte
	secBody = append(secBody, encodeTLV(tagOctetString, engineID)...)
	secBody = append(secBody, encodeInt(int64(boots))...)
	secBody = append(secBody, encodeInt(int64(engineTime))...)
	secBody = append(secBody, encodeTLV(tagOctetString, []byte(u.name))...)
	secBody = append(secBody, encodeTLV(tagOctetString, make([]byte, authLen))...)
	secBody = append(secBody, encodeTLV(tagOctetString, privParams)...)
	secOctet := encodeTLV(tagOctetString, encodeTLV(tagSequence, secBody))
	var globalBody []byte
	globalBody = append(globalBody, encodeInt(msgID)...)
	globalBody = append(globalBody, encodeInt(65507)...)
	globalBody = append(globalBody, encodeTLV(tagOctetString, []byte{flags})...)
	globalBody = append(globalBody, encodeInt(3)...)
	msgBody := append(encodeInt(3), encodeTLV(tagSequence, globalBody)...)
	msgBody = append(msgBody, secOctet...)
	msgBody = append(msgBody, msgData...)
	raw := encodeTLV(tagSequence, msgBody)
	if auth {
		root, _ := parseTLV(raw, 0)
		ch, _ := parseChildren(raw, root)
		secO := ch[2]
		secB := raw[secO.contentStart:secO.contentEnd]
		secR, _ := parseTLV(secB, 0)
		secC, _ := parseChildren(secB, secR)
		authNode := secC[4]
		authStart := secO.contentStart + authNode.contentStart
		authEnd := secO.contentStart + authNode.contentEnd
		digest, err := usmAuthDigest(u, raw, authStart, authEnd)
		if err != nil {
			t.Fatal(err)
		}
		copy(raw[authStart:authEnd], digest)
	}
	return raw
}

func parseSNMPResponse(t *testing.T, raw []byte, u *usmUser) (byte, map[string]Value) {
	t.Helper()
	root, err := parseTLV(raw, 0)
	if err != nil {
		t.Fatal(err)
	}
	ch, _ := parseChildren(raw, root)
	global, _ := parseChildren(raw, ch[1])
	flagsNode := global[2]
	flags := raw[flagsNode.contentStart]
	secO := ch[2]
	secB := raw[secO.contentStart:secO.contentEnd]
	secR, _ := parseTLV(secB, 0)
	secC, _ := parseChildren(secB, secR)
	boots, _ := decodeInt(secB, secC[1])
	etime, _ := decodeInt(secB, secC[2])
	privParams := secB[secC[5].contentStart:secC[5].contentEnd]
	msgData := ch[3]
	var scoped []byte
	if flags&0x02 != 0 && u != nil {
		iv := usmIV(uint32(boots), uint32(etime), privParams)
		scoped, err = usmDecrypt(u, raw[msgData.contentStart:msgData.contentEnd], iv)
		if err != nil {
			t.Fatal(err)
		}
	} else {
		scoped = raw[msgData.start:msgData.end]
	}
	sr, _ := parseTLV(scoped, 0)
	sc, _ := parseChildren(scoped, sr)
	pdu := sc[2]
	pc, _ := parseChildren(scoped, pdu)
	vbList, _ := parseChildren(scoped, pc[3])
	out := map[string]Value{}
	for _, vb := range vbList {
		vbc, _ := parseChildren(scoped, vb)
		oid, _ := decodeOID(scoped, vbc[0])
		valNode := vbc[1]
		switch valNode.tag {
		case tagOctetString:
			out[oid] = StringValue(string(scoped[valNode.contentStart:valNode.contentEnd]))
		case tagCounter32, tagGauge32, tagCounter64, tagTimeTicks:
			v, _ := decodeInt(scoped, valNode)
			out[oid] = Value{Tag: valNode.tag, Uint: uint64(v)}
		case tagInteger:
			v, _ := decodeInt(scoped, valNode)
			out[oid] = IntegerValue(v)
		default:
			out[oid] = Value{Tag: valNode.tag}
		}
	}
	return pdu.tag, out
}

func TestSNMPv3GetNextAndPrivacy(t *testing.T) {
	cfg := &config.SNMPConfig{
		Enabled: true, Listen: "127.0.0.1:0", EngineID: "80001f8880a1b2c3d4e5f6",
		Users: map[string]*config.SNMPUser{
			"monitor": {AuthProtocol: "SHA", AuthPassword: "authpass123", PrivProtocol: "AES", PrivPassword: "privpass123", SecurityLevel: "authPriv"},
		},
	}
	agent := NewAgent(func() map[string]Value {
		return map[string]Value{
			"1.3.6.1.4.1.32473.1.1.0": StringValue("arca-firewall"),
			"1.3.6.1.4.1.32473.2.1.0": Gauge32Value(7),
			"1.3.6.1.4.1.32473.2.2.0": Counter32Value(42),
		}
	})
	if err := agent.Update(cfg, nil); err != nil {
		t.Fatal(err)
	}
	defer agent.Close()
	addr := agent.Addr()
	conn, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	u, err := buildUSMUser("monitor", cfg.Users["monitor"], agent.engineID)
	if err != nil {
		t.Fatal(err)
	}
	// Get with authPriv.
	req := buildSNMPRequest(t, u, agent.engineID, 1, uint32(time.Since(agent.started).Seconds()), 101, tagGetRequest, []string{"1.3.6.1.4.1.32473.1.1.0", "1.3.6.1.4.1.32473.2.1.0"}, true, true)
	if _, err := conn.Write(req); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	tag, vals := parseSNMPResponse(t, buf[:n], u)
	if tag != tagResponse {
		t.Fatalf("expected response PDU, got 0x%x", tag)
	}
	if vals["1.3.6.1.4.1.32473.1.1.0"].Str != "arca-firewall" || vals["1.3.6.1.4.1.32473.2.1.0"].Uint != 7 {
		t.Fatalf("unexpected get values: %+v", vals)
	}
	// GetNext from sysDescr should return the next OID.
	req = buildSNMPRequest(t, u, agent.engineID, 1, uint32(time.Since(agent.started).Seconds()), 102, tagGetNextRequest, []string{"1.3.6.1.4.1.32473.1.1.0"}, true, true)
	if _, err := conn.Write(req); err != nil {
		t.Fatal(err)
	}
	n, err = conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	_, vals = parseSNMPResponse(t, buf[:n], u)
	if vals["1.3.6.1.4.1.32473.2.1.0"].Uint != 7 {
		t.Fatalf("getnext values: %+v", vals)
	}
	// Wrong auth password must not return normal response.
	badCfg := *cfg.Users["monitor"]
	badCfg.AuthPassword = "wrongpass123"
	badUser, _ := buildUSMUser("monitor", &badCfg, agent.engineID)
	req = buildSNMPRequest(t, badUser, agent.engineID, 1, uint32(time.Since(agent.started).Seconds()), 103, tagGetRequest, []string{"1.3.6.1.4.1.32473.1.1.0"}, true, true)
	if _, err := conn.Write(req); err != nil {
		t.Fatal(err)
	}
	n, err = conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	tag, vals = parseSNMPResponse(t, buf[:n], nil)
	if tag == tagResponse {
		t.Fatalf("wrong auth accepted: %+v", vals)
	}
}

func TestSNMPv3SHA256AuthNoPriv(t *testing.T) {
	cfg := &config.SNMPConfig{
		Enabled: true, Listen: "127.0.0.1:0", EngineID: "80001f8880a1b2c3d4e5f6",
		Users: map[string]*config.SNMPUser{
			"sha256user": {AuthProtocol: "SHA-256", AuthPassword: "authpass123", PrivProtocol: "NONE", SecurityLevel: "authNoPriv"},
		},
	}
	agent := NewAgent(func() map[string]Value {
		return map[string]Value{"1.3.6.1.4.1.32473.1.3.0": StringValue("0.32.0")}
	})
	if err := agent.Update(cfg, nil); err != nil {
		t.Fatal(err)
	}
	defer agent.Close()
	conn, err := net.Dial("udp", agent.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	u, _ := buildUSMUser("sha256user", cfg.Users["sha256user"], agent.engineID)
	req := buildSNMPRequest(t, u, agent.engineID, 1, uint32(time.Since(agent.started).Seconds()), 201, tagGetRequest, []string{"1.3.6.1.4.1.32473.1.3.0"}, true, false)
	_, _ = conn.Write(req)
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	tag, vals := parseSNMPResponse(t, buf[:n], u)
	if tag != tagResponse || vals["1.3.6.1.4.1.32473.1.3.0"].Str != "0.32.0" {
		t.Fatalf("unexpected response: tag=0x%x vals=%+v", tag, vals)
	}
	_ = binary.BigEndian
	_ = bytes.Equal
}
