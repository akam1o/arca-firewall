// Package snmp implements a small read-only SNMPv3/USM agent exposing
// arca-firewall status and counters for monitoring.
package snmp

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
)

// Value is one SNMP variable value.
type Value struct {
	Tag  byte
	Str  string
	Uint uint64
	Int  int64
}

func StringValue(s string) Value    { return Value{Tag: tagOctetString, Str: s} }
func Counter32Value(v uint64) Value { return Value{Tag: tagCounter32, Uint: v} }
func Gauge32Value(v uint64) Value   { return Value{Tag: tagGauge32, Uint: v} }
func Counter64Value(v uint64) Value { return Value{Tag: tagCounter64, Uint: v} }
func IntegerValue(v int64) Value    { return Value{Tag: tagInteger, Int: v} }

// DataFunc returns the current OID -> value map for Get/GetNext requests.
type DataFunc func() map[string]Value

// usmStats OIDs (RFC 3414 section 5) reported to managers in Report PDUs.
const (
	oidUnsupportedSecLevels = ".1.3.6.1.6.3.15.1.1.1.0"
	oidNotInTimeWindows     = ".1.3.6.1.6.3.15.1.1.2.0"
	oidUnknownUserNames     = ".1.3.6.1.6.3.15.1.1.3.0"
	oidUnknownEngineIDs     = ".1.3.6.1.6.3.15.1.1.4.0"
	oidWrongDigests         = ".1.3.6.1.6.3.15.1.1.5.0"
	oidDecryptionErrors     = ".1.3.6.1.6.3.15.1.1.6.0"
)

// usmTimeWindow is the RFC 3414 timeliness window in seconds.
const usmTimeWindow = 150

type usmStats struct {
	unsupportedSecLevels atomic.Uint32
	notInTimeWindows     atomic.Uint32
	unknownUserNames     atomic.Uint32
	unknownEngineIDs     atomic.Uint32
	wrongDigests         atomic.Uint32
	decryptionErrors     atomic.Uint32
}

// Agent is a UDP SNMPv3 USM read-only agent.
type Agent struct {
	mu       sync.RWMutex
	cfg      config.SNMPConfig
	data     DataFunc
	conn     net.PacketConn
	stopCh   chan struct{}
	engineID []byte
	salt     uint64
	// users holds the localized keys derived from cfg.Users for engineID.
	users map[string]*usmUser

	// started and boots define snmpEngineTime and snmpEngineBoots. They are
	// fixed for the lifetime of the agent so that the (boots, time) pair
	// never moves backwards while the process runs.
	started time.Time
	boots   uint32

	stats usmStats
}

// engineBootsEpoch is the origin of the clock-derived snmpEngineBoots value.
var engineBootsEpoch = time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)

// engineBoots derives snmpEngineBoots from the wall clock. The agent keeps no
// state on disk, so a restart counter is not available; the seconds elapsed
// since a fixed epoch give a value that is larger after every restart as long
// as the system clock does not move backwards.
func engineBoots(now time.Time) uint32 {
	secs := int64(now.Sub(engineBootsEpoch) / time.Second)
	if secs < 1 {
		return 1
	}
	if secs > 2147483646 {
		return 2147483646
	}
	return uint32(secs)
}

// NewAgent creates an SNMP agent (not started until Update/Start).
func NewAgent(data DataFunc) *Agent {
	now := time.Now()
	var salt [8]byte
	if _, err := rand.Read(salt[:]); err != nil {
		binary.BigEndian.PutUint64(salt[:], uint64(now.UnixNano()))
	}
	return &Agent{data: data, started: now, boots: engineBoots(now), salt: binary.BigEndian.Uint64(salt[:])}
}

// Addr returns the bound UDP address.
func (a *Agent) Addr() string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.conn == nil {
		return ""
	}
	return a.conn.LocalAddr().String()
}

// Update applies configuration; it restarts the listener when the listen
// address changes and stops the agent when disabled.
func (a *Agent) Update(cfg *config.SNMPConfig, data DataFunc) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if data != nil {
		a.data = data
	}
	if cfg == nil || !cfg.Enabled {
		a.stopLocked()
		a.users = nil
		if cfg != nil {
			a.cfg = *cfg
		}
		return nil
	}
	engineID, err := parseEngineIDHex(cfg.EngineID)
	if err != nil {
		return err
	}
	users, err := a.localizeUsersLocked(cfg, engineID)
	if err != nil {
		return err
	}
	listen := cfg.Listen
	if strings.TrimSpace(listen) == "" {
		listen = "127.0.0.1:1161"
	}
	needRestart := a.conn == nil || a.cfg.Listen != listen
	a.cfg = *cfg
	a.engineID = engineID
	a.users = users
	if !needRestart {
		return nil
	}
	a.stopLocked()
	pc, err := net.ListenPacket("udp", listen)
	if err != nil {
		return fmt.Errorf("snmp listen %s: %w", listen, err)
	}
	a.conn = pc
	a.stopCh = make(chan struct{})
	go a.serve(pc, a.stopCh)
	return nil
}

// localizeUsersLocked derives the localized keys of every configured user.
// Keys of users whose settings and engine ID are unchanged are reused.
func (a *Agent) localizeUsersLocked(cfg *config.SNMPConfig, engineID []byte) (map[string]*usmUser, error) {
	sameEngine := bytes.Equal(a.engineID, engineID)
	users := make(map[string]*usmUser, len(cfg.Users))
	for name, cu := range cfg.Users {
		if cu == nil {
			continue
		}
		if prev, ok := a.users[name]; ok && sameEngine && prev.source == *cu {
			users[name] = prev
			continue
		}
		u, err := buildUSMUser(name, cu, engineID)
		if err != nil {
			return nil, err
		}
		users[name] = u
	}
	return users, nil
}

// Close stops the agent.
func (a *Agent) Close() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.stopLocked()
}

func (a *Agent) stopLocked() {
	if a.conn != nil {
		close(a.stopCh)
		_ = a.conn.Close()
		a.conn = nil
		a.stopCh = nil
	}
}

func (a *Agent) serve(pc net.PacketConn, stop chan struct{}) {
	buf := make([]byte, 65535)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		pkt := append([]byte(nil), buf[:n]...)
		resp := a.handlePacket(pkt)
		if resp != nil {
			_, _ = pc.WriteTo(resp, addr)
		}
	}
}

type varbind struct {
	oid     string
	val     Value
	rawTag  byte
	rawData []byte
}

func (a *Agent) handlePacket(pkt []byte) []byte {
	root, err := parseTLV(pkt, 0)
	if err != nil || root.tag != tagSequence {
		return nil
	}
	children, err := parseChildren(pkt, root)
	if err != nil || len(children) < 4 {
		return nil
	}
	version, err := decodeInt(pkt, children[0])
	if err != nil || version != 3 {
		return nil
	}
	globalChildren, err := parseChildren(pkt, children[1])
	if err != nil || len(globalChildren) < 4 {
		return nil
	}
	msgID, _ := decodeInt(pkt, globalChildren[0])
	flagsNode := globalChildren[2]
	if flagsNode.tag != tagOctetString || flagsNode.contentEnd <= flagsNode.contentStart {
		return nil
	}
	flags := pkt[flagsNode.contentStart]
	if _, err := decodeInt(pkt, globalChildren[3]); err != nil {
		return nil
	}
	secOctet := children[2]
	if secOctet.tag != tagOctetString {
		return nil
	}
	secBytes := pkt[secOctet.contentStart:secOctet.contentEnd]
	secRoot, err := parseTLV(secBytes, 0)
	if err != nil || secRoot.tag != tagSequence {
		return nil
	}
	secChildren, err := parseChildren(secBytes, secRoot)
	if err != nil || len(secChildren) < 6 {
		return nil
	}
	engineID := append([]byte(nil), secBytes[secChildren[0].contentStart:secChildren[0].contentEnd]...)
	boots, _ := decodeInt(secBytes, secChildren[1])
	engineTime, _ := decodeInt(secBytes, secChildren[2])
	userName := string(secBytes[secChildren[3].contentStart:secChildren[3].contentEnd])
	authParams := secBytes[secChildren[4].contentStart:secChildren[4].contentEnd]
	authStart := secOctet.contentStart + secChildren[4].contentStart
	authEnd := secOctet.contentStart + secChildren[4].contentEnd
	privParams := secBytes[secChildren[5].contentStart:secChildren[5].contentEnd]

	a.mu.RLock()
	agentEngineID := append([]byte(nil), a.engineID...)
	u := a.users[userName]
	dataFn := a.data
	a.mu.RUnlock()
	// Discovery request: empty engineID/user. Reply with Report carrying engine ID.
	if len(engineID) == 0 || len(userName) == 0 {
		return a.buildReport(msgID, nil, agentEngineID, oidUnknownEngineIDs, a.stats.unknownEngineIDs.Add(1))
	}
	if !bytes.Equal(engineID, agentEngineID) {
		return a.buildReport(msgID, nil, agentEngineID, oidUnknownEngineIDs, a.stats.unknownEngineIDs.Add(1))
	}
	if u == nil {
		return a.buildReport(msgID, nil, agentEngineID, oidUnknownUserNames, a.stats.unknownUserNames.Add(1))
	}
	authBit := flags&0x01 != 0
	privBit := flags&0x02 != 0
	if u.level == "authNoPriv" || u.level == "authPriv" {
		if !authBit {
			return a.buildReport(msgID, nil, agentEngineID, oidUnsupportedSecLevels, a.stats.unsupportedSecLevels.Add(1))
		}
	}
	if u.level == "authPriv" && !privBit {
		return a.buildReport(msgID, nil, agentEngineID, oidUnsupportedSecLevels, a.stats.unsupportedSecLevels.Add(1))
	}
	if (authBit && u.authHashLen == 0) || (privBit && (!authBit || len(u.privKey) == 0)) {
		return a.buildReport(msgID, nil, agentEngineID, oidUnsupportedSecLevels, a.stats.unsupportedSecLevels.Add(1))
	}
	if authBit {
		if len(authParams) != u.authHashLen {
			return a.buildReport(msgID, nil, agentEngineID, oidWrongDigests, a.stats.wrongDigests.Add(1))
		}
		want, err := usmAuthDigest(u, pkt, authStart, authEnd)
		if err != nil || !hmac.Equal(want, authParams) {
			return a.buildReport(msgID, nil, agentEngineID, oidWrongDigests, a.stats.wrongDigests.Add(1))
		}
		// The message is authentic, so the notInTimeWindow Report is itself
		// authenticated: managers use its boots and time values to
		// resynchronise (RFC 3414 section 3.2 step 7).
		now := int64(a.engineTime())
		if boots != int64(a.boots) || engineTime < now-usmTimeWindow || engineTime > now+usmTimeWindow {
			return a.buildReport(msgID, u, agentEngineID, oidNotInTimeWindows, a.stats.notInTimeWindows.Add(1))
		}
	}
	msgData := children[3]
	var scoped []byte
	if privBit {
		if len(privParams) != 8 || msgData.tag != tagOctetString {
			return a.buildReport(msgID, nil, agentEngineID, oidDecryptionErrors, a.stats.decryptionErrors.Add(1))
		}
		iv := usmIV(uint32(boots), uint32(engineTime), privParams)
		scoped, err = usmDecrypt(u, pkt[msgData.contentStart:msgData.contentEnd], iv)
		if err != nil {
			return a.buildReport(msgID, nil, agentEngineID, oidDecryptionErrors, a.stats.decryptionErrors.Add(1))
		}
	} else {
		if msgData.tag != tagSequence {
			return nil
		}
		scoped = pkt[msgData.start:msgData.end]
	}
	scopedRoot, err := parseTLV(scoped, 0)
	if err != nil || scopedRoot.tag != tagSequence {
		if privBit {
			return a.buildReport(msgID, nil, agentEngineID, oidDecryptionErrors, a.stats.decryptionErrors.Add(1))
		}
		return nil
	}
	scopedChildren, err := parseChildren(scoped, scopedRoot)
	if err != nil || len(scopedChildren) < 3 {
		return nil
	}
	contextName := append([]byte(nil), scoped[scopedChildren[1].contentStart:scopedChildren[1].contentEnd]...)
	pduNode := scopedChildren[2]
	pduChildren, err := parseChildren(scoped, pduNode)
	if err != nil || len(pduChildren) < 4 {
		return nil
	}
	reqID, _ := decodeInt(scoped, pduChildren[0])
	errStatus, _ := decodeInt(scoped, pduChildren[1])
	errIndex, _ := decodeInt(scoped, pduChildren[2])
	vbChildren, err := parseChildren(scoped, pduChildren[3])
	if err != nil {
		return nil
	}
	var vbs []varbind
	for _, vb := range vbChildren {
		ch, err := parseChildren(scoped, vb)
		if err != nil || len(ch) < 2 {
			continue
		}
		oid, err := decodeOID(scoped, ch[0])
		if err != nil {
			continue
		}
		vb := varbind{oid: oid, rawTag: ch[1].tag}
		if ch[1].tag == tagOctetString {
			vb.rawData = append([]byte(nil), scoped[ch[1].contentStart:ch[1].contentEnd]...)
		}
		vbs = append(vbs, vb)
	}
	var data map[string]Value
	if dataFn != nil {
		data = dataFn()
	}
	keys := make([]string, 0, len(data))
	for k := range data {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var respVBs []varbind
	var respStatus, respIndex int64
	var echoVBs []byte
	switch pduNode.tag {
	case tagGetRequest:
		for _, vb := range vbs {
			if val, ok := data[vb.oid]; ok {
				respVBs = append(respVBs, varbind{oid: vb.oid, val: val})
			} else {
				respVBs = append(respVBs, varbind{oid: vb.oid, rawTag: tagNoSuchObject})
			}
		}
	case tagGetNextRequest:
		for _, vb := range vbs {
			next := ""
			for _, k := range keys {
				if oidGreater(k, vb.oid) {
					next = k
					break
				}
			}
			if next == "" {
				respVBs = append(respVBs, varbind{oid: vb.oid, rawTag: tagEndOfMibView})
			} else {
				respVBs = append(respVBs, varbind{oid: next, val: data[next]})
			}
		}
	case tagGetBulkRequest:
		nonRepeaters := int(errStatus)
		maxRep := int(errIndex)
		if maxRep < 1 {
			maxRep = 1
		}
		for i, vb := range vbs {
			if i < nonRepeaters {
				next := ""
				for _, k := range keys {
					if oidGreater(k, vb.oid) {
						next = k
						break
					}
				}
				if next == "" {
					respVBs = append(respVBs, varbind{oid: vb.oid, rawTag: tagEndOfMibView})
				} else {
					respVBs = append(respVBs, varbind{oid: next, val: data[next]})
				}
				continue
			}
			cur := vb.oid
			for r := 0; r < maxRep; r++ {
				next := ""
				for _, k := range keys {
					if oidGreater(k, cur) {
						next = k
						break
					}
				}
				if next == "" {
					respVBs = append(respVBs, varbind{oid: cur, rawTag: tagEndOfMibView})
					break
				}
				respVBs = append(respVBs, varbind{oid: next, val: data[next]})
				cur = next
			}
		}
	case tagSetRequest:
		// The agent is read-only: refuse with noAccess and return the
		// bindings unchanged.
		respStatus = 6
		if len(vbChildren) > 0 {
			respIndex = 1
		}
		echoVBs = scoped[pduChildren[3].start:pduChildren[3].end]
	default:
		return nil
	}
	// Build Response ScopedPDU.
	var pduBody []byte
	pduBody = append(pduBody, encodeInt(reqID)...)
	pduBody = append(pduBody, encodeInt(respStatus)...)
	pduBody = append(pduBody, encodeInt(respIndex)...)
	var vbList []byte
	for _, vb := range respVBs {
		oidEnc, _ := encodeOID(vb.oid)
		var valEnc []byte
		if vb.rawTag != 0 {
			valEnc = encodeTLVEmpty(vb.rawTag)
		} else {
			valEnc = encodeValue(vb.val)
		}
		vbList = append(vbList, encodeTLV(tagSequence, append(oidEnc, valEnc...))...)
	}
	if echoVBs != nil {
		pduBody = append(pduBody, echoVBs...)
	} else {
		pduBody = append(pduBody, encodeTLV(tagSequence, vbList)...)
	}
	pduEnc := encodeTLV(tagResponse, pduBody)
	scopedBody := append(encodeTLV(tagOctetString, agentEngineID), encodeTLV(tagOctetString, contextName)...)
	scopedBody = append(scopedBody, pduEnc...)
	scopedResp := encodeTLV(tagSequence, scopedBody)
	return a.buildResponse(msgID, u, agentEngineID, scopedResp, authBit, privBit)
}

func encodeTLVEmpty(tag byte) []byte { return []byte{tag, 0} }

func encodeValue(v Value) []byte {
	switch v.Tag {
	case tagOctetString:
		return encodeTLV(tagOctetString, []byte(v.Str))
	case tagInteger:
		return encodeInt(v.Int)
	case tagCounter32, tagGauge32, tagCounter64, tagTimeTicks:
		return encodeUint(v.Tag, v.Uint)
	case tagNull:
		return encodeTLV(tagNull, nil)
	default:
		return encodeInt(v.Int)
	}
}

func oidGreater(a, b string) bool {
	pa := strings.Split(strings.TrimPrefix(a, "."), ".")
	pb := strings.Split(strings.TrimPrefix(b, "."), ".")
	for i := 0; i < len(pa) && i < len(pb); i++ {
		if pa[i] == pb[i] {
			continue
		}
		var ai, bi uint64
		fmt.Sscanf(pa[i], "%d", &ai)
		fmt.Sscanf(pb[i], "%d", &bi)
		if ai != bi {
			return ai > bi
		}
		return pa[i] > pb[i]
	}
	return len(pa) > len(pb)
}

func (a *Agent) nextSalt() []byte {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.salt
	a.salt++
	out := make([]byte, 8)
	binary.BigEndian.PutUint64(out, s)
	return out
}

// engineTime returns snmpEngineTime: seconds since the agent was created.
func (a *Agent) engineTime() uint32 {
	secs := int64(time.Since(a.started) / time.Second)
	if secs < 0 {
		return 0
	}
	if secs > 2147483647 {
		return 2147483647
	}
	return uint32(secs)
}

// buildResponse wraps a ScopedPDU in an SNMPv3 message. u may be nil for an
// unauthenticated message.
func (a *Agent) buildResponse(msgID int64, u *usmUser, engineID, scoped []byte, authBit, privBit bool) []byte {
	if u == nil && (authBit || privBit) {
		return nil
	}
	now := a.engineTime()
	var flags byte
	if authBit {
		flags |= 0x01
	}
	if privBit {
		flags |= 0x02
	}
	var msgData []byte
	var privParams []byte
	if privBit {
		privParams = a.nextSalt()
		iv := usmIV(a.boots, now, privParams)
		enc, err := usmEncrypt(u, scoped, iv)
		if err != nil {
			return nil
		}
		msgData = encodeTLV(tagOctetString, enc)
	} else {
		msgData = scoped
	}
	authLen := 0
	userName := ""
	if u != nil {
		userName = u.name
	}
	if authBit {
		authLen = u.authHashLen
	}
	authPlaceholder := make([]byte, authLen)
	var secBody []byte
	secBody = append(secBody, encodeTLV(tagOctetString, engineID)...)
	secBody = append(secBody, encodeInt(int64(a.boots))...)
	secBody = append(secBody, encodeInt(int64(now))...)
	secBody = append(secBody, encodeTLV(tagOctetString, []byte(userName))...)
	secBody = append(secBody, encodeTLV(tagOctetString, authPlaceholder)...)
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
	if authBit {
		// Locate auth parameters in the encoded message and compute HMAC.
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
			return nil
		}
		copy(raw[authStart:authEnd], digest)
	}
	return raw
}

// buildReport builds a Report PDU carrying one usmStats counter. With a user
// the Report is sent at authNoPriv, otherwise unauthenticated.
func (a *Agent) buildReport(msgID int64, u *usmUser, engineID []byte, oid string, counter uint32) []byte {
	var pduBody []byte
	pduBody = append(pduBody, encodeInt(msgID)...)
	pduBody = append(pduBody, encodeInt(0)...)
	pduBody = append(pduBody, encodeInt(0)...)
	oidEnc, _ := encodeOID(oid)
	vb := append(oidEnc, encodeUint(tagCounter32, uint64(counter))...)
	vbList := encodeTLV(tagSequence, encodeTLV(tagSequence, vb))
	pduBody = append(pduBody, vbList...)
	pdu := encodeTLV(tagReport, pduBody)
	scopedBody := append(encodeTLV(tagOctetString, engineID), encodeTLV(tagOctetString, nil)...)
	scopedBody = append(scopedBody, pdu...)
	return a.buildResponse(msgID, u, engineID, encodeTLV(tagSequence, scopedBody), u != nil, false)
}
