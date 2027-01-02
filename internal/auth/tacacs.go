package auth

import (
	"crypto/md5"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
)

// RFC 8907 constants. ASCII login uses minor version 0.
const (
	tacacsVersion = 0xc0
	tacacsAuth    = 0x01
	tacacsLogin   = 0x01
	tacacsASCII   = 0x01
	tacacsService = 0x01

	tacacsFlagUnencrypted = 0x01

	tacacsStatusPass    = 0x01
	tacacsStatusFail    = 0x02
	tacacsStatusGetData = 0x03
	tacacsStatusGetUser = 0x04
	tacacsStatusGetPass = 0x05
	tacacsStatusRestart = 0x06
	tacacsStatusError   = 0x07
	tacacsStatusFollow  = 0x21

	tacacsHeaderLen    = 12
	tacacsReplyFixed   = 6
	tacacsMaxReplyBody = 1 << 16
	tacacsMaxRounds    = 4
)

// tacacsObfuscate XORs body with the RFC 8907 section 4.5 pseudo-pad. The
// same operation obfuscates and de-obfuscates.
func tacacsObfuscate(secret []byte, version, seq byte, session uint32, body []byte) []byte {
	var sid [4]byte
	binary.BigEndian.PutUint32(sid[:], session)
	out := make([]byte, len(body))
	var prev []byte
	for off := 0; off < len(body); off += md5.Size {
		h := md5.New()
		h.Write(sid[:])
		h.Write(secret)
		h.Write([]byte{version, seq})
		h.Write(prev)
		prev = h.Sum(nil)
		for i := 0; i < md5.Size && off+i < len(body); i++ {
			out[off+i] = body[off+i] ^ prev[i]
		}
	}
	return out
}

func tacacsHeader(seq byte, session uint32, bodyLen int) []byte {
	h := make([]byte, tacacsHeaderLen)
	h[0] = tacacsVersion
	h[1] = tacacsAuth
	h[2] = seq
	h[3] = 0
	binary.BigEndian.PutUint32(h[4:8], session)
	binary.BigEndian.PutUint32(h[8:12], uint32(bodyLen))
	return h
}

type tacacsReply struct {
	status byte
	msg    string
	data   []byte
}

// readTACACSReply reads one authentication REPLY for the session and checks
// every header field before the body is de-obfuscated and parsed.
func readTACACSReply(r io.Reader, secret []byte, session uint32, seq byte) (tacacsReply, error) {
	header := make([]byte, tacacsHeaderLen)
	if _, err := io.ReadFull(r, header); err != nil {
		return tacacsReply{}, fmt.Errorf("tacacs: reading reply header: %w", err)
	}
	if header[0] != tacacsVersion {
		return tacacsReply{}, fmt.Errorf("tacacs: unexpected version 0x%02x", header[0])
	}
	if header[1] != tacacsAuth {
		return tacacsReply{}, fmt.Errorf("tacacs: unexpected packet type %d", header[1])
	}
	if header[2] != seq {
		return tacacsReply{}, fmt.Errorf("tacacs: unexpected sequence number %d", header[2])
	}
	if header[3]&tacacsFlagUnencrypted != 0 {
		return tacacsReply{}, errors.New("tacacs: server sent an unobfuscated reply")
	}
	if binary.BigEndian.Uint32(header[4:8]) != session {
		return tacacsReply{}, errors.New("tacacs: session id mismatch")
	}
	bodyLen := binary.BigEndian.Uint32(header[8:12])
	if bodyLen < tacacsReplyFixed || bodyLen > tacacsMaxReplyBody {
		return tacacsReply{}, fmt.Errorf("tacacs: invalid body length %d", bodyLen)
	}
	body := make([]byte, bodyLen)
	if _, err := io.ReadFull(r, body); err != nil {
		return tacacsReply{}, fmt.Errorf("tacacs: reading reply body: %w", err)
	}
	body = tacacsObfuscate(secret, header[0], header[2], session, body)
	msgLen := int(binary.BigEndian.Uint16(body[2:4]))
	dataLen := int(binary.BigEndian.Uint16(body[4:6]))
	if tacacsReplyFixed+msgLen+dataLen != len(body) {
		return tacacsReply{}, errors.New("tacacs: reply field lengths do not match the packet length (shared secret mismatch?)")
	}
	return tacacsReply{
		status: body[0],
		msg:    string(body[tacacsReplyFixed : tacacsReplyFixed+msgLen]),
		data:   body[tacacsReplyFixed+msgLen:],
	}, nil
}

func tacacsSend(w io.Writer, secret []byte, seq byte, session uint32, body []byte) error {
	pkt := append(tacacsHeader(seq, session, len(body)), tacacsObfuscate(secret, tacacsVersion, seq, session, body)...)
	_, err := w.Write(pkt)
	return err
}

func tacacsContinue(userMsg string) []byte {
	cont := make([]byte, 5+len(userMsg))
	binary.BigEndian.PutUint16(cont[0:2], uint16(len(userMsg)))
	copy(cont[5:], userMsg)
	return cont
}

func tacacsAuthenticate(srv config.AuthServer, user, pass string) ([]string, error) {
	secret := []byte(srv.Secret)
	if len(secret) == 0 {
		return nil, errors.New("tacacs: server has no shared secret")
	}
	if len(user) == 0 || len(user) > 255 {
		return nil, errors.New("tacacs: username must be 1..255 bytes")
	}
	if len(pass) > 0xffff {
		return nil, errors.New("tacacs: password too long")
	}
	port := srv.Port
	if port == 0 {
		port = 49
	}
	timeout := time.Duration(srv.Timeout) * time.Second
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(srv.Host, fmt.Sprintf("%d", port)), timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	var sidBytes [4]byte
	if _, err := rand.Read(sidBytes[:]); err != nil {
		return nil, err
	}
	session := binary.BigEndian.Uint32(sidBytes[:])
	portName := "arca-fw"
	remAddr := "0.0.0.0"
	body := make([]byte, 8+len(user)+len(portName)+len(remAddr))
	body[0] = tacacsLogin
	body[1] = 1
	body[2] = tacacsASCII
	body[3] = tacacsService
	body[4] = byte(len(user))
	body[5] = byte(len(portName))
	body[6] = byte(len(remAddr))
	body[7] = 0
	pos := 8
	pos += copy(body[pos:], user)
	pos += copy(body[pos:], portName)
	copy(body[pos:], remAddr)
	seq := byte(1)
	if err := tacacsSend(conn, secret, seq, session, body); err != nil {
		return nil, err
	}
	for i := 0; i < tacacsMaxRounds; i++ {
		reply, err := readTACACSReply(conn, secret, session, seq+1)
		if err != nil {
			return nil, err
		}
		seq += 2
		switch reply.status {
		case tacacsStatusPass:
			return strings.Fields(reply.msg + " " + string(reply.data)), nil
		case tacacsStatusFail:
			return nil, errors.New("tacacs: authentication failed")
		case tacacsStatusGetPass:
			if err := tacacsSend(conn, secret, seq, session, tacacsContinue(pass)); err != nil {
				return nil, err
			}
		case tacacsStatusGetUser:
			if err := tacacsSend(conn, secret, seq, session, tacacsContinue(user)); err != nil {
				return nil, err
			}
		case tacacsStatusGetData:
			return nil, errors.New("tacacs: server requested additional data, which is not supported")
		case tacacsStatusError:
			return nil, errors.New("tacacs: server reported an error")
		case tacacsStatusRestart, tacacsStatusFollow:
			return nil, fmt.Errorf("tacacs: unsupported reply status 0x%02x", reply.status)
		default:
			return nil, fmt.Errorf("tacacs: unknown reply status 0x%02x", reply.status)
		}
	}
	return nil, errors.New("tacacs: authentication incomplete")
}
