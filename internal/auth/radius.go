package auth

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
)

const (
	radiusAccessRequest   = 1
	radiusAccessAccept    = 2
	radiusAccessReject    = 3
	radiusAccessChallenge = 11

	radiusAttrUserName             = 1
	radiusAttrUserPassword         = 2
	radiusAttrFilterID             = 11
	radiusAttrClass                = 25
	radiusAttrNASIdentifier        = 32
	radiusAttrMessageAuthenticator = 80

	radiusHeaderLen = 20
	radiusMaxPacket = 4096
)

func radiusEncryptPassword(secret []byte, requestAuth []byte, password string) []byte {
	p := []byte(password)
	if len(p)%16 != 0 {
		p = append(p, make([]byte, 16-len(p)%16)...)
	}
	if len(p) == 0 {
		p = make([]byte, 16)
	}
	out := make([]byte, len(p))
	prev := requestAuth
	for i := 0; i < len(p); i += 16 {
		h := md5.New()
		h.Write(secret)
		h.Write(prev)
		b := h.Sum(nil)
		for j := 0; j < 16; j++ {
			out[i+j] = p[i+j] ^ b[j]
		}
		prev = out[i : i+16]
	}
	return out
}

func radiusAttr(code byte, val []byte) []byte {
	out := make([]byte, 2+len(val))
	out[0] = code
	out[1] = byte(len(out))
	copy(out[2:], val)
	return out
}

// radiusMessageAuthenticator returns HMAC-MD5 over pkt with the 16 octets at
// maOffset treated as zero and the authenticator field replaced by
// requestAuth (RFC 3579 section 3.2).
func radiusMessageAuthenticator(secret, pkt, requestAuth []byte, maOffset int) []byte {
	mac := hmac.New(md5.New, secret)
	mac.Write(pkt[:4])
	mac.Write(requestAuth)
	mac.Write(pkt[radiusHeaderLen:maOffset])
	mac.Write(make([]byte, md5.Size))
	mac.Write(pkt[maOffset+md5.Size:])
	return mac.Sum(nil)
}

// radiusBuildRequest builds an Access-Request carrying Message-Authenticator
// as its first attribute.
func radiusBuildRequest(secret, requestAuth []byte, id byte, user, pass string) []byte {
	var attrs []byte
	attrs = append(attrs, radiusAttr(radiusAttrMessageAuthenticator, make([]byte, md5.Size))...)
	attrs = append(attrs, radiusAttr(radiusAttrUserName, []byte(user))...)
	attrs = append(attrs, radiusAttr(radiusAttrUserPassword, radiusEncryptPassword(secret, requestAuth, pass))...)
	attrs = append(attrs, radiusAttr(radiusAttrNASIdentifier, []byte("arca-firewall"))...)
	pkt := make([]byte, radiusHeaderLen+len(attrs))
	pkt[0] = radiusAccessRequest
	pkt[1] = id
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	copy(pkt[4:radiusHeaderLen], requestAuth)
	copy(pkt[radiusHeaderLen:], attrs)
	maOffset := radiusHeaderLen + 2
	copy(pkt[maOffset:], radiusMessageAuthenticator(secret, pkt, requestAuth, maOffset))
	return pkt
}

// radiusVerifyResponse authenticates a reply to the request identified by id
// and requestAuth. It requires a valid Response Authenticator and a valid
// Message-Authenticator attribute, and returns the reply code and the group
// names carried in Filter-Id and Class.
func radiusVerifyResponse(secret, requestAuth []byte, id byte, resp []byte) (byte, []string, error) {
	if len(resp) < radiusHeaderLen {
		return 0, nil, errors.New("radius: short response")
	}
	respLen := int(binary.BigEndian.Uint16(resp[2:4]))
	if respLen < radiusHeaderLen || respLen > len(resp) || respLen > radiusMaxPacket {
		return 0, nil, errors.New("radius: invalid length")
	}
	resp = resp[:respLen]
	if resp[1] != id {
		return 0, nil, errors.New("radius: response id mismatch")
	}
	h := md5.New()
	h.Write(resp[:4])
	h.Write(requestAuth)
	h.Write(resp[radiusHeaderLen:])
	h.Write(secret)
	if !hmac.Equal(h.Sum(nil), resp[4:radiusHeaderLen]) {
		return 0, nil, errors.New("radius: invalid response authenticator")
	}
	var groups []string
	maOffset := 0
	for pos := radiusHeaderLen; pos < respLen; {
		if pos+2 > respLen {
			return 0, nil, errors.New("radius: malformed attribute")
		}
		l := int(resp[pos+1])
		if l < 2 || pos+l > respLen {
			return 0, nil, errors.New("radius: malformed attribute")
		}
		val := resp[pos+2 : pos+l]
		switch resp[pos] {
		case radiusAttrMessageAuthenticator:
			if len(val) != md5.Size || maOffset != 0 {
				return 0, nil, errors.New("radius: malformed Message-Authenticator")
			}
			maOffset = pos + 2
		case radiusAttrFilterID, radiusAttrClass:
			groups = append(groups, strings.FieldsFunc(string(val), func(r rune) bool { return r == ',' || r == ' ' || r == '\t' })...)
		}
		pos += l
	}
	if maOffset == 0 {
		return 0, nil, errors.New("radius: response has no Message-Authenticator")
	}
	if !hmac.Equal(radiusMessageAuthenticator(secret, resp, requestAuth, maOffset), resp[maOffset:maOffset+md5.Size]) {
		return 0, nil, errors.New("radius: invalid Message-Authenticator")
	}
	return resp[0], groups, nil
}

func radiusAuthenticate(srv config.AuthServer, user, pass string) ([]string, error) {
	secret := []byte(srv.Secret)
	if len(secret) == 0 {
		return nil, errors.New("radius: server has no shared secret")
	}
	if len(user) == 0 || len(user) > 253 {
		return nil, errors.New("radius: username must be 1..253 bytes")
	}
	if len(pass) > 128 {
		return nil, errors.New("radius: password too long")
	}
	auth := make([]byte, 16)
	if _, err := rand.Read(auth); err != nil {
		return nil, err
	}
	var idByte [1]byte
	if _, err := rand.Read(idByte[:]); err != nil {
		return nil, err
	}
	id := idByte[0]
	pkt := radiusBuildRequest(secret, auth, id, user, pass)
	timeout := time.Duration(srv.Timeout) * time.Second
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	port := srv.Port
	if port == 0 {
		port = 1812
	}
	conn, err := net.DialTimeout("udp", net.JoinHostPort(srv.Host, fmt.Sprintf("%d", port)), timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(pkt); err != nil {
		return nil, err
	}
	// Replies that fail authentication are discarded and the wait continues
	// until the deadline, so a forged reply cannot pre-empt the real one.
	buf := make([]byte, radiusMaxPacket+1)
	var discarded error
	for {
		n, err := conn.Read(buf)
		if err != nil {
			if discarded != nil {
				return nil, fmt.Errorf("radius: no valid response: %w", discarded)
			}
			return nil, err
		}
		code, groups, err := radiusVerifyResponse(secret, auth, id, buf[:n])
		if err != nil {
			discarded = err
			continue
		}
		switch code {
		case radiusAccessAccept:
			return groups, nil
		case radiusAccessReject:
			return nil, errors.New("radius: access rejected")
		case radiusAccessChallenge:
			return nil, errors.New("radius: access challenge is not supported")
		default:
			return nil, fmt.Errorf("radius: unexpected code %d", code)
		}
	}
}
