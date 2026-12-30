package auth

import (
	"crypto/md5"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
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

func radiusAuthenticate(srv config.AuthServer, user, pass string) ([]string, error) {
	secret := []byte(srv.Secret)
	auth := make([]byte, 16)
	if _, err := rand.Read(auth); err != nil {
		return nil, err
	}
	id := auth[0]
	var attrs []byte
	attrs = append(attrs, radiusAttr(1, []byte(user))...)
	attrs = append(attrs, radiusAttr(2, radiusEncryptPassword(secret, auth, pass))...)
	attrs = append(attrs, radiusAttr(32, []byte("arca-firewall"))...)
	length := 20 + len(attrs)
	pkt := make([]byte, length)
	pkt[0] = 1 // Access-Request
	pkt[1] = id
	binary.BigEndian.PutUint16(pkt[2:4], uint16(length))
	copy(pkt[4:20], auth)
	copy(pkt[20:], attrs)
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
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	if n < 20 {
		return nil, fmt.Errorf("radius: short response")
	}
	resp := buf[:n]
	if resp[0] != 2 && resp[0] != 3 {
		return nil, fmt.Errorf("radius: unexpected code %d", resp[0])
	}
	if resp[1] != id {
		return nil, fmt.Errorf("radius: response id mismatch")
	}
	respLen := int(binary.BigEndian.Uint16(resp[2:4]))
	if respLen > n || respLen < 20 {
		return nil, fmt.Errorf("radius: invalid length")
	}
	h := md5.New()
	h.Write(resp[:4])
	h.Write(auth)
	h.Write(resp[20:respLen])
	h.Write(secret)
	want := h.Sum(nil)
	for i := 0; i < 16; i++ {
		if want[i] != resp[4+i] {
			return nil, fmt.Errorf("radius: invalid response authenticator")
		}
	}
	if resp[0] == 3 {
		return nil, fmt.Errorf("radius: access rejected")
	}
	var groups []string
	pos := 20
	for pos+2 <= respLen {
		code := resp[pos]
		l := int(resp[pos+1])
		if l < 2 || pos+l > respLen {
			break
		}
		val := string(resp[pos+2 : pos+l])
		if code == 11 || code == 25 {
			for _, g := range strings.FieldsFunc(val, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
				if g != "" {
					groups = append(groups, g)
				}
			}
		}
		pos += l
	}
	return groups, nil
}
