package auth

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/akam1o/arca-firewall/internal/config"
)

const (
	tacacsVersion = 0xc0
	tacacsAuth    = 0x01
	tacacsLogin   = 0x01
	tacacsASCII   = 0x01
	tacacsService = 0x01
)

func tacacsHeader(seq byte, session uint32, bodyLen int) []byte {
	h := make([]byte, 12)
	h[0] = tacacsVersion
	h[1] = tacacsAuth
	h[2] = seq
	h[3] = 0
	binary.BigEndian.PutUint32(h[4:8], session)
	binary.BigEndian.PutUint32(h[8:12], uint32(bodyLen))
	return h
}

func readTACACSReply(r io.Reader) (byte, string, []byte, error) {
	header := make([]byte, 12)
	if _, err := io.ReadFull(r, header); err != nil {
		return 0, "", nil, err
	}
	if header[0] != tacacsVersion || header[1] != tacacsAuth {
		return 0, "", nil, fmt.Errorf("tacacs: invalid header")
	}
	bodyLen := int(binary.BigEndian.Uint32(header[8:12]))
	if bodyLen < 6 || bodyLen > 1<<20 {
		return 0, "", nil, fmt.Errorf("tacacs: invalid body length %d", bodyLen)
	}
	body := make([]byte, bodyLen)
	if _, err := io.ReadFull(r, body); err != nil {
		return 0, "", nil, err
	}
	status := body[0]
	msgLen := int(binary.BigEndian.Uint16(body[2:4]))
	dataLen := int(binary.BigEndian.Uint16(body[4:6]))
	if 6+msgLen+dataLen > len(body) {
		return 0, "", nil, fmt.Errorf("tacacs: invalid message lengths")
	}
	msg := string(body[6 : 6+msgLen])
	data := body[6+msgLen : 6+msgLen+dataLen]
	return status, msg, data, nil
}

func tacacsSend(w io.Writer, seq byte, session uint32, body []byte) error {
	if _, err := w.Write(tacacsHeader(seq, session, len(body))); err != nil {
		return err
	}
	_, err := w.Write(body)
	return err
}

func tacacsAuthenticate(srv config.AuthServer, user, pass string) ([]string, error) {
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
	_, _ = rand.Read(sidBytes[:])
	session := binary.BigEndian.Uint32(sidBytes[:])
	portName := "arca-fw"
	remAddr := "0.0.0.0"
	body := make([]byte, 6+len(user)+len(portName)+len(remAddr))
	body[0] = tacacsLogin
	body[1] = 1
	body[2] = tacacsASCII
	body[3] = tacacsService
	body[4] = byte(len(user))
	body[5] = byte(len(portName) + len(remAddr))
	pos := 6
	copy(body[pos:], user)
	pos += len(user)
	copy(body[pos:], portName)
	pos += len(portName)
	copy(body[pos:], remAddr)
	if err := tacacsSend(conn, 1, session, body); err != nil {
		return nil, err
	}
	seq := byte(2)
	for i := 0; i < 4; i++ {
		status, msg, data, err := readTACACSReply(conn)
		if err != nil {
			return nil, err
		}
		switch status {
		case 1: // PASS
			var groups []string
			for _, tok := range strings.Fields(msg + " " + string(data)) {
				if tok != "" {
					groups = append(groups, tok)
				}
			}
			return groups, nil
		case 2: // FAIL
			return nil, fmt.Errorf("tacacs: authentication failed: %s", msg)
		case 3: // GETDATA (password)
			cont := make([]byte, 4+len(pass))
			binary.BigEndian.PutUint16(cont[0:2], 0)
			binary.BigEndian.PutUint16(cont[2:4], uint16(len(pass)))
			copy(cont[4:], pass)
			seq += 2
			if err := tacacsSend(conn, seq, session, cont); err != nil {
				return nil, err
			}
		case 4: // GETUSER
			cont := make([]byte, 4+len(user))
			binary.BigEndian.PutUint16(cont[0:2], 0)
			binary.BigEndian.PutUint16(cont[2:4], uint16(len(user)))
			copy(cont[4:], user)
			seq += 2
			if err := tacacsSend(conn, seq, session, cont); err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("tacacs: status %d: %s", status, msg)
		}
	}
	return nil, fmt.Errorf("tacacs: authentication incomplete")
}
