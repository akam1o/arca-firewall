package snmp

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash"
	"strings"
	"sync/atomic"

	"github.com/akam1o/arca-firewall/internal/config"
)

type usmUser struct {
	name        string
	authProto   string
	authKey     []byte
	privKey     []byte
	level       string
	authHashLen int
	// source is the configuration the keys were derived from.
	source config.SNMPUser
}

func snmpHash(protocol string) func() hash.Hash {
	switch strings.ToUpper(protocol) {
	case "SHA-256":
		return sha256.New
	default:
		return sha1.New
	}
}

// usmKeyDerivations counts password-to-key expansions. Each one hashes 1 MiB,
// so they are done when users are configured and never per packet.
var usmKeyDerivations atomic.Uint64

// usmAuthTagLen returns the msgAuthenticationParameters length: 12 octets for
// HMAC-SHA-96 (RFC 3414) and 24 for HMAC-SHA-256-192 (RFC 7860).
func usmAuthTagLen(protocol string) int {
	switch strings.ToUpper(protocol) {
	case "SHA-256":
		return 24
	default:
		return 12
	}
}

func passwordToKey(h func() hash.Hash, password string) []byte {
	usmKeyDerivations.Add(1)
	pw := []byte(password)
	if len(pw) == 0 {
		pw = []byte{0}
	}
	hasher := h()
	pos := 0
	remaining := 1048576
	buf := make([]byte, 4096)
	for remaining > 0 {
		n := len(buf)
		if n > remaining {
			n = remaining
		}
		for i := 0; i < n; i++ {
			buf[i] = pw[pos%len(pw)]
			pos++
		}
		hasher.Write(buf[:n])
		remaining -= n
	}
	return hasher.Sum(nil)
}

func localizeKey(h func() hash.Hash, password string, engineID []byte) []byte {
	ku := passwordToKey(h, password)
	hasher := h()
	hasher.Write(ku)
	hasher.Write(engineID)
	hasher.Write(ku)
	return hasher.Sum(nil)
}

func buildUSMUser(name string, u *config.SNMPUser, engineID []byte) (*usmUser, error) {
	if u == nil {
		return nil, fmt.Errorf("snmp user %q not found", name)
	}
	authProto := strings.ToUpper(u.AuthProtocol)
	if authProto == "" {
		authProto = "SHA"
	}
	privProto := strings.ToUpper(u.PrivProtocol)
	if privProto == "" {
		privProto = "AES"
	}
	level := u.SecurityLevel
	if level == "" {
		if privProto == "AES" && u.PrivPassword != "" {
			level = "authPriv"
		} else if authProto != "NONE" && u.AuthPassword != "" {
			level = "authNoPriv"
		} else {
			level = "noAuthNoPriv"
		}
	}
	out := &usmUser{name: name, authProto: authProto, level: level, source: *u}
	if authProto != "NONE" && u.AuthPassword != "" {
		h := snmpHash(authProto)
		out.authKey = localizeKey(h, u.AuthPassword, engineID)
		out.authHashLen = usmAuthTagLen(authProto)
	}
	if privProto == "AES" && u.PrivPassword != "" {
		h := snmpHash(authProto)
		key := localizeKey(h, u.PrivPassword, engineID)
		if len(key) < 16 {
			return nil, fmt.Errorf("snmp user %q privacy key too short", name)
		}
		out.privKey = key[:16]
	}
	return out, nil
}

func usmAuthDigest(u *usmUser, raw []byte, authStart, authEnd int) ([]byte, error) {
	if u.authHashLen == 0 {
		return nil, fmt.Errorf("snmp user has no auth key")
	}
	h := snmpHash(u.authProto)
	mac := hmac.New(h, u.authKey)
	tmp := append([]byte(nil), raw...)
	for i := authStart; i < authEnd; i++ {
		tmp[i] = 0
	}
	mac.Write(tmp)
	return mac.Sum(nil)[:u.authHashLen], nil
}

func usmEncrypt(u *usmUser, plaintext, iv []byte) ([]byte, error) {
	block, err := aes.NewCipher(u.privKey)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(plaintext))
	stream := cipher.NewCFBEncrypter(block, iv)
	stream.XORKeyStream(out, plaintext)
	return out, nil
}

func usmDecrypt(u *usmUser, ciphertext, iv []byte) ([]byte, error) {
	block, err := aes.NewCipher(u.privKey)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(ciphertext))
	stream := cipher.NewCFBDecrypter(block, iv)
	stream.XORKeyStream(out, ciphertext)
	return out, nil
}

func usmIV(boots, engineTime uint32, salt []byte) []byte {
	iv := make([]byte, 16)
	binary.BigEndian.PutUint32(iv[0:4], boots)
	binary.BigEndian.PutUint32(iv[4:8], engineTime)
	copy(iv[8:16], salt)
	return iv
}

func parseEngineIDHex(s string) ([]byte, error) {
	if strings.TrimSpace(s) == "" {
		return hex.DecodeString("80001f8880a1b2c3d4e5f6")
	}
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, err
	}
	if len(b) < 5 || len(b) > 32 {
		return nil, fmt.Errorf("engine id must be 5..32 bytes")
	}
	return b, nil
}
