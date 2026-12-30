package snmp

import (
	"fmt"
	"strconv"
	"strings"
)

const (
	tagInteger        = 0x02
	tagOctetString    = 0x04
	tagNull           = 0x05
	tagOID            = 0x06
	tagSequence       = 0x30
	tagIPAddress      = 0x40
	tagCounter32      = 0x41
	tagGauge32        = 0x42
	tagTimeTicks      = 0x43
	tagOpaque         = 0x44
	tagCounter64      = 0x46
	tagNoSuchObject   = 0x80
	tagNoSuchInstance = 0x81
	tagEndOfMibView   = 0x82
	tagGetRequest     = 0xa0
	tagGetNextRequest = 0xa1
	tagResponse       = 0xa2
	tagSetRequest     = 0xa3
	tagGetBulkRequest = 0xa5
	tagReport         = 0xa8
)

type berNode struct {
	tag          byte
	start        int
	contentStart int
	contentEnd   int
	end          int
}

func parseTLV(data []byte, pos int) (berNode, error) {
	if pos < 0 || pos >= len(data) {
		return berNode{}, fmt.Errorf("ber: unexpected end")
	}
	tag := data[pos]
	p := pos + 1
	if p >= len(data) {
		return berNode{}, fmt.Errorf("ber: missing length")
	}
	l := int(data[p])
	p++
	if l&0x80 != 0 {
		n := l & 0x7f
		if n == 0 || n > 4 || p+n > len(data) {
			return berNode{}, fmt.Errorf("ber: invalid long length")
		}
		l = 0
		for i := 0; i < n; i++ {
			l = (l << 8) | int(data[p+i])
		}
		p += n
	}
	if l < 0 || p+l > len(data) {
		return berNode{}, fmt.Errorf("ber: length out of range")
	}
	return berNode{tag: tag, start: pos, contentStart: p, contentEnd: p + l, end: p + l}, nil
}

func parseChildren(data []byte, n berNode) ([]berNode, error) {
	if n.tag&0x20 == 0 {
		return nil, fmt.Errorf("ber: not constructed")
	}
	var out []berNode
	pos := n.contentStart
	for pos < n.contentEnd {
		ch, err := parseTLV(data, pos)
		if err != nil {
			return nil, err
		}
		if ch.end > n.contentEnd {
			return nil, fmt.Errorf("ber: child exceeds parent")
		}
		out = append(out, ch)
		pos = ch.end
	}
	return out, nil
}

func encodeLength(n int) []byte {
	if n < 128 {
		return []byte{byte(n)}
	}
	var b []byte
	for x := n; x > 0; x >>= 8 {
		b = append([]byte{byte(x & 0xff)}, b...)
	}
	return append([]byte{byte(0x80 | len(b))}, b...)
}

func encodeTLV(tag byte, content []byte) []byte {
	out := []byte{tag}
	out = append(out, encodeLength(len(content))...)
	out = append(out, content...)
	return out
}

func encodeInt(v int64) []byte {
	if v == 0 {
		return encodeTLV(tagInteger, []byte{0})
	}
	var b []byte
	neg := v < 0
	u := uint64(v)
	for u > 0 {
		b = append([]byte{byte(u & 0xff)}, b...)
		u >>= 8
	}
	if !neg && b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return encodeTLV(tagInteger, b)
}

func encodeUint(tag byte, v uint64) []byte {
	if v == 0 {
		return encodeTLV(tag, []byte{0})
	}
	var b []byte
	for x := v; x > 0; x >>= 8 {
		b = append([]byte{byte(x & 0xff)}, b...)
	}
	if b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return encodeTLV(tag, b)
}

func decodeInt(data []byte, n berNode) (int64, error) {
	if n.tag != tagInteger && n.tag != tagCounter32 && n.tag != tagGauge32 && n.tag != tagTimeTicks && n.tag != tagCounter64 {
		return 0, fmt.Errorf("ber: not integer tag 0x%x", n.tag)
	}
	content := data[n.contentStart:n.contentEnd]
	if len(content) == 0 {
		return 0, fmt.Errorf("ber: empty integer")
	}
	var v int64
	if n.tag == tagCounter32 || n.tag == tagGauge32 || n.tag == tagTimeTicks || n.tag == tagCounter64 {
		var u uint64
		for _, b := range content {
			u = (u << 8) | uint64(b)
		}
		return int64(u), nil
	}
	v = int64(int8(content[0]))
	for _, b := range content[1:] {
		v = (v << 8) | int64(b)
	}
	return v, nil
}

func decodeOID(data []byte, n berNode) (string, error) {
	if n.tag != tagOID {
		return "", fmt.Errorf("ber: not OID")
	}
	content := data[n.contentStart:n.contentEnd]
	if len(content) == 0 {
		return "", fmt.Errorf("ber: empty OID")
	}
	var parts []string
	first := int(content[0])
	parts = append(parts, strconv.Itoa(first/40), strconv.Itoa(first%40))
	var cur uint64
	for _, b := range content[1:] {
		cur = (cur << 7) | uint64(b&0x7f)
		if b&0x80 == 0 {
			parts = append(parts, strconv.FormatUint(cur, 10))
			cur = 0
		}
	}
	return strings.Join(parts, "."), nil
}

func encodeOID(oid string) ([]byte, error) {
	parts := strings.Split(strings.TrimPrefix(oid, "."), ".")
	if len(parts) < 2 {
		return nil, fmt.Errorf("invalid OID %q", oid)
	}
	var nums []uint64
	for _, p := range parts {
		v, err := strconv.ParseUint(p, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid OID %q", oid)
		}
		nums = append(nums, v)
	}
	if nums[0] > 2 || nums[1] >= 40 && nums[0] < 2 {
		return nil, fmt.Errorf("invalid OID %q", oid)
	}
	var content []byte
	content = append(content, byte(nums[0]*40+nums[1]))
	for _, v := range nums[2:] {
		if v == 0 {
			content = append(content, 0)
			continue
		}
		var tmp []byte
		for x := v; x > 0; x >>= 7 {
			tmp = append([]byte{byte(x & 0x7f)}, tmp...)
		}
		for i := 0; i < len(tmp)-1; i++ {
			tmp[i] |= 0x80
		}
		content = append(content, tmp...)
	}
	return encodeTLV(tagOID, content), nil
}
