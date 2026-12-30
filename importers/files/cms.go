package files

import "bytes"

// maxBERDepth is far more than a signed file nests.
const maxBERDepth = 32

var (
	oidSignedDER = []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02}
	oidDataDER   = []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01}
)

// readBER takes the first element off b: its identifier, its content, and what follows it. Signed files come as BER too, with lengths
// left open, which encoding/asn1 doesn't read. Each byte is looked at once per level that is opened.
func readBER(b []byte, depth int) (tag byte, body, rest []byte, ok bool) {
	if len(b) < 2 || depth > maxBERDepth || b[0]&0x1f == 0x1f { // no long tag numbers in what is read here
		return 0, nil, nil, false
	}
	tag, b = b[0], b[1:]
	n := int(b[0])
	b = b[1:]
	switch {
	case n == 0x80: // up to an empty element
		if tag&0x20 == 0 {
			return 0, nil, nil, false
		}
		start := b
		for !bytes.HasPrefix(b, []byte{0, 0}) {
			if _, _, b, ok = readBER(b, depth+1); !ok {
				return 0, nil, nil, false
			}
		}
		return tag, start[:len(start)-len(b)], b[2:], true
	case n > 0x80:
		size := n & 0x7f
		if size > 4 || size > len(b) {
			return 0, nil, nil, false
		}
		n = 0
		for _, c := range b[:size] {
			n = n<<8 | int(c)
		}
		b = b[size:]
	}
	if n < 0 || n > len(b) {
		return 0, nil, nil, false
	}
	return tag, b[:n], b[n:], true
}

// octets is an octet string's value, which BER may cut into pieces.
func octets(tag byte, body []byte, depth int) ([]byte, bool) {
	if tag == 0x04 {
		return body, true
	}
	if tag != 0x24 || depth > maxBERDepth {
		return nil, false
	}
	var out []byte
	for len(body) > 0 {
		t, b, rest, ok := readBER(body, depth+1)
		if !ok {
			return nil, false
		}
		if b, ok = octets(t, b, depth+1); !ok {
			return nil, false
		}
		out, body = append(out, b...), rest
	}
	return out, true
}

// signedContent is what a signed file (CMS SignedData) holds. Nobody checks the signature.
func signedContent(data []byte) ([]byte, bool) {
	enter := func(b []byte, want byte) (body, rest []byte, ok bool) {
		tag, body, rest, ok := readBER(b, 0)
		return body, rest, ok && tag == want
	}
	info, _, ok := enter(data, 0x30)
	if !ok {
		return nil, false
	}
	kind, info, ok := enter(info, 0x06)
	if !ok || !bytes.Equal(kind, oidSignedDER) {
		return nil, false
	}
	for _, tag := range []byte{0xa0, 0x30} {
		if info, _, ok = enter(info, tag); !ok {
			return nil, false
		}
	}
	for _, tag := range []byte{0x02, 0x31} { // the version and the digests
		if _, info, ok = enter(info, tag); !ok {
			return nil, false
		}
	}
	if info, _, ok = enter(info, 0x30); !ok {
		return nil, false
	}
	if kind, info, ok = enter(info, 0x06); !ok || !bytes.Equal(kind, oidDataDER) {
		return nil, false
	}
	if info, _, ok = enter(info, 0xa0); !ok {
		return nil, false
	}
	tag, body, _, ok := readBER(info, 0)
	if !ok {
		return nil, false
	}
	out, ok := octets(tag, body, 0)
	return out, ok && len(out) > 0
}
