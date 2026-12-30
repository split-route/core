package ikev1

import (
	"encoding/binary"
	"errors"
)

// Payload types (RFC 2408, RFC 3947; Mode Config's from its draft).
const (
	payloadSA       = 1
	payloadKE       = 4
	payloadID       = 5
	payloadCert     = 6
	payloadCertReq  = 7
	payloadHash     = 8
	payloadSig      = 9
	payloadNonce    = 10
	payloadNotify   = 11
	payloadDelete   = 12
	payloadVendor   = 13
	payloadAttr     = 14
	payloadNATD     = 20
	payloadNATDraft = 130 // NAT-D in the drafts before RFC 3947
)

// Exchange types.
const (
	exchangeMain        = 2
	exchangeAggressive  = 4
	exchangeInfo        = 5
	exchangeTransaction = 6
	exchangeQuick       = 32
)

const (
	flagEncrypted = 1
	headerSize    = 28
	maxPayloads   = 64
	doiIPsec      = 1
	protoISAKMP   = 1
	protoESP      = 3
)

var errMessage = errors.New("the server sent a damaged message")

type cookie [8]byte

type message struct {
	ci, cr   cookie
	exchange byte
	flags    byte
	id       uint32
	next     byte
	body     []byte
}

func parseMessage(b []byte) (message, error) {
	var m message
	if len(b) < headerSize || b[17]>>4 != 1 || int64(binary.BigEndian.Uint32(b[24:])) > int64(len(b)) || binary.BigEndian.Uint32(b[24:]) < headerSize {
		return m, errMessage
	}
	copy(m.ci[:], b)
	copy(m.cr[:], b[8:])
	m.next, m.exchange, m.flags, m.id = b[16], b[18], b[19], binary.BigEndian.Uint32(b[20:])
	m.body = b[headerSize:binary.BigEndian.Uint32(b[24:])]
	return m, nil
}

func (m message) encode() []byte {
	b := make([]byte, headerSize, headerSize+len(m.body))
	copy(b, m.ci[:])
	copy(b[8:], m.cr[:])
	b[16], b[17], b[18], b[19] = m.next, 0x10, m.exchange, m.flags
	binary.BigEndian.PutUint32(b[20:], m.id)
	binary.BigEndian.PutUint32(b[24:], uint32(headerSize+len(m.body)))
	return append(b, m.body...)
}

type payload struct {
	kind byte
	body []byte
}

// payloads is a chain of payloads and the bytes it was read from, which the hashes cover.
type payloads struct {
	list []payload
	raw  []byte
	ends []int // where each one ends in raw
}

func parsePayloads(next byte, b []byte) (payloads, error) {
	p := payloads{raw: b}
	at := 0
	for next != 0 {
		if len(p.list) >= maxPayloads || len(b)-at < 4 {
			return p, errMessage
		}
		n := int(binary.BigEndian.Uint16(b[at+2:]))
		if n < 4 || n > len(b)-at {
			return p, errMessage
		}
		p.list = append(p.list, payload{next, b[at+4 : at+n]})
		next = b[at]
		at += n
		p.ends = append(p.ends, at)
	}
	return p, nil
}

func encodePayloads(list []payload) (next byte, b []byte) {
	for i, p := range list {
		var n byte
		if i+1 < len(list) {
			n = list[i+1].kind
		}
		b = append(b, n, 0)
		b = binary.BigEndian.AppendUint16(b, uint16(4+len(p.body)))
		b = append(b, p.body...)
	}
	if len(list) > 0 {
		next = list[0].kind
	}
	return next, b
}

func (p payloads) get(kind byte) ([]byte, bool) {
	for _, x := range p.list {
		if x.kind == kind {
			return x.body, true
		}
	}
	return nil, false
}

func (p payloads) all(kind byte) (out [][]byte) {
	for _, x := range p.list {
		if x.kind == kind {
			out = append(out, x.body)
		}
	}
	return out
}

// hashed splits a protected message into its HASH payload, which must be the first, and the bytes the hash covers.
func (p payloads) hashed() (hash, rest []byte, ok bool) {
	if len(p.list) == 0 || p.list[0].kind != payloadHash {
		return nil, nil, false
	}
	return p.list[0].body, p.raw[p.ends[0]:p.ends[len(p.ends)-1]], true
}

// ---- attributes: a type and a value of two bytes (basic) or any length

type attribute struct {
	kind  uint16
	value []byte
	basic bool
}

func (a attribute) number() uint32 {
	if len(a.value) == 0 || len(a.value) > 4 {
		return 0
	}
	var n uint32
	for _, b := range a.value {
		n = n<<8 | uint32(b)
	}
	return n
}

func basic(kind, value uint16) attribute {
	return attribute{kind, binary.BigEndian.AppendUint16(nil, value), true}
}

func parseAttributes(b []byte) ([]attribute, error) {
	var out []attribute
	for len(b) > 0 {
		if len(b) < 4 || len(out) >= 256 {
			return nil, errMessage
		}
		kind, n := binary.BigEndian.Uint16(b), int(binary.BigEndian.Uint16(b[2:]))
		if kind&0x8000 != 0 {
			out = append(out, attribute{kind & 0x7fff, b[2:4], true})
			b = b[4:]
			continue
		}
		if n > len(b)-4 {
			return nil, errMessage
		}
		out = append(out, attribute{kind, b[4 : 4+n], false})
		b = b[4+n:]
	}
	return out, nil
}

func encodeAttributes(b []byte, list []attribute) []byte {
	for _, a := range list {
		if a.basic {
			b = binary.BigEndian.AppendUint16(b, a.kind|0x8000)
		} else {
			b = binary.BigEndian.AppendUint16(b, a.kind)
			b = binary.BigEndian.AppendUint16(b, uint16(len(a.value)))
		}
		b = append(b, a.value...)
	}
	return b
}

// ---- security associations: a proposal of transforms

type transform struct {
	id    byte
	attrs []attribute
}

// encodeSA is an SA payload with one proposal, whose transforms are alternatives.
func encodeSA(protocol byte, spi []byte, list []transform) []byte {
	var ts []byte
	for i, t := range list {
		next := byte(3)
		if i == len(list)-1 {
			next = 0
		}
		attrs := encodeAttributes(nil, t.attrs)
		ts = append(ts, next, 0)
		ts = binary.BigEndian.AppendUint16(ts, uint16(8+len(attrs)))
		ts = append(ts, byte(i+1), t.id, 0, 0)
		ts = append(ts, attrs...)
	}
	b := []byte{0, 0, 0, doiIPsec, 0, 0, 0, 1, 0, 0} // DOI, "identity only", the proposal's header
	b = binary.BigEndian.AppendUint16(b, uint16(8+len(spi)+len(ts)))
	b = append(b, 1, protocol, byte(len(spi)), byte(len(list)))
	b = append(b, spi...)
	return append(b, ts...)
}

type offer struct {
	protocol   byte
	spi        []byte
	transforms []transform
}

func parseSA(b []byte) ([]offer, error) {
	if len(b) < 8 || binary.BigEndian.Uint32(b) != doiIPsec || binary.BigEndian.Uint32(b[4:]) != 1 {
		return nil, errMessage
	}
	b = b[8:]
	var out []offer
	for {
		if len(b) < 8 || len(out) >= maxPayloads {
			return nil, errMessage
		}
		n, spi, count := int(binary.BigEndian.Uint16(b[2:])), int(b[6]), int(b[7])
		if n < 8+spi || n > len(b) {
			return nil, errMessage
		}
		o := offer{protocol: b[5], spi: b[8 : 8+spi]}
		ts := b[8+spi : n]
		for range count {
			if len(ts) < 8 {
				return nil, errMessage
			}
			tn := int(binary.BigEndian.Uint16(ts[2:]))
			if tn < 8 || tn > len(ts) {
				return nil, errMessage
			}
			attrs, err := parseAttributes(ts[8:tn])
			if err != nil {
				return nil, err
			}
			o.transforms = append(o.transforms, transform{ts[5], attrs})
			ts = ts[tn:]
		}
		out = append(out, o)
		if b[0] == 0 {
			return out, nil
		}
		b = b[n:]
	}
}

// ---- notifications

type notification struct {
	protocol byte
	kind     uint16
	spi      []byte
	data     []byte
}

const (
	notifyNoProposal     = 14
	notifyInvalidPayload = 1
	notifyMaxError       = 8191
	notifyLifetime       = 24576
	notifyInitialContact = 24578
	notifyDPD            = 36136
	notifyDPDAck         = 36137
)

func (n notification) encode() []byte {
	b := binary.BigEndian.AppendUint32(nil, doiIPsec)
	b = append(b, n.protocol, byte(len(n.spi)))
	b = binary.BigEndian.AppendUint16(b, n.kind)
	return append(append(b, n.spi...), n.data...)
}

func parseNotification(b []byte) (notification, error) {
	if len(b) < 8 || int(b[5]) > len(b)-8 {
		return notification{}, errMessage
	}
	n := 8 + int(b[5])
	return notification{protocol: b[4], kind: binary.BigEndian.Uint16(b[6:]), spi: b[8:n], data: b[n:]}, nil
}

func encodeDelete(protocol byte, spi []byte) []byte {
	b := binary.BigEndian.AppendUint32(nil, doiIPsec)
	return append(append(b, protocol, byte(len(spi)), 0, 1), spi...)
}

func parseDelete(b []byte) (protocol byte, spis [][]byte, err error) {
	if len(b) < 8 {
		return 0, nil, errMessage
	}
	size, count := int(b[5]), int(binary.BigEndian.Uint16(b[6:]))
	if size == 0 || size*count != len(b)-8 {
		return 0, nil, errMessage
	}
	for i := range count {
		spis = append(spis, b[8+i*size:][:size])
	}
	return b[4], spis, nil
}

var notifyNames = map[uint16]string{
	1: "invalid payload type", 4: "invalid cookie", 9: "invalid message ID", 11: "invalid SPI", 14: "no proposal chosen", 15: "bad proposal syntax",
	16: "payload malformed", 17: "invalid key information", 18: "invalid ID information", 20: "invalid certificate", 23: "invalid hash information",
	24: "the shared key or certificate was refused", 25: "invalid signature",
}
