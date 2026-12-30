package files

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"unicode/utf16"
)

// Limits of a property list. A binary one refers to its objects by number, so a small file can describe a huge tree.
const (
	maxPlistDepth = 32
	maxPlistNodes = 100_000
)

var errPlist = errors.New("the property list is damaged")

// parsePlist reads an XML or binary property list into map[string]any, []any, string, []byte, bool, int64 and float64. A date is a
// string: nothing here needs one.
func parsePlist(data []byte) (any, error) {
	if bytes.HasPrefix(data, []byte("bplist00")) {
		return parseBinaryPlist(data)
	}
	d := xml.NewDecoder(bytes.NewReader(data))
	for {
		t, err := d.Token()
		if err != nil {
			return nil, errPlist
		}
		if s, ok := t.(xml.StartElement); ok {
			if s.Name.Local != "plist" {
				return nil, errPlist
			}
			break
		}
	}
	x := xmlPlist{d: d}
	s, err := x.next()
	if err != nil || s == nil {
		return nil, errPlist
	}
	return x.value(*s, 0)
}

type xmlPlist struct {
	d     *xml.Decoder
	nodes int
}

// next is the next element that starts, or nil at the end of the one around it.
func (x *xmlPlist) next() (*xml.StartElement, error) {
	for {
		t, err := x.d.Token()
		if err != nil {
			return nil, errPlist
		}
		switch t := t.(type) {
		case xml.StartElement:
			return &t, nil
		case xml.EndElement:
			return nil, nil
		}
	}
}

func (x *xmlPlist) text() (string, error) {
	var b strings.Builder
	for {
		t, err := x.d.Token()
		if err != nil {
			return "", errPlist
		}
		switch t := t.(type) {
		case xml.CharData:
			b.Write(t)
		case xml.EndElement:
			return b.String(), nil
		case xml.StartElement:
			return "", errPlist
		}
	}
}

func (x *xmlPlist) value(s xml.StartElement, depth int) (any, error) {
	if x.nodes++; depth > maxPlistDepth || x.nodes > maxPlistNodes {
		return nil, errPlist
	}
	switch s.Name.Local {
	case "dict":
		m := map[string]any{}
		for {
			k, err := x.next()
			if err != nil {
				return nil, err
			}
			if k == nil {
				return m, nil
			}
			if k.Name.Local != "key" {
				return nil, errPlist
			}
			name, err := x.text()
			if err != nil {
				return nil, err
			}
			v, err := x.next()
			if err != nil || v == nil {
				return nil, errPlist
			}
			if m[name], err = x.value(*v, depth+1); err != nil {
				return nil, err
			}
		}
	case "array":
		a := []any{}
		for {
			v, err := x.next()
			if err != nil {
				return nil, err
			}
			if v == nil {
				return a, nil
			}
			e, err := x.value(*v, depth+1)
			if err != nil {
				return nil, err
			}
			a = append(a, e)
		}
	}
	t, err := x.text()
	if err != nil {
		return nil, err
	}
	switch s.Name.Local {
	case "string", "date":
		return t, nil
	case "true":
		return true, nil
	case "false":
		return false, nil
	case "data":
		b, err := decodeBase64(t)
		if err != nil {
			return nil, errPlist
		}
		return b, nil
	case "integer":
		n, err := strconv.ParseInt(strings.TrimSpace(t), 0, 64)
		if err != nil {
			return nil, errPlist
		}
		return n, nil
	case "real":
		f, err := strconv.ParseFloat(strings.TrimSpace(t), 64)
		if err != nil {
			return nil, errPlist
		}
		return f, nil
	}
	return nil, fmt.Errorf("the property list has an unknown element %q", s.Name.Local)
}

// decodeBase64 reads base64 with any white space in it.
func decodeBase64(s string) ([]byte, error) {
	s = strings.Join(strings.Fields(s), "")
	return io.ReadAll(base64.NewDecoder(base64.StdEncoding, strings.NewReader(s)))
}

type binaryPlist struct {
	data    []byte // the objects, without the trailer
	offsets []uint64
	refSize int
	nodes   int
}

func parseBinaryPlist(data []byte) (any, error) {
	const trailer = 32
	if len(data) < 8+trailer {
		return nil, errPlist
	}
	t := data[len(data)-trailer:]
	offSize, refSize := int(t[6]), int(t[7])
	count, top, table := binary.BigEndian.Uint64(t[8:]), binary.BigEndian.Uint64(t[16:]), binary.BigEndian.Uint64(t[24:])
	end := uint64(len(data) - trailer)
	if offSize < 1 || offSize > 8 || refSize < 1 || refSize > 8 || count == 0 || count > maxPlistNodes || top >= count || table > end || count*uint64(offSize) > end-table {
		return nil, errPlist
	}
	p := binaryPlist{data: data[:table], refSize: refSize, offsets: make([]uint64, count)}
	for i := range p.offsets {
		p.offsets[i] = bigEndian(data[table+uint64(i*offSize):][:offSize])
	}
	return p.object(top, 0)
}

func bigEndian(b []byte) (n uint64) {
	for _, x := range b {
		n = n<<8 | uint64(x)
	}
	return n
}

func (p *binaryPlist) object(ref uint64, depth int) (any, error) {
	if p.nodes++; depth > maxPlistDepth || p.nodes > maxPlistNodes || ref >= uint64(len(p.offsets)) || p.offsets[ref] >= uint64(len(p.data)) {
		return nil, errPlist
	}
	b := p.data[p.offsets[ref]:]
	kind, low := b[0]>>4, int(b[0]&0xf)
	b = b[1:]
	take := func(n int) ([]byte, bool) {
		if n < 0 || n > len(b) {
			return nil, false
		}
		out := b[:n]
		b = b[n:]
		return out, true
	}
	switch kind {
	case 0x0:
		switch low {
		case 8:
			return false, nil
		case 9:
			return true, nil
		}
		return nil, errPlist
	case 0x1, 0x2, 0x3: // an integer, a real, a date
		if low > 4 {
			return nil, errPlist
		}
		v, ok := take(1 << low)
		if !ok {
			return nil, errPlist
		}
		switch {
		case kind == 1 && len(v) <= 8:
			return int64(bigEndian(v)), nil
		case kind == 1:
			return int64(bigEndian(v[8:])), nil
		case len(v) == 4:
			return float64(math.Float32frombits(uint32(bigEndian(v)))), nil
		case len(v) == 8:
			return math.Float64frombits(bigEndian(v)), nil
		}
		return nil, errPlist
	}
	n := low
	if low == 0xf { // the length follows as an integer
		h, ok := take(1)
		if !ok || h[0]>>4 != 1 || h[0]&0xf > 3 {
			return nil, errPlist
		}
		v, ok := take(1 << (h[0] & 0xf))
		if !ok || bigEndian(v) > uint64(len(p.data)) {
			return nil, errPlist
		}
		n = int(bigEndian(v))
	}
	refs := func() ([]uint64, bool) {
		v, ok := take(n * p.refSize)
		if !ok {
			return nil, false
		}
		out := make([]uint64, n)
		for i := range out {
			out[i] = bigEndian(v[i*p.refSize:][:p.refSize])
		}
		return out, true
	}
	switch kind {
	case 0x4, 0x5:
		v, ok := take(n)
		if !ok {
			return nil, errPlist
		}
		if kind == 0x4 {
			return bytes.Clone(v), nil
		}
		return string(v), nil
	case 0x6:
		v, ok := take(2 * n)
		if !ok {
			return nil, errPlist
		}
		return decodeUTF16(v, binary.BigEndian), nil
	case 0xa:
		rs, ok := refs()
		if !ok {
			return nil, errPlist
		}
		a := make([]any, len(rs))
		for i, r := range rs {
			v, err := p.object(r, depth+1)
			if err != nil {
				return nil, err
			}
			a[i] = v
		}
		return a, nil
	case 0xd:
		keys, ok := refs()
		if !ok {
			return nil, errPlist
		}
		values, ok := refs()
		if !ok {
			return nil, errPlist
		}
		m := make(map[string]any, n)
		for i := range keys {
			k, err := p.object(keys[i], depth+1)
			if err != nil {
				return nil, err
			}
			name, ok := k.(string)
			if !ok {
				return nil, errPlist
			}
			if m[name], err = p.object(values[i], depth+1); err != nil {
				return nil, err
			}
		}
		return m, nil
	}
	return nil, errPlist
}

func decodeUTF16(b []byte, order binary.ByteOrder) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = order.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}
