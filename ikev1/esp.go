package ikev1

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"hash"
	"math"
	"sync"
	"time"
)

// ESP in tunnel mode, adapted from github.com/sagernet/sing-ikev2 (GPL-3.0, Copyright (C) 2022 by nekohasekai).

const (
	espHeader     = 8
	replayWindow  = 256
	replayBlocks  = replayWindow/64 + 1
	rekeySequence = math.MaxUint32 - 1<<20
	protocolIPv4  = 4
	minimumIPv4   = 20
)

var errPacket = errors.New("a damaged or replayed packet")

type direction struct {
	spi   uint32
	aead  cipher.AEAD
	salt  [4]byte
	block cipher.Block
	mac   hash.Hash
	icv   int
}

func newDirection(p proposal, spi uint32, keys []byte) (direction, error) {
	d := direction{spi: spi}
	key, rest := keys[:p.cipher.keyBytes], keys[p.cipher.keyBytes:]
	b, err := newBlock(p.cipher, key)
	if err != nil {
		return d, err
	}
	if p.cipher.aead {
		copy(d.salt[:], rest)
		d.icv = 16
		d.aead, err = cipher.NewGCM(b)
		return d, err
	}
	d.block, d.mac, d.icv = b, hmac.New(p.hash.new, rest), p.hash.icv
	return d, nil
}

// espKeyBytes is how much key material one direction takes.
func espKeyBytes(p proposal) int {
	if p.cipher.aead {
		return p.cipher.keyBytes + 4
	}
	return p.cipher.keyBytes + p.hash.keyBytes
}

func (d *direction) iv() int {
	if d.aead != nil {
		return 8
	}
	return d.block.BlockSize()
}

// child is a pair of ESP security associations: one Quick Mode's result.
type child struct {
	name     string
	rekeyAt  time.Time
	expires  time.Time
	retireAt time.Time // set once another one took over

	outMu    sync.Mutex
	out      direction
	sequence uint32

	inMu    sync.Mutex
	in      direction
	highest uint32
	seen    [replayBlocks]uint64
}

// exhausted is whether the sequence numbers are about to run out.
func (c *child) exhausted() bool {
	c.outMu.Lock()
	out := c.sequence
	c.outMu.Unlock()
	c.inMu.Lock()
	defer c.inMu.Unlock()
	return out >= rekeySequence || c.highest >= rekeySequence
}

// seal puts an IPv4 packet into ESP.
func (c *child) seal(packet []byte) ([]byte, error) {
	c.outMu.Lock()
	defer c.outMu.Unlock()
	if c.sequence == math.MaxUint32 {
		return nil, errors.New("the ESP sequence numbers ran out")
	}
	c.sequence++
	d := &c.out
	iv := d.iv()
	align := 4
	if d.aead == nil {
		align = max(4, d.block.BlockSize())
	}
	pad := (align - (len(packet)+2)%align) % align
	head := espHeader + iv
	b := make([]byte, head+len(packet)+pad+2, head+len(packet)+pad+2+d.icv)
	binary.BigEndian.PutUint32(b, d.spi)
	binary.BigEndian.PutUint32(b[4:], c.sequence)
	copy(b[head:], packet)
	for i := range pad {
		b[head+len(packet)+i] = byte(i + 1)
	}
	b[len(b)-2], b[len(b)-1] = byte(pad), protocolIPv4
	if d.aead != nil {
		binary.BigEndian.PutUint64(b[espHeader:], uint64(c.sequence))
		return b[:head+len(d.aead.Seal(b[head:head], d.nonce(b), b[head:], b[:espHeader]))], nil
	}
	rand.Read(b[espHeader:head])
	cipher.NewCBCEncrypter(d.block, b[espHeader:head]).CryptBlocks(b[head:], b[head:])
	d.mac.Reset()
	d.mac.Write(b)
	return append(b, d.mac.Sum(nil)[:d.icv]...), nil
}

func (d *direction) nonce(packet []byte) []byte {
	return append(d.salt[:4:4], packet[espHeader:espHeader+8]...)
}

// open takes the IPv4 packet out of an ESP one, in place.
func (c *child) open(b []byte) ([]byte, error) {
	c.inMu.Lock()
	defer c.inMu.Unlock()
	d := &c.in
	head := espHeader + d.iv()
	if len(b) < head+d.icv+2 {
		return nil, errPacket
	}
	seq := binary.BigEndian.Uint32(b[4:])
	if seq == 0 || seq <= c.highest && (c.highest-seq >= replayWindow || c.seen[seq/64%replayBlocks]&(1<<(seq%64)) != 0) {
		return nil, errPacket
	}
	var plain []byte
	if d.aead != nil {
		var err error
		if plain, err = d.aead.Open(b[head:head], d.nonce(b), b[head:], b[:espHeader]); err != nil {
			return nil, errPacket
		}
	} else {
		end := len(b) - d.icv
		d.mac.Reset()
		d.mac.Write(b[:end])
		if !hmac.Equal(d.mac.Sum(nil)[:d.icv], b[end:]) {
			return nil, errPacket
		}
		if plain = b[head:end]; len(plain) == 0 || len(plain)%d.block.BlockSize() != 0 {
			return nil, errPacket
		}
		cipher.NewCBCDecrypter(d.block, b[espHeader:head]).CryptBlocks(plain, plain)
	}
	// Authentic from here on, so it counts as seen whatever is in it.
	if seq > c.highest {
		for i := uint32(1); i <= min(seq/64-c.highest/64, replayBlocks); i++ {
			c.seen[(c.highest/64+i)%replayBlocks] = 0
		}
		c.highest = seq
	}
	c.seen[seq/64%replayBlocks] |= 1 << (seq % 64)
	if len(plain) < 2 || plain[len(plain)-1] != protocolIPv4 { // 59 is a dummy packet, dropped like the rest
		return nil, errPacket
	}
	n := len(plain) - 2 - int(plain[len(plain)-2])
	if n < minimumIPv4 || plain[0]>>4 != 4 {
		return nil, errPacket
	}
	total := int(binary.BigEndian.Uint16(plain[2:]))
	if total < minimumIPv4 || total > n {
		return nil, errPacket
	}
	return plain[:total], nil
}

// espOverhead is the most ESP in UDP adds to a packet, with the outer IPv4 header.
func espOverhead(p proposal) int {
	d := 28 + espHeader + 2
	if p.cipher.aead {
		return d + 8 + 3 + 16
	}
	block := aes.BlockSize
	if p.cipher.name == "3des" {
		block = 8
	}
	return d + block + block - 1 + p.hash.icv
}
