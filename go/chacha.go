package purple

import (
	"crypto/subtle"
	"encoding/binary"
	"math/bits"
)

func chachaBlock(key []byte, counter uint32, nonce []byte, out []byte) {
	var s [16]uint32
	s[0], s[1], s[2], s[3] = 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574
	for i := 0; i < 8; i++ {
		s[4+i] = binary.LittleEndian.Uint32(key[i*4:])
	}
	s[12] = counter
	for i := 0; i < 3; i++ {
		s[13+i] = binary.LittleEndian.Uint32(nonce[i*4:])
	}
	x := s
	qr := func(a, b, c, d int) {
		x[a] += x[b]
		x[d] = bits.RotateLeft32(x[d]^x[a], 16)
		x[c] += x[d]
		x[b] = bits.RotateLeft32(x[b]^x[c], 12)
		x[a] += x[b]
		x[d] = bits.RotateLeft32(x[d]^x[a], 8)
		x[c] += x[d]
		x[b] = bits.RotateLeft32(x[b]^x[c], 7)
	}
	for i := 0; i < 10; i++ {
		qr(0, 4, 8, 12)
		qr(1, 5, 9, 13)
		qr(2, 6, 10, 14)
		qr(3, 7, 11, 15)
		qr(0, 5, 10, 15)
		qr(1, 6, 11, 12)
		qr(2, 7, 8, 13)
		qr(3, 4, 9, 14)
	}
	for i := 0; i < 16; i++ {
		binary.LittleEndian.PutUint32(out[i*4:], x[i]+s[i])
	}
}

func poly1305(key []byte, msg []byte) []byte {
	r0 := binary.LittleEndian.Uint32(key[0:]) & 0x3ffffff
	r1 := (binary.LittleEndian.Uint32(key[3:]) >> 2) & 0x3ffff03
	r2 := (binary.LittleEndian.Uint32(key[6:]) >> 4) & 0x3ffc0ff
	r3 := (binary.LittleEndian.Uint32(key[9:]) >> 6) & 0x3f03fff
	r4 := (binary.LittleEndian.Uint32(key[12:]) >> 8) & 0x00fffff
	s1, s2, s3, s4 := r1*5, r2*5, r3*5, r4*5
	var h0, h1, h2, h3, h4 uint32
	for len(msg) > 0 {
		var block [16]byte
		n := copy(block[:], msg)
		msg = msg[n:]
		hibit := uint32(1 << 24)
		if n < 16 {
			block[n] = 1
			hibit = 0
		}
		h0 += binary.LittleEndian.Uint32(block[0:]) & 0x3ffffff
		h1 += (binary.LittleEndian.Uint32(block[3:]) >> 2) & 0x3ffffff
		h2 += (binary.LittleEndian.Uint32(block[6:]) >> 4) & 0x3ffffff
		h3 += (binary.LittleEndian.Uint32(block[9:]) >> 6) & 0x3ffffff
		h4 += (binary.LittleEndian.Uint32(block[12:]) >> 8) | hibit
		d0 := uint64(h0)*uint64(r0) + uint64(h1)*uint64(s4) + uint64(h2)*uint64(s3) + uint64(h3)*uint64(s2) + uint64(h4)*uint64(s1)
		d1 := uint64(h0)*uint64(r1) + uint64(h1)*uint64(r0) + uint64(h2)*uint64(s4) + uint64(h3)*uint64(s3) + uint64(h4)*uint64(s2)
		d2 := uint64(h0)*uint64(r2) + uint64(h1)*uint64(r1) + uint64(h2)*uint64(r0) + uint64(h3)*uint64(s4) + uint64(h4)*uint64(s3)
		d3 := uint64(h0)*uint64(r3) + uint64(h1)*uint64(r2) + uint64(h2)*uint64(r1) + uint64(h3)*uint64(r0) + uint64(h4)*uint64(s4)
		d4 := uint64(h0)*uint64(r4) + uint64(h1)*uint64(r3) + uint64(h2)*uint64(r2) + uint64(h3)*uint64(r1) + uint64(h4)*uint64(r0)
		c := uint32(d0 >> 26)
		h0 = uint32(d0) & 0x3ffffff
		d1 += uint64(c)
		c = uint32(d1 >> 26)
		h1 = uint32(d1) & 0x3ffffff
		d2 += uint64(c)
		c = uint32(d2 >> 26)
		h2 = uint32(d2) & 0x3ffffff
		d3 += uint64(c)
		c = uint32(d3 >> 26)
		h3 = uint32(d3) & 0x3ffffff
		d4 += uint64(c)
		c = uint32(d4 >> 26)
		h4 = uint32(d4) & 0x3ffffff
		h0 += c * 5
		c = h0 >> 26
		h0 &= 0x3ffffff
		h1 += c
	}
	c := h1 >> 26
	h1 &= 0x3ffffff
	h2 += c
	c = h2 >> 26
	h2 &= 0x3ffffff
	h3 += c
	c = h3 >> 26
	h3 &= 0x3ffffff
	h4 += c
	c = h4 >> 26
	h4 &= 0x3ffffff
	h0 += c * 5
	c = h0 >> 26
	h0 &= 0x3ffffff
	h1 += c
	g0 := h0 + 5
	c = g0 >> 26
	g0 &= 0x3ffffff
	g1 := h1 + c
	c = g1 >> 26
	g1 &= 0x3ffffff
	g2 := h2 + c
	c = g2 >> 26
	g2 &= 0x3ffffff
	g3 := h3 + c
	c = g3 >> 26
	g3 &= 0x3ffffff
	g4 := h4 + c - (1 << 26)
	mask := (g4 >> 31) - 1
	g0 &= mask
	g1 &= mask
	g2 &= mask
	g3 &= mask
	g4 &= mask
	mask = ^mask
	h0 = (h0 & mask) | g0
	h1 = (h1 & mask) | g1
	h2 = (h2 & mask) | g2
	h3 = (h3 & mask) | g3
	h4 = (h4 & mask) | g4
	h0 = h0 | (h1 << 26)
	h1 = (h1 >> 6) | (h2 << 20)
	h2 = (h2 >> 12) | (h3 << 14)
	h3 = (h3 >> 18) | (h4 << 8)
	f := uint64(h0) + uint64(binary.LittleEndian.Uint32(key[16:]))
	h0 = uint32(f)
	f = uint64(h1) + uint64(binary.LittleEndian.Uint32(key[20:])) + (f >> 32)
	h1 = uint32(f)
	f = uint64(h2) + uint64(binary.LittleEndian.Uint32(key[24:])) + (f >> 32)
	h2 = uint32(f)
	f = uint64(h3) + uint64(binary.LittleEndian.Uint32(key[28:])) + (f >> 32)
	h3 = uint32(f)
	tag := make([]byte, 16)
	binary.LittleEndian.PutUint32(tag[0:], h0)
	binary.LittleEndian.PutUint32(tag[4:], h1)
	binary.LittleEndian.PutUint32(tag[8:], h2)
	binary.LittleEndian.PutUint32(tag[12:], h3)
	return tag
}

func pad16(b []byte) []byte {
	if r := len(b) % 16; r != 0 {
		return append(b, make([]byte, 16-r)...)
	}
	return b
}

func chachaPolyOpen(key, nonce, data, aad []byte) []byte {
	if len(key) != 32 || len(nonce) != 12 || len(data) < 16 {
		return nil
	}
	ct := data[:len(data)-16]
	tag := data[len(data)-16:]
	block := make([]byte, 64)
	chachaBlock(key, 0, nonce, block)
	mac := pad16(append([]byte{}, aad...))
	mac = append(mac, pad16(append([]byte{}, ct...))...)
	lens := make([]byte, 16)
	binary.LittleEndian.PutUint64(lens[0:], uint64(len(aad)))
	binary.LittleEndian.PutUint64(lens[8:], uint64(len(ct)))
	mac = append(mac, lens...)
	if subtle.ConstantTimeCompare(poly1305(block[:32], mac), tag) != 1 {
		return nil
	}
	out := make([]byte, len(ct))
	stream := make([]byte, 64)
	for i := 0; i < len(ct); i += 64 {
		chachaBlock(key, uint32(i/64+1), nonce, stream)
		for j := 0; j < 64 && i+j < len(ct); j++ {
			out[i+j] = ct[i+j] ^ stream[j]
		}
	}
	return out
}
