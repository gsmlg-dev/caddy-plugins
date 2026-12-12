package mux

// QUIC Initial packets have publicly derivable keys (RFC 9001 section 5.2).
// Only Initial CRYPTO is inspected here; application data remains encrypted.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const maxHello = 64 << 10

var errIncomplete = errors.New("incomplete QUIC ClientHello")

type helloBuffer struct {
	data, seen []byte
	count      int
}

func (b *helloBuffer) add(offset uint64, p []byte) error {
	if offset > maxHello || len(p) > maxHello-int(offset) {
		return errors.New("QUIC ClientHello exceeds limit")
	}
	if b.data == nil {
		b.data = make([]byte, maxHello)
		b.seen = make([]byte, maxHello)
	}
	for i, v := range p {
		n := int(offset) + i
		if b.seen[n] == 0 {
			b.count++
			b.seen[n] = 1
		} else if b.data[n] != v {
			return errors.New("conflicting CRYPTO bytes")
		}
		b.data[n] = v
	}
	return nil
}

func (b *helloBuffer) hello() (string, []string, error) {
	if len(b.data) < 4 || b.seen[0]+b.seen[1]+b.seen[2]+b.seen[3] != 4 {
		return "", nil, errIncomplete
	}
	if b.data[0] != 1 {
		return "", nil, errors.New("not a TLS ClientHello")
	}
	n := int(b.data[1])<<16 | int(b.data[2])<<8 | int(b.data[3])
	n += 4
	if n > maxHello {
		return "", nil, errors.New("ClientHello too large")
	}
	for _, seen := range b.seen[:n] {
		if seen == 0 {
			return "", nil, errIncomplete
		}
	}
	return parseHello(b.data[4:n])
}

func take(p *[]byte, n int) ([]byte, error) {
	if n < 0 || len(*p) < n {
		return nil, io.ErrUnexpectedEOF
	}
	v := (*p)[:n]
	*p = (*p)[n:]
	return v, nil
}
func u16(p *[]byte) (int, error) {
	b, e := take(p, 2)
	if e != nil {
		return 0, e
	}
	return int(binary.BigEndian.Uint16(b)), nil
}
func vector8(p *[]byte) ([]byte, error) {
	b, e := take(p, 1)
	if e != nil {
		return nil, e
	}
	return take(p, int(b[0]))
}
func vector16(p *[]byte) ([]byte, error) {
	n, e := u16(p)
	if e != nil {
		return nil, e
	}
	return take(p, n)
}

func parseHello(p []byte) (string, []string, error) {
	if _, e := take(&p, 34); e != nil {
		return "", nil, e
	}
	if _, e := vector8(&p); e != nil {
		return "", nil, e
	}
	if _, e := vector16(&p); e != nil {
		return "", nil, e
	}
	if _, e := vector8(&p); e != nil {
		return "", nil, e
	}
	ext, e := vector16(&p)
	if e != nil {
		return "", nil, e
	}
	var name string
	var alpns []string
	for len(ext) > 0 {
		typ, e := u16(&ext)
		if e != nil {
			return "", nil, e
		}
		v, e := vector16(&ext)
		if e != nil {
			return "", nil, e
		}
		switch typ {
		case 0:
			v, e = vector16(&v)
			if e != nil {
				return "", nil, e
			}
			for len(v) > 0 {
				t, e := take(&v, 1)
				if e != nil {
					return "", nil, e
				}
				host, e := vector16(&v)
				if e != nil {
					return "", nil, e
				}
				if t[0] == 0 {
					if name != "" {
						return "", nil, errors.New("duplicate SNI")
					}
					name = string(host)
				}
			}
		case 16:
			v, e = vector16(&v)
			if e != nil {
				return "", nil, e
			}
			for len(v) > 0 {
				a, e := vector8(&v)
				if e != nil {
					return "", nil, e
				}
				alpns = append(alpns, string(a))
			}
		}
	}
	return name, alpns, nil
}

func readVarint(p *[]byte) (uint64, error) {
	if len(*p) == 0 {
		return 0, io.ErrUnexpectedEOF
	}
	n := 1 << ((*p)[0] >> 6)
	b, e := take(p, n)
	if e != nil {
		return 0, e
	}
	v := uint64(b[0] & 63)
	for _, x := range b[1:] {
		v = v<<8 | uint64(x)
	}
	return v, nil
}

func initialDCID(p []byte) ([]byte, bool) {
	if len(p) < 7 || p[0]&0xc0 != 0xc0 {
		return nil, false
	}
	n := int(p[5])
	if n > 20 || len(p) < 6+n {
		return nil, false
	}
	return p[6 : 6+n], true
}

func initialVersion(p []byte) (uint32, bool) {
	if len(p) < 7 || p[0]&0xc0 != 0xc0 {
		return 0, false
	}
	v := binary.BigEndian.Uint32(p[1:5])
	typ := (p[0] >> 4) & 3
	return v, (v == 1 && typ == 0) || (v == 0x6b3343cf && typ == 1)
}

func hkdfExtract(salt, key []byte) []byte {
	h := hmac.New(sha256.New, salt)
	_, _ = h.Write(key)
	return h.Sum(nil)
}
func expand(secret []byte, label string, n int) []byte {
	label = "tls13 " + label
	info := []byte{byte(n >> 8), byte(n), byte(len(label))}
	info = append(info, []byte(label)...)
	info = append(info, 0)
	var out, prev []byte
	for i := byte(1); len(out) < n; i++ {
		h := hmac.New(sha256.New, secret)
		_, _ = h.Write(prev)
		_, _ = h.Write(info)
		_, _ = h.Write([]byte{i})
		prev = h.Sum(nil)
		out = append(out, prev...)
	}
	return out[:n]
}

// inspectInitial feeds all Initial packets in a coalesced UDP datagram into b.
func inspectInitial(datagram []byte, b *helloBuffer) error {
	for len(datagram) > 0 {
		version, ok := initialVersion(datagram)
		if !ok {
			return nil
		}
		p := datagram[5:]
		dcid, e := vector8(&p)
		if e != nil {
			return e
		}
		if len(dcid) > 20 {
			return errors.New("invalid DCID")
		}
		if _, e = vector8(&p); e != nil {
			return e
		}
		tokenLen, e := readVarint(&p)
		if e != nil {
			return e
		}
		if tokenLen > uint64(len(p)) {
			return io.ErrUnexpectedEOF
		}
		p = p[tokenLen:]
		packetLen, e := readVarint(&p)
		if e != nil {
			return e
		}
		off := len(datagram) - len(p)
		if packetLen > uint64(len(p)) || packetLen < 20 {
			return io.ErrUnexpectedEOF
		}
		end := off + int(packetLen)
		salt := []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}
		prefix := "quic"
		if version == 0x6b3343cf {
			salt = []byte{0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9}
			prefix = "quicv2"
		}
		secret := expand(hkdfExtract(salt, dcid), "client in", 32)
		key := expand(secret, prefix+" key", 16)
		iv := expand(secret, prefix+" iv", 12)
		hp := expand(secret, prefix+" hp", 16)
		block, e := aes.NewCipher(hp)
		if e != nil {
			return e
		}
		mask := make([]byte, 16)
		block.Encrypt(mask, datagram[off+4:off+20])
		first := datagram[0] ^ (mask[0] & 15)
		pnlen := int(first&3) + 1
		header := append([]byte(nil), datagram[:off+pnlen]...)
		header[0] = first
		var pn uint64
		for i := 0; i < pnlen; i++ {
			header[off+i] ^= mask[i+1]
			pn = pn<<8 | uint64(header[off+i])
		}
		for i := 0; i < 8; i++ {
			iv[len(iv)-1-i] ^= byte(pn >> uint(8*i))
		}
		block, e = aes.NewCipher(key)
		if e != nil {
			return e
		}
		aead, e := cipher.NewGCM(block)
		if e != nil {
			return e
		}
		plain, e := aead.Open(nil, iv, datagram[off+pnlen:end], header)
		if e != nil {
			return e
		}
		if e = cryptoFrames(plain, b); e != nil {
			return e
		}
		datagram = datagram[end:]
	}
	return nil
}

func cryptoFrames(p []byte, b *helloBuffer) error {
	for len(p) > 0 {
		typ, e := readVarint(&p)
		if e != nil {
			return e
		}
		switch typ {
		case 0, 1:
		case 2, 3:
			for i := 0; i < 2; i++ {
				if _, e = readVarint(&p); e != nil {
					return e
				}
			}
			ranges, e := readVarint(&p)
			if e != nil {
				return e
			}
			if ranges > 1024 {
				return errors.New("too many ACK ranges")
			}
			if _, e = readVarint(&p); e != nil {
				return e
			}
			for i := uint64(0); i < ranges*2; i++ {
				if _, e = readVarint(&p); e != nil {
					return e
				}
			}
			if typ == 3 {
				for i := 0; i < 3; i++ {
					if _, e = readVarint(&p); e != nil {
						return e
					}
				}
			}
		case 6:
			off, e := readVarint(&p)
			if e != nil {
				return e
			}
			n, e := readVarint(&p)
			if e != nil {
				return e
			}
			if n > uint64(len(p)) {
				return io.ErrUnexpectedEOF
			}
			if e = b.add(off, p[:n]); e != nil {
				return e
			}
			p = p[n:]
		default:
			return fmt.Errorf("unexpected Initial frame %d", typ)
		}
	}
	return nil
}
