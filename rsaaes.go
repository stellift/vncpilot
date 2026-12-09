package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"math/big"
)

const (
	secNone      = 1
	secRA2       = 5
	secRA2_256   = 129
	ra2UserPass  = 1
	ra2Pass      = 2
	clientKeyLen = 2048
	maxChunk     = 8192
)

type aesStream struct {
	r       io.Reader
	w       io.Writer
	in, out *eax
	inN     [16]byte
	outN    [16]byte
	pending []byte
}

func incNonce(n *[16]byte) {
	for i := 0; i < 16; i++ {
		n[i]++
		if n[i] != 0 {
			return
		}
	}
}

func (s *aesStream) Read(p []byte) (int, error) {
	if len(s.pending) == 0 {
		var hdr [2]byte
		if _, err := io.ReadFull(s.r, hdr[:]); err != nil {
			return 0, err
		}
		size := int(binary.BigEndian.Uint16(hdr[:]))
		body := make([]byte, size+16)
		if _, err := io.ReadFull(s.r, body); err != nil {
			return 0, err
		}
		plain, err := s.in.open(s.inN[:], hdr[:], body)
		if err != nil {
			return 0, err
		}
		incNonce(&s.inN)
		s.pending = plain
	}
	n := copy(p, s.pending)
	s.pending = s.pending[n:]
	return n, nil
}

func (s *aesStream) Write(p []byte) (int, error) {
	var buf bytes.Buffer
	for off := 0; off < len(p); off += maxChunk {
		end := min(off+maxChunk, len(p))
		var hdr [2]byte
		binary.BigEndian.PutUint16(hdr[:], uint16(end-off))
		buf.Write(hdr[:])
		buf.Write(s.out.seal(s.outN[:], hdr[:], p[off:end]))
		incNonce(&s.outN)
	}
	if _, err := s.w.Write(buf.Bytes()); err != nil {
		return 0, err
	}
	return len(p), nil
}

func padded(x *big.Int, size int) []byte {
	return x.FillBytes(make([]byte, size))
}

func keyHash(h hash.Hash, firstBits uint32, firstN, firstE []byte, secondBits uint32, secondN, secondE []byte) []byte {
	var lb [4]byte
	binary.BigEndian.PutUint32(lb[:], firstBits)
	h.Write(lb[:])
	h.Write(firstN)
	h.Write(firstE)
	binary.BigEndian.PutUint32(lb[:], secondBits)
	h.Write(lb[:])
	h.Write(secondN)
	h.Write(secondE)
	return h.Sum(nil)
}

type serverKeyCheck func(fingerprint string) error

func rsaAES(r *bufio.Reader, w io.Writer, secType byte, user, pass string, check serverKeyCheck) (io.ReadWriter, error) {
	keySize := 16
	newHash := sha1.New
	if secType == secRA2_256 {
		keySize = 32
		newHash = sha256.New
	}

	var bits uint32
	if err := binary.Read(r, binary.BigEndian, &bits); err != nil {
		return nil, err
	}
	if bits < 1024 || bits > 8192 {
		return nil, fmt.Errorf("server key length %d not supported", bits)
	}
	serverLen := int(bits+7) / 8
	serverN := make([]byte, serverLen)
	serverE := make([]byte, serverLen)
	if _, err := io.ReadFull(r, serverN); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(r, serverE); err != nil {
		return nil, err
	}
	fp := sha256.Sum256(append(append([]byte{}, serverN...), serverE...))
	if err := check(fmt.Sprintf("%x", fp)); err != nil {
		return nil, err
	}
	serverPub := &rsa.PublicKey{N: new(big.Int).SetBytes(serverN), E: int(new(big.Int).SetBytes(serverE).Int64())}

	priv, err := rsa.GenerateKey(rand.Reader, clientKeyLen)
	if err != nil {
		return nil, err
	}
	clientLen := clientKeyLen / 8
	clientN := padded(priv.N, clientLen)
	clientE := padded(big.NewInt(int64(priv.E)), clientLen)

	clientRandom := make([]byte, keySize)
	if _, err := rand.Read(clientRandom); err != nil {
		return nil, err
	}
	encRandom, err := rsa.EncryptPKCS1v15(rand.Reader, serverPub, clientRandom)
	if err != nil {
		return nil, err
	}

	var out bytes.Buffer
	binary.Write(&out, binary.BigEndian, uint32(clientKeyLen))
	out.Write(clientN)
	out.Write(clientE)
	binary.Write(&out, binary.BigEndian, uint16(len(encRandom)))
	out.Write(encRandom)
	if _, err := w.Write(out.Bytes()); err != nil {
		return nil, err
	}

	var rlen uint16
	if err := binary.Read(r, binary.BigEndian, &rlen); err != nil {
		return nil, err
	}
	if int(rlen) != clientLen {
		return nil, fmt.Errorf("unexpected server random size %d", rlen)
	}
	encServer := make([]byte, rlen)
	if _, err := io.ReadFull(r, encServer); err != nil {
		return nil, err
	}
	serverRandom, err := rsa.DecryptPKCS1v15(rand.Reader, priv, encServer)
	if err != nil {
		return nil, err
	}
	if len(serverRandom) != keySize {
		return nil, errors.New("unexpected server random length")
	}

	h := newHash()
	h.Write(serverRandom)
	h.Write(clientRandom)
	clientKey := h.Sum(nil)[:keySize]
	h = newHash()
	h.Write(clientRandom)
	h.Write(serverRandom)
	serverKey := h.Sum(nil)[:keySize]

	outCipher, err := newEAX(clientKey)
	if err != nil {
		return nil, err
	}
	inCipher, err := newEAX(serverKey)
	if err != nil {
		return nil, err
	}
	s := &aesStream{r: r, w: w, in: inCipher, out: outCipher}

	if _, err := s.Write(keyHash(newHash(), clientKeyLen, clientN, clientE, bits, serverN, serverE)); err != nil {
		return nil, err
	}
	want := keyHash(newHash(), bits, serverN, serverE, clientKeyLen, clientN, clientE)
	got := make([]byte, len(want))
	if _, err := io.ReadFull(s, got); err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(got, want) != 1 {
		return nil, errors.New("server key hash mismatch")
	}

	var subtype [1]byte
	if _, err := io.ReadFull(s, subtype[:]); err != nil {
		return nil, err
	}
	if len(user) > 255 || len(pass) > 255 {
		return nil, errors.New("credentials too long")
	}
	var cred bytes.Buffer
	switch subtype[0] {
	case ra2UserPass:
		cred.WriteByte(byte(len(user)))
		cred.WriteString(user)
	case ra2Pass:
		cred.WriteByte(0)
	default:
		return nil, fmt.Errorf("unknown RSA-AES subtype %d", subtype[0])
	}
	cred.WriteByte(byte(len(pass)))
	cred.WriteString(pass)
	if _, err := s.Write(cred.Bytes()); err != nil {
		return nil, err
	}
	return s, nil
}
