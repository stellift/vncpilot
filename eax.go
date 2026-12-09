package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"errors"
)

type eax struct {
	block  cipher.Block
	k1, k2 [16]byte
}

func newEAX(key []byte) (*eax, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	e := &eax{block: b}
	var l [16]byte
	b.Encrypt(l[:], l[:])
	double(&e.k1, &l)
	double(&e.k2, &e.k1)
	return e, nil
}

func double(dst, src *[16]byte) {
	msb := src[0] >> 7
	for i := 0; i < 15; i++ {
		dst[i] = src[i]<<1 | src[i+1]>>7
	}
	dst[15] = src[15] << 1
	if msb == 1 {
		dst[15] ^= 0x87
	}
}

func (e *eax) cmac(msg []byte) [16]byte {
	var x [16]byte
	n := len(msg)
	blocks := (n + 15) / 16
	if blocks == 0 {
		blocks = 1
	}
	for i := 0; i < blocks-1; i++ {
		subtle.XORBytes(x[:], x[:], msg[i*16:(i+1)*16])
		e.block.Encrypt(x[:], x[:])
	}
	var last [16]byte
	rest := msg[(blocks-1)*16:]
	copy(last[:], rest)
	if n > 0 && n%16 == 0 {
		subtle.XORBytes(last[:], last[:], e.k1[:])
	} else {
		last[len(rest)] = 0x80
		subtle.XORBytes(last[:], last[:], e.k2[:])
	}
	subtle.XORBytes(x[:], x[:], last[:])
	e.block.Encrypt(x[:], x[:])
	return x
}

func (e *eax) omac(t byte, data []byte) [16]byte {
	msg := make([]byte, 16+len(data))
	msg[15] = t
	copy(msg[16:], data)
	return e.cmac(msg)
}

func (e *eax) seal(nonce, ad, plain []byte) []byte {
	n := e.omac(0, nonce)
	h := e.omac(1, ad)
	out := make([]byte, len(plain)+16)
	cipher.NewCTR(e.block, n[:]).XORKeyStream(out[:len(plain)], plain)
	c := e.omac(2, out[:len(plain)])
	for i := 0; i < 16; i++ {
		out[len(plain)+i] = n[i] ^ h[i] ^ c[i]
	}
	return out
}

func (e *eax) open(nonce, ad, sealed []byte) ([]byte, error) {
	if len(sealed) < 16 {
		return nil, errors.New("eax: message too short")
	}
	body := sealed[:len(sealed)-16]
	n := e.omac(0, nonce)
	h := e.omac(1, ad)
	c := e.omac(2, body)
	var tag [16]byte
	for i := 0; i < 16; i++ {
		tag[i] = n[i] ^ h[i] ^ c[i]
	}
	if subtle.ConstantTimeCompare(tag[:], sealed[len(sealed)-16:]) != 1 {
		return nil, errors.New("eax: authentication failed")
	}
	out := make([]byte, len(body))
	cipher.NewCTR(e.block, n[:]).XORKeyStream(out, body)
	return out, nil
}
