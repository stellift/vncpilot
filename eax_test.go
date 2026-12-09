package main

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func unhex(t *testing.T, s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestEAXVectors(t *testing.T) {
	cases := []struct{ msg, key, nonce, header, cipher string }{
		{"", "233952DEE4D5ED5F9B9C6D6FF80FF478", "62EC67F9C3A4A407FCB2A8C49031A8B3", "6BFB914FD07EAE6B", "E037830E8389F27B025A2D6527E79D01"},
		{"F7FB", "91945D3F4DCBEE0BF45EF52255F095A4", "BECAF043B0A23D843194BA972C66DEBD", "FA3BFD4806EB53FA", "19DD5C4C9331049D0BDAB0277408F67967E5"},
		{"1A47CB4933", "01F74AD64077F2E704C0F60ADA3DD523", "70C3DB4F0D26368400A10ED05D2BFF5E", "234A3463C1264AC6", "D851D5BAE03A59F238A23E39199DC9266626C40F80"},
		{"8B0A79306C9CE7ED99DAE4F87F8DD61636", "7C77D6E813BED5AC98BAA417477A2E7D", "1A8C98DCD73D38393B2BF1569DEEFC19", "65D2017990D62528", "02083E3979DA014812F59F11D52630DA30137327D10649B0AA6E1C181DB617D7F2"},
	}
	for _, c := range cases {
		e, err := newEAX(unhex(t, c.key))
		if err != nil {
			t.Fatal(err)
		}
		got := e.seal(unhex(t, c.nonce), unhex(t, c.header), unhex(t, c.msg))
		if !bytes.Equal(got, unhex(t, c.cipher)) {
			t.Fatalf("seal %s: got %X", c.msg, got)
		}
		plain, err := e.open(unhex(t, c.nonce), unhex(t, c.header), got)
		if err != nil || !bytes.Equal(plain, unhex(t, c.msg)) {
			t.Fatalf("open %s: %v", c.msg, err)
		}
	}
}
