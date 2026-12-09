package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"io"
	"net"
	"slices"
	"time"
)

type client struct {
	conn   net.Conn
	r      io.Reader
	w      io.Writer
	width  int
	height int
	fb     *image.RGBA
	name   string
}

type options struct {
	addr     string
	user     string
	pass     string
	insecure bool
	check    serverKeyCheck
}

func dial(o options) (*client, error) {
	c, err := dialSecure(o)
	if err != nil {
		return nil, err
	}
	if err := c.initSession(); err != nil {
		c.conn.Close()
		return nil, err
	}
	return c, nil
}

func dialSecure(o options) (*client, error) {
	conn, err := net.DialTimeout("tcp", o.addr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	c := &client{conn: conn}
	if err := c.authenticate(o); err != nil {
		conn.Close()
		return nil, err
	}
	return c, nil
}

func (c *client) authenticate(o options) error {
	br := bufio.NewReader(c.conn)
	ver := make([]byte, 12)
	if _, err := io.ReadFull(br, ver); err != nil {
		return err
	}
	if !bytes.HasPrefix(ver, []byte("RFB 003.")) {
		return fmt.Errorf("not a VNC server: %q", ver)
	}
	if _, err := c.conn.Write([]byte("RFB 003.008\n")); err != nil {
		return err
	}
	n, err := br.ReadByte()
	if err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("server refused: %s", readReason(br))
	}
	types := make([]byte, n)
	if _, err := io.ReadFull(br, types); err != nil {
		return err
	}
	var chosen byte
	for _, t := range []byte{secRA2_256, secRA2} {
		if slices.Contains(types, t) {
			chosen = t
			break
		}
	}
	if chosen == 0 && o.insecure && slices.Contains(types, secNone) {
		chosen = secNone
	}
	if chosen == 0 {
		return fmt.Errorf("no supported security type in %v", types)
	}
	if _, err := c.conn.Write([]byte{chosen}); err != nil {
		return err
	}
	c.r, c.w = br, c.conn
	if chosen != secNone {
		s, err := rsaAES(br, c.conn, chosen, o.user, o.pass, o.check)
		if err != nil {
			return err
		}
		c.r, c.w = s, s
	}
	var result uint32
	if err := binary.Read(c.r, binary.BigEndian, &result); err != nil {
		return err
	}
	if result != 0 {
		return fmt.Errorf("authentication failed: %s", readReason(c.r))
	}
	return nil
}

func (c *client) initSession() error {
	if _, err := c.w.Write([]byte{1}); err != nil {
		return err
	}
	var init struct {
		W, H uint16
		PF   [16]byte
		NLen uint32
	}
	if err := binary.Read(c.r, binary.BigEndian, &init); err != nil {
		return err
	}
	name := make([]byte, init.NLen)
	if _, err := io.ReadFull(c.r, name); err != nil {
		return err
	}
	c.name = string(name)
	c.resize(int(init.W), int(init.H))

	var msg bytes.Buffer
	msg.Write([]byte{0, 0, 0, 0})
	msg.Write([]byte{32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0})
	msg.Write([]byte{2, 0})
	binary.Write(&msg, binary.BigEndian, uint16(2))
	binary.Write(&msg, binary.BigEndian, int32(0))
	binary.Write(&msg, binary.BigEndian, int32(-223))
	_, err := c.w.Write(msg.Bytes())
	return err
}

func readReason(r io.Reader) string {
	var n uint32
	if binary.Read(r, binary.BigEndian, &n) != nil || n > 1<<16 {
		return "unknown reason"
	}
	b := make([]byte, n)
	io.ReadFull(r, b)
	return string(b)
}

func (c *client) resize(w, h int) {
	c.width, c.height = w, h
	c.fb = image.NewRGBA(image.Rect(0, 0, w, h))
}

func (c *client) requestUpdate(incremental bool) error {
	var msg bytes.Buffer
	inc := byte(0)
	if incremental {
		inc = 1
	}
	msg.Write([]byte{3, inc})
	binary.Write(&msg, binary.BigEndian, [4]uint16{0, 0, uint16(c.width), uint16(c.height)})
	_, err := c.w.Write(msg.Bytes())
	return err
}

func (c *client) capture() (*image.RGBA, error) {
	if err := c.fullUpdate(); err != nil {
		return nil, err
	}
	for range 10 {
		if err := c.requestUpdate(true); err != nil {
			return nil, err
		}
		c.conn.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
		resized, err := c.readMessage()
		c.conn.SetReadDeadline(time.Time{})
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			break
		}
		if err != nil {
			return nil, err
		}
		if resized {
			if err := c.fullUpdate(); err != nil {
				return nil, err
			}
		}
	}
	return c.fb, nil
}

func (c *client) fullUpdate() error {
	if err := c.requestUpdate(false); err != nil {
		return err
	}
	for {
		resized, err := c.readMessage()
		if err != nil {
			return err
		}
		if !resized {
			return nil
		}
		if err := c.requestUpdate(false); err != nil {
			return err
		}
	}
}

func (c *client) readMessage() (bool, error) {
	for {
		var t [1]byte
		if _, err := io.ReadFull(c.r, t[:]); err != nil {
			return false, err
		}
		switch t[0] {
		case 0:
			return c.readUpdate()
		case 1:
			var hdr struct {
				Pad   byte
				First uint16
				N     uint16
			}
			if err := binary.Read(c.r, binary.BigEndian, &hdr); err != nil {
				return false, err
			}
			if _, err := io.CopyN(io.Discard, c.r, int64(hdr.N)*6); err != nil {
				return false, err
			}
		case 2:
		case 3:
			var hdr struct {
				Pad [3]byte
				N   uint32
			}
			if err := binary.Read(c.r, binary.BigEndian, &hdr); err != nil {
				return false, err
			}
			if _, err := io.CopyN(io.Discard, c.r, int64(hdr.N)); err != nil {
				return false, err
			}
		default:
			return false, fmt.Errorf("unsupported server message %d", t[0])
		}
	}
}

func (c *client) readUpdate() (bool, error) {
	var hdr struct {
		Pad byte
		N   uint16
	}
	if err := binary.Read(c.r, binary.BigEndian, &hdr); err != nil {
		return false, err
	}
	resized := false
	for i := 0; i < int(hdr.N); i++ {
		var rect struct {
			X, Y, W, H uint16
			Enc        int32
		}
		if err := binary.Read(c.r, binary.BigEndian, &rect); err != nil {
			return false, err
		}
		switch rect.Enc {
		case 0:
			row := make([]byte, int(rect.W)*4)
			for y := 0; y < int(rect.H); y++ {
				if _, err := io.ReadFull(c.r, row); err != nil {
					return false, err
				}
				py := int(rect.Y) + y
				if py >= c.height {
					continue
				}
				for x := 0; x < int(rect.W); x++ {
					px := int(rect.X) + x
					if px >= c.width {
						break
					}
					o := c.fb.PixOffset(px, py)
					c.fb.Pix[o] = row[x*4+2]
					c.fb.Pix[o+1] = row[x*4+1]
					c.fb.Pix[o+2] = row[x*4]
					c.fb.Pix[o+3] = 255
				}
			}
		case -223:
			c.resize(int(rect.W), int(rect.H))
			resized = true
		default:
			return false, fmt.Errorf("unsupported encoding %d", rect.Enc)
		}
	}
	return resized, nil
}

func (c *client) key(sym uint32, down bool) error {
	var msg bytes.Buffer
	d := byte(0)
	if down {
		d = 1
	}
	msg.Write([]byte{4, d, 0, 0})
	binary.Write(&msg, binary.BigEndian, sym)
	_, err := c.w.Write(msg.Bytes())
	return err
}

func (c *client) pointer(mask byte, x, y int) error {
	if x < 0 || y < 0 || x >= c.width || y >= c.height {
		return errors.New("pointer position outside the screen")
	}
	var msg bytes.Buffer
	msg.Write([]byte{5, mask})
	binary.Write(&msg, binary.BigEndian, [2]uint16{uint16(x), uint16(y)})
	_, err := c.w.Write(msg.Bytes())
	return err
}
