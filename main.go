package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"image/png"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const usage = `usage: vncpilot -s host[:port] COMMAND [ARGS] [COMMAND [ARGS]...]

commands:
  capture FILE.png   save a screenshot
  type TEXT          type text
  key COMBO          press a key or combo, e.g. enter, ctrl-c, super-t
  move X Y           move the pointer
  click [BUTTON]     click a mouse button (1 left, 2 middle, 3 right)
  pause SECONDS      wait
  proxy ADDR         serve the session unencrypted on a loopback address for a local viewer

credentials come from VNC_USERNAME and VNC_PASSWORD
`

func main() {
	server := flag.String("s", "", "server address, host[:port]")
	insecure := flag.Bool("insecure", false, "allow servers without encryption")
	flag.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	flag.Parse()
	if *server == "" || flag.NArg() == 0 {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(*server, *insecure, flag.Args()); err != nil {
		fmt.Fprintln(os.Stderr, "vncpilot:", err)
		os.Exit(1)
	}
}

func normalizeAddr(s string) string {
	if _, _, err := net.SplitHostPort(s); err == nil {
		return s
	}
	return net.JoinHostPort(s, "5900")
}

var argCount = map[string]int{"capture": 1, "type": 1, "key": 1, "move": 2, "click": 0, "pause": 1}

func run(server string, insecure bool, args []string) error {
	addr := normalizeAddr(server)
	o := options{
		addr:     addr,
		user:     os.Getenv("VNC_USERNAME"),
		pass:     os.Getenv("VNC_PASSWORD"),
		insecure: insecure,
		check:    knownHostCheck(addr),
	}
	if args[0] == "proxy" {
		if len(args) != 2 {
			return errors.New("proxy needs a listen address, e.g. 127.0.0.1:5999")
		}
		return runProxy(o, args[1])
	}
	c, err := dial(o)
	if err != nil {
		return err
	}
	defer c.conn.Close()

	px, py := c.width/2, c.height/2
	for len(args) > 0 {
		cmd := args[0]
		n, ok := argCount[cmd]
		if !ok {
			return fmt.Errorf("unknown command %q", cmd)
		}
		if cmd == "click" && len(args) > 1 {
			if _, err := strconv.Atoi(args[1]); err == nil {
				n = 1
			}
		}
		if len(args) < n+1 {
			return fmt.Errorf("%s needs %d argument(s)", cmd, n)
		}
		a := args[1 : n+1]
		args = args[n+1:]

		switch cmd {
		case "capture":
			if err := saveCapture(c, a[0]); err != nil {
				return err
			}
		case "type":
			for _, r := range a[0] {
				if err := tap(c, runeKeysym(r)); err != nil {
					return err
				}
			}
		case "key":
			if err := pressCombo(c, a[0]); err != nil {
				return err
			}
		case "move":
			x, errX := strconv.Atoi(a[0])
			y, errY := strconv.Atoi(a[1])
			if errX != nil || errY != nil {
				return errors.New("move needs integer coordinates")
			}
			if err := c.pointer(0, x, y); err != nil {
				return err
			}
			px, py = x, y
		case "click":
			button := 1
			if len(a) == 1 {
				button, _ = strconv.Atoi(a[0])
			}
			if button < 1 || button > 8 {
				return errors.New("button must be between 1 and 8")
			}
			if err := c.pointer(1<<(button-1), px, py); err != nil {
				return err
			}
			time.Sleep(20 * time.Millisecond)
			if err := c.pointer(0, px, py); err != nil {
				return err
			}
		case "pause":
			secs, err := strconv.ParseFloat(a[0], 64)
			if err != nil {
				return err
			}
			time.Sleep(time.Duration(secs * float64(time.Second)))
		}
	}
	return nil
}

func saveCapture(c *client, path string) error {
	img, err := c.capture()
	if err != nil {
		return err
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	if err := png.Encode(f, img); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func pressCombo(c *client, combo string) error {
	syms, err := parseCombo(combo)
	if err != nil {
		return err
	}
	for _, s := range syms {
		if err := c.key(s, true); err != nil {
			return err
		}
	}
	for i := len(syms) - 1; i >= 0; i-- {
		if err := c.key(syms[i], false); err != nil {
			return err
		}
	}
	time.Sleep(20 * time.Millisecond)
	return nil
}

func tap(c *client, sym uint32) error {
	if err := c.key(sym, true); err != nil {
		return err
	}
	if err := c.key(sym, false); err != nil {
		return err
	}
	time.Sleep(10 * time.Millisecond)
	return nil
}

func knownHostsPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "vncpilot", "known_hosts"), nil
}

func knownHostCheck(addr string) serverKeyCheck {
	return func(fp string) error {
		path, err := knownHostsPath()
		if err != nil {
			return err
		}
		if f, err := os.Open(path); err == nil {
			defer f.Close()
			sc := bufio.NewScanner(f)
			for sc.Scan() {
				fields := strings.Fields(sc.Text())
				if len(fields) != 2 || fields[0] != addr {
					continue
				}
				if fields[1] != fp {
					return fmt.Errorf("server key for %s changed (expected %s, got %s); remove the line from %s if this is expected", addr, fields[1], fp, path)
				}
				return nil
			}
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return err
		}
		f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		fmt.Fprintf(os.Stderr, "vncpilot: trusting new server key for %s: %s\n", addr, fp)
		_, err = fmt.Fprintf(f, "%s %s\n", addr, fp)
		return err
	}
}
