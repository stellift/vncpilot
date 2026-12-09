package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
)

func runProxy(o options, listen string) error {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return errors.New("proxy only listens on a loopback address")
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	defer ln.Close()
	fmt.Fprintf(os.Stderr, "vncpilot: proxying %s to %s\n", listen, o.addr)
	for {
		local, err := ln.Accept()
		if err != nil {
			return err
		}
		go func() {
			if err := serveLocal(o, local); err != nil {
				fmt.Fprintln(os.Stderr, "vncpilot:", err)
			}
		}()
	}
}

func serveLocal(o options, local net.Conn) error {
	defer local.Close()
	remote, err := dialSecure(o)
	if err != nil {
		return err
	}
	defer remote.conn.Close()

	if _, err := local.Write([]byte("RFB 003.008\n")); err != nil {
		return err
	}
	ver := make([]byte, 12)
	if _, err := io.ReadFull(local, ver); err != nil {
		return err
	}
	if !bytes.Equal(ver, []byte("RFB 003.008\n")) {
		return fmt.Errorf("local client wants unsupported version %q", ver)
	}
	if _, err := local.Write([]byte{1, secNone}); err != nil {
		return err
	}
	var chosen [1]byte
	if _, err := io.ReadFull(local, chosen[:]); err != nil {
		return err
	}
	if chosen[0] != secNone {
		return fmt.Errorf("local client chose security type %d", chosen[0])
	}
	if err := binary.Write(local, binary.BigEndian, uint32(0)); err != nil {
		return err
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		io.Copy(remote.w, local)
		remote.conn.Close()
	}()
	go func() {
		defer wg.Done()
		io.Copy(local, remote.r)
		local.Close()
	}()
	wg.Wait()
	return nil
}
