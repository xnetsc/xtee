// Command fake-ntp is a test helper: a minimal SNTP server whose
// clock is the system clock plus a fixed offset. It exists for
// scripts/e2e-ntp.sh and scripts/e2e-ntp-reinit.sh and answers
// RFC 5905 client queries on UDP.
// The listener is opened with SO_REUSEPORT and every reply is sent
// through a connected UDP socket bound to the same local address,
// so the reply carries the server's own address and port as its
// source.
package main

import (
	"context"
	"encoding/binary"
	"flag"
	"fmt"
	"net"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	packetSize  = 48
	epochOffset = 2208988800 // seconds from 1900-01-01 to 1970-01-01
)

func reusePortControl(network, address string, c syscall.RawConn) error {
	var serr error
	err := c.Control(func(fd uintptr) {
		serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, unix.SO_REUSEPORT, 1)
	})
	if err != nil {
		return err
	}
	return serr
}

func putTimestamp(b []byte, t time.Time) {
	binary.BigEndian.PutUint32(b[0:4], uint32(t.Unix()+epochOffset))
	binary.BigEndian.PutUint32(b[4:8], uint32((uint64(t.Nanosecond())<<32)/uint64(time.Second)))
}

func main() {
	addr := flag.String("addr", "127.0.0.1:11230", "UDP listen address")
	offset := flag.Duration("offset", 2*time.Second, "offset added to the system clock in replies")
	delay := flag.Duration("delay", 0, "delay before each reply is sent (stretches a client's sync round)")
	flag.Parse()

	lc := net.ListenConfig{Control: reusePortControl}
	pc, err := lc.ListenPacket(context.Background(), "udp", *addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fake-ntp:", err)
		os.Exit(1)
	}
	conn := pc.(*net.UDPConn)
	fmt.Printf("fake-ntp listening on %s with offset %s\n", conn.LocalAddr(), *offset)

	buf := make([]byte, 512)
	for {
		n, peer, err := conn.ReadFromUDP(buf)
		if err != nil {
			fmt.Fprintln(os.Stderr, "fake-ntp:", err)
			os.Exit(1)
		}
		if n < packetSize {
			continue
		}
		req := buf[:n]
		if *delay > 0 {
			time.Sleep(*delay)
		}
		var resp [packetSize]byte
		resp[0] = 0x24 // LI 0, version 4, server mode 4
		resp[1] = 1    // stratum 1
		copy(resp[24:32], req[40:48])
		putTimestamp(resp[32:40], time.Now().Add(*offset))
		putTimestamp(resp[40:48], time.Now().Add(*offset))
		d := &net.Dialer{LocalAddr: conn.LocalAddr(), Control: reusePortControl}
		rc, err := d.Dial("udp", peer.String())
		if err != nil {
			continue
		}
		_, _ = rc.Write(resp[:])
		rc.Close()
	}
}
