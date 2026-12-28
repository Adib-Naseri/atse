//go:build linux

package main

import (
	"log"
	"net"
	"sync"
	"syscall"
	"unsafe"
)

// Linux socket tuning. Everything here is best effort: if the kernel refuses an
// option the connection simply keeps its defaults.

const (
	optTCPNoDelay       = 1  // TCP_NODELAY
	optTCPInfo          = 11 // TCP_INFO
	optTCPQuickack      = 12 // TCP_QUICKACK
	optTCPCongestion    = 13 // TCP_CONGESTION
	optTCPThinLinear    = 16 // TCP_THIN_LINEAR_TIMEOUTS
	optTCPThinDupack    = 17 // TCP_THIN_DUPACK
	optTCPNotsentLowat  = 25 // TCP_NOTSENT_LOWAT
	tcpInfoMinBytes     = 104
	congestionPreferred = "bbr"
)

var bbrWarned sync.Once

func withFD(c net.Conn, fn func(fd int)) bool {
	sc, ok := c.(syscall.Conn)
	if !ok {
		return false
	}

	rc, err := sc.SyscallConn()
	if err != nil {
		return false
	}

	return rc.Control(func(fd uintptr) { fn(int(fd)) }) == nil
}

// tuneTCP sets BBR (loss-tolerant congestion control: the default CUBIC treats
// the random loss of a congested border link as congestion and collapses),
// limits the unsent data in the kernel send queue (so priority decisions made
// in this program are not buried under megabytes already queued), and, for the
// thin interactive tunnels, linear retransmit timeouts.
func tuneTCP(c net.Conn, notsentLowat int, thin bool) (bbr, lowat bool) {
	withFD(c, func(fd int) {
		// Explicit (Go usually defaults accepted sockets to NODELAY, but
		// never rely on it): a delayed small frame behind Nagle costs a
		// full delayed-ACK cycle on every request/response exchange.
		_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_TCP, optTCPNoDelay, 1)

		// Ask for immediate ACKs at connection start (the kernel decays
		// this back to delayed ACK on its own): removes a delayed-ACK
		// stall from the first request/response exchanges.
		_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_TCP, optTCPQuickack, 1)

		if err := syscall.SetsockoptString(fd, syscall.IPPROTO_TCP, optTCPCongestion, congestionPreferred); err == nil {
			bbr = true
		} else {
			bbrWarned.Do(func() {
				log.Printf("BBR is not available (%v): load it with 'modprobe tcp_bbr' or check net.ipv4.tcp_allowed_congestion_control; keeping the default congestion control", err)
			})
		}

		if notsentLowat > 0 {
			if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_TCP, optTCPNotsentLowat, notsentLowat); err == nil {
				lowat = true
			}
		}

		if thin {
			_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_TCP, optTCPThinLinear, 1)
			_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_TCP, optTCPThinDupack, 1)
		}
	})

	return
}

// readTCPInfo reads the kernel's view of a TCP connection: round trip,
// retransmissions, congestion window.
func readTCPInfo(c net.Conn) (tcpStat, bool) {
	var (
		st  tcpStat
		buf [256]byte
		ok  bool
	)

	withFD(c, func(fd int) {
		size := uint32(len(buf))

		_, _, errno := syscall.Syscall6(
			syscall.SYS_GETSOCKOPT,
			uintptr(fd),
			syscall.IPPROTO_TCP,
			optTCPInfo,
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0,
		)

		if errno != 0 || size < tcpInfoMinBytes {
			return
		}

		u32 := func(off int) uint32 { return *(*uint32)(unsafe.Pointer(&buf[off])) }

		// struct tcp_info (linux/tcp.h): offsets are part of the kernel ABI.
		st = tcpStat{
			RTO:          u32(8),
			SndMSS:       u32(16),
			Unacked:      u32(24),
			Lost:         u32(32),
			Retrans:      u32(36),
			RTTus:        u32(68),
			RTTVarus:     u32(72),
			Cwnd:         u32(80),
			TotalRetrans: u32(100),
		}
		ok = true
	})

	return st, ok
}
