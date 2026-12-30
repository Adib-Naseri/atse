//go:build linux

package main

import (
	"log"
	"net"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"unsafe"
)

// Linux socket and stack tuning. Per-socket work is best effort; the sysctl
// pass is best effort too (a container without NET_ADMIN just logs it).

const (
	optTCPNoDelay       = 1
	optTCPInfo          = 11
	optTCPQuickack      = 12
	optTCPCongestion    = 13
	optTCPThinLinear    = 16
	optTCPThinDupack    = 17
	optTCPNotsentLowat  = 25
	tcpInfoMinBytes     = 104
	congestionPreferred = "bbr"
)

var (
	bbrWarned  sync.Once
	sysctlOnce sync.Once
)

// sysctlTune prepares the stack for a long fat path to the CDN edge.
//
// slow_start_after_idle=0 is the single most important line: with it on (the
// default) every idle gap collapses cwnd back to the 10-packet initial window,
// so each burst of a request-heavy page restarts from ~14 KB in flight and the
// user watches a 50 KB image arrive in four visible steps. BBR plus fq keeps
// the window where the path can carry it without CUBIC's loss-triggered
// collapse on a congested border link. The buffer maxima let the BDP of a
// ~100 ms path be reached at all.
func sysctlTune() {
	sysctlOnce.Do(func() {
		if _, err := exec.LookPath("modprobe"); err == nil {
			_ = exec.Command("modprobe", "tcp_bbr").Run()
			_ = exec.Command("modprobe", "sch_fq").Run()
		}

		set := func(path, value string) {
			if err := os.WriteFile(path, []byte(value+"\n"), 0o644); err != nil {
				log.Printf("sysctl %s=%s not applied: %v (set it on the host or in compose)", path, value, err)
			}
		}

		set("/proc/sys/net/ipv4/tcp_slow_start_after_idle", "0")
		set("/proc/sys/net/ipv4/tcp_mtu_probing", "1")
		set("/proc/sys/net/ipv4/tcp_fastopen", "3")
		set("/proc/sys/net/core/rmem_max", "33554432")
		set("/proc/sys/net/core/wmem_max", "33554432")
		set("/proc/sys/net/ipv4/tcp_rmem", "4096 262144 33554432")
		set("/proc/sys/net/ipv4/tcp_wmem", "4096 262144 33554432")
		set("/proc/sys/net/core/default_qdisc", "fq")
		set("/proc/sys/net/ipv4/tcp_congestion_control", "bbr")
	})
}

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

// tuneTCP sets BBR, bounds the unsent data in the kernel send queue so priority
// decisions here are not buried under megabytes already queued, and, for the
// thin interactive tunnels, linear retransmit timeouts.
func tuneTCP(c net.Conn, notsentLowat int, thin bool) (bbr, lowat bool) {
	withFD(c, func(fd int) {
		_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_TCP, optTCPNoDelay, 1)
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
