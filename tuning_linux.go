//go:build linux

package main

import (
	"log"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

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

	ccPath    = "/proc/sys/net/ipv4/tcp_congestion_control"
	qdiscPath = "/proc/sys/net/core/default_qdisc"
	ssaiPath  = "/proc/sys/net/ipv4/tcp_slow_start_after_idle"
)

var (
	bbrWarned  sync.Once
	sysctlOnce sync.Once
)

type sysctlSetting struct{ path, key, value string }

// slow_start_after_idle=0 matters most: with it on (the default) every idle
// gap collapses cwnd back to the 10-packet initial window, so each burst of a
// request-heavy page restarts from ~14 KB in flight and the user watches a
// 50 KB image arrive in four visible steps.
var sysctlSettings = []sysctlSetting{
	{ssaiPath, "net.ipv4.tcp_slow_start_after_idle", "0"},
	{"/proc/sys/net/ipv4/tcp_mtu_probing", "net.ipv4.tcp_mtu_probing", "1"},
	{"/proc/sys/net/ipv4/tcp_fastopen", "net.ipv4.tcp_fastopen", "3"},
	{"/proc/sys/net/core/rmem_max", "net.core.rmem_max", "33554432"},
	{"/proc/sys/net/core/wmem_max", "net.core.wmem_max", "33554432"},
	{"/proc/sys/net/ipv4/tcp_rmem", "net.ipv4.tcp_rmem", "4096 262144 33554432"},
	{"/proc/sys/net/ipv4/tcp_wmem", "net.ipv4.tcp_wmem", "4096 262144 33554432"},
	{qdiscPath, "net.core.default_qdisc", "fq"},
	{ccPath, "net.ipv4.tcp_congestion_control", "bbr"},
}

func sysctlValue(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}

	return strings.TrimSpace(string(b))
}

// writeSysctl writes /proc/sys directly, then falls back to the sysctl tool
// (needed when /proc/sys is mounted read-only but the netns is privileged).
func writeSysctl(s sysctlSetting) bool {
	if err := os.WriteFile(s.path, []byte(s.value+"\n"), 0o644); err == nil {
		return true
	}

	if p, err := exec.LookPath("sysctl"); err == nil {
		return exec.Command(p, "-w", s.key+"="+s.value).Run() == nil
	}

	return false
}

// sysctlTune prepares the stack for a long fat path to the CDN edge. It retries
// for ~20 s and then says plainly what is missing instead of failing silently.
// When it cannot apply anything, monitor()'s warm trickle still keeps every
// tunnel socket out of idle so cwnd does not collapse.
func sysctlTune() {
	sysctlOnce.Do(func() {
		if _, err := exec.LookPath("modprobe"); err == nil {
			_ = exec.Command("modprobe", "tcp_bbr").Run()
			_ = exec.Command("modprobe", "sch_fq").Run()
		}

		go func() {
			for attempt := 1; attempt <= 5; attempt++ {
				for _, s := range sysctlSettings {
					writeSysctl(s)
				}

				if sysctlValue(ccPath) == congestionPreferred {
					log.Printf(
						"kernel tuning applied: congestion control %q, qdisc %q, slow-start-after-idle %q",
						sysctlValue(ccPath), sysctlValue(qdiscPath), sysctlValue(ssaiPath),
					)
					return
				}

				if attempt < 5 {
					time.Sleep(5 * time.Second)
				}
			}

			log.Printf(
				"kernel tuning not permitted (congestion control is %q): running on the warm-trickle fallback. Enable privileged mode or add cap_add: [NET_ADMIN] to get BBR",
				sysctlValue(ccPath),
			)
		}()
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
