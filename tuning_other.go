//go:build !linux

package main

import "net"

// Nothing to tune away from Linux; these keep the callers compiling.

const (
	ccPath    = "/proc/sys/net/ipv4/tcp_congestion_control"
	qdiscPath = "/proc/sys/net/core/default_qdisc"
	ssaiPath  = "/proc/sys/net/ipv4/tcp_slow_start_after_idle"
)

func sysctlTune() {}

func sysctlValue(_ string) string { return "" }

func tuneTCP(_ net.Conn, _ int, _ bool) (bbr, lowat bool) { return false, false }

func readTCPInfo(_ net.Conn) (tcpStat, bool) { return tcpStat{}, false }
