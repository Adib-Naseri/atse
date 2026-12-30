//go:build !linux

package main

import "net"

// Nothing to tune away from Linux; these keep the callers compiling.

func sysctlTune() {}

func tuneTCP(_ net.Conn, _ int, _ bool) (bbr, lowat bool) { return false, false }

func readTCPInfo(_ net.Conn) (tcpStat, bool) { return tcpStat{}, false }
