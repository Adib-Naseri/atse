//go:build !linux

package main

import "net"

// Socket tuning and TCP statistics are Linux-only; elsewhere they do nothing.

func tuneTCP(_ net.Conn, _ int, _ bool) (bbr, lowat bool) { return false, false }

func readTCPInfo(_ net.Conn) (tcpStat, bool) { return tcpStat{}, false }
