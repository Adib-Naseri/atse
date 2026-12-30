package main

import (
	"time"

	"golang.org/x/net/http2"
)

// http2Tune is the h2c server configuration for the public side.
//
// Defaults are 1 MiB for both the connection and the per-stream receive
// window. Every phone-facing XHTTP session shares one connection, so with 1 MiB
// a download that fills the connection window stalls the uploads on the same
// connection until the phone drains it: that is the bursty, chunk-by-chunk
// arrival. 64 MiB per connection / 16 MiB per stream decouples them.
//
// Only clients that negotiate h2c get this; an HTTP/1.1 client is passed
// through untouched by the h2c handler.
func http2Tune() *http2.Server {
	return &http2.Server{
		MaxConcurrentStreams:         512,
		MaxReadFrameSize:             1 << 20,
		MaxUploadBufferPerConnection: 64 << 20,
		MaxUploadBufferPerStream:     16 << 20,
		IdleTimeout:                  10 * time.Minute,
	}
}
