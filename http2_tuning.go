package main

import (
	"time"

	"golang.org/x/net/http2"
)

// http2Tune is the h2c server configuration for the public side.
//
// r12: 4 MiB per connection / 1 MiB per stream. r11 advertised 64/16 MiB,
// letting the phone queue tens of MB of upload on the one connection that
// carries every XHTTP session, ahead of small requests. The domestic leg
// RTT is <20 ms, so 4 MiB still allows ~200 MB/s of window: no throughput
// loss, far less queue. (These knobs control only our receive direction.)
//
// Only clients that negotiate h2c get this; an HTTP/1.1 client is passed
// through untouched by the h2c handler.
func http2Tune() *http2.Server {
	return &http2.Server{
		MaxConcurrentStreams:         256,
		MaxReadFrameSize:             64 << 10, // 1 MiB DATA frames head-of-line block the shared connection
		MaxUploadBufferPerConnection: 4 << 20,
		MaxUploadBufferPerStream:     1 << 20,
		IdleTimeout:                  10 * time.Minute,
	}
}
