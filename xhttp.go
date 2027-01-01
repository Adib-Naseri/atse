package main

// XHTTP (SplitHTTP) packet-up public endpoint.
//
// The phone-facing side of an XHTTP stream is not one connection but a pair
// of cooperating HTTP requests under PUBLIC_XHTTP_PATH:
//
//	GET  {base}/{sessionId}          long-lived download stream
//	POST {base}/{sessionId}/{seq}    one upload packet (seq = 0, 1, 2, ...)
//
// This file implements exactly the server half of Xray's splithttp hub for
// the default layout (session id and sequence number in the path, upload
// data in the body): requests are paired by session id, upload packets are
// resequenced, and the resulting byte stream is handed to the tunnel like a
// WebSocket stream. The Worker re-creates the same packet-up shape towards
// the origin Xray (worker.js, XhttpOrigin), so VLESS bytes in the middle are
// untouched and only the framing at both ends is XHTTP.
//
// Behaviour mirrors Xray's hub where it matters:
//   - The first request (GET or POST) creates the session; if the GET (download)
//     side has not bound within 30 s the session is reaped.
//   - A second GET for a bound session is refused (403).
//   - Upload packets may arrive out of order; they are buffered (bounded)
//     and delivered strictly in seq order. Duplicates are dropped.
//   - Download responses carry X-Accel-Buffering: no, Cache-Control:
//     no-store, Content-Type: text/event-stream and an X-Padding header;
//     every response also gets the CORS headers Xray sends (browser dialer).
//
// Deliberately NOT enforced (compatibility over camouflage): the Referer
// x_padding request padding is not validated, and neither is the Host
// header. Xray clients send them; we accept them with any value, including
// none, so panel-generated client configs with a different padding range
// still work. Only packet-up is supported (stream-up/stream-one are not
// attempted): a POST without a seq segment gets 405.
//
// One upload per POST may also arrive as GET {base}/{session}/{seq} with a
// body (uplinkHTTPMethod=GET clients); that shape is accepted too.

import (
	"context"
	"errors"
	"io"
	"log"
	"math/rand"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

const (
	// A session whose download side never bound is reaped after this long
	// (Xray uses 30 s).
	xhttpSessionTTL = 30 * time.Second

	// Largest accepted upload POST body. Real Xray clients send at most
	// scMaxEachPostBytes (1 MB by default); 8 MB leaves room for configs
	// with larger packets while keeping handler memory bounded.
	xhttpMaxPostBody = 8 << 20

	// Out-of-order upload packets buffered per session. Bounded by bytes
	// (and a generous packet count): exceeding the bound applies
	// backpressure (the pump stops taking packets, POST handlers block,
	// client concurrency self-limits) instead of killing the session,
	// which converted one slow POST into a full upload restart.
	xhttpMaxBufferedPackets = 1024
	xhttpMaxBufferedBytes   = 8 << 20

	// A missing seq for this long means a POST was lost, not delayed:
	// close cleanly so the client reconnects instead of hanging forever.
	xhttpGapTimeout = 5 * time.Second

	// POST handlers waiting to hand a packet to the session pump.
	xhttpPushChanCap = 64

	// In-order packets already queued are coalesced into one tunnel
	// delivery up to this size (zero added latency: only data already
	// here is merged). Tiny phone posts otherwise stay tiny frames all
	// the way to the origin.
	xhttpCoalesceBytes = 128 * 1024 // r15: fill adaptive bulk frames
)

var errXHTTPNoTunnel = errors.New("tunnel unavailable")

// normalizePublicPath validates/ cleans a configured public path. "" (or an
// invalid value) means "disabled" for XHTTP and "keep default" is handled by
// the caller for WS.
func normalizePublicPath(v string) string {
	v = strings.TrimSpace(v)
	if len(v) < 2 || v[0] != '/' {
		return ""
	}

	return strings.TrimRight(v, "/")
}

func validXHTTPSessionID(id string) bool {
	if len(id) == 0 || len(id) > 64 {
		return false
	}

	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		return false
	}

	return true
}

// handlePublicOrXHTTP is used only when PUBLIC_WS_PATH == PUBLIC_XHTTP_PATH:
// a WebSocket upgrade on the exact path is a WS stream, everything else is
// XHTTP packet-up.
func (a *application) handlePublicOrXHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == a.cfg.publicWSPath && websocket.IsWebSocketUpgrade(r) {
		a.handlePublic(w, r)
		return
	}
	a.handleXHTTP(w, r)
}

func (a *application) xhttpSessionCount() int {
	a.xhttpMu.Lock()
	defer a.xhttpMu.Unlock()
	return len(a.xhttpSessions)
}

func (a *application) removeXHTTPSession(id string, sess *xhttpSession) {
	a.xhttpMu.Lock()
	if a.xhttpSessions[id] == sess {
		delete(a.xhttpSessions, id)
	}
	a.xhttpMu.Unlock()
}

// ------------------------------------------------------------------- session

type xhttpPacket struct {
	seq     uint64
	payload []byte
}

type xhttpSession struct {
	app    *application
	id     string
	tunnel *tunnel
	stream *stream

	done      chan struct{}
	closeOnce atomic.Bool   // with closeOnceSync below
	created   chan struct{} // closed when tunnel/stream assignment finished

	getBound atomic.Bool
	getGen   atomic.Uint64 // download GET generation; a newer GET takes over
	getMu    sync.Mutex    // serialises takeover vs batch take/write
	streamUp atomic.Bool   // upload is one streaming POST (no seq)

	pushCh chan xhttpPacket

	// Owned by the upload pump goroutine only.
	heap     []xhttpPacket // sorted by seq
	nextSeq  uint64
	preReady int
}

// close tears the session down: it leaves the session map and closes the
// tunnel stream (which notifies the Worker, which closes the origin side).
// Idempotent and safe from any goroutine.
func (s *xhttpSession) close() {
	if !s.closeOnce.CompareAndSwap(false, true) {
		return
	}

	close(s.done)
	s.app.removeXHTTPSession(s.id, s)

	if s.stream != nil {
		s.app.closeStream(s.stream, true)
	}
}

// xhttpSessionFor returns the session for id, creating it (and its tunnel
// stream) if this is the first request for it. Concurrent first requests
// (GET and POST racing) join the same creation and wait for its outcome.
func (a *application) xhttpSessionFor(r *http.Request, id string) (*xhttpSession, error) {
	a.xhttpMu.Lock()
	if a.xhttpSessions == nil {
		a.xhttpSessions = make(map[string]*xhttpSession)
	}

	if sess, ok := a.xhttpSessions[id]; ok {
		a.xhttpMu.Unlock()

		select {
		case <-sess.created:
			if sess.tunnel == nil {
				return nil, errXHTTPNoTunnel
			}
			return sess, nil
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
	}

	if len(a.xhttpSessions) >= maxStreams {
		a.xhttpMu.Unlock()
		return nil, errXHTTPNoTunnel
	}

	sess := &xhttpSession{
		app:     a,
		id:      id,
		done:    make(chan struct{}),
		created: make(chan struct{}),
		pushCh:  make(chan xhttpPacket, xhttpPushChanCap),
	}
	a.xhttpSessions[id] = sess
	a.xhttpMu.Unlock()

	// Creator path: attach a tunnel stream, then publish the outcome.
	err := a.startXHTTPSession(r.Context(), sess)
	close(sess.created)

	if err != nil {
		sess.close()
		return nil, err
	}

	return sess, nil
}

func (a *application) startXHTTPSession(ctx context.Context, sess *xhttpSession) error {
	if !a.waitAnyTunnel(ctx, tunnelWaitTime) {
		return errXHTTPNoTunnel
	}

	t, st, busy := a.newStream(nil, transportXHTTP)
	if st == nil {
		if busy {
			a.busyRejects.Add(1)
		}
		return errXHTTPNoTunnel
	}

	sess.tunnel, sess.stream = t, st
	st.netConn = connFromContext(ctx)
	a.xhttpOpened.Add(1)

	if err := t.write(frameOpen, st.id, t.openPayload(transportXHTTP)); err != nil && st.closedFlag.Load() {
		return err
	} // else: orphaned; RESUME to unknown origin stream closes honestly

	// Origin must confirm within readyTimeout (same as the WS path), and a
	// session whose download side never binds is reaped (Xray: 30 s). Both
	// timers settle through channels/atomics, so they need no stopping:
	// after READY / binding they fire into no-ops.
	go func() {
		for {
			timer := time.NewTimer(readyTimeout)
			select {
			case <-timer.C:
				select {
				case <-st.ready:
					return
				case <-sess.done:
					return
				default:
					if st.isOrphan() {
						continue // resume window governs
					}
					a.readyTimeouts.Add(1)
					if cur := st.curTunnel(); cur != nil {
						cur.readyTimeouts.Add(1)
					}
					sess.close()
					return
				}
			case <-st.ready:
				timer.Stop()
				return
			case <-sess.done:
				timer.Stop()
				return
			}
		}
	}()

	go func() {
		timer := time.NewTimer(xhttpSessionTTL)
		defer timer.Stop()

		<-timer.C

		if !sess.getBound.Load() {
			sess.close()
		}
	}()

	go sess.uploadPump()

	return nil
}

// ---------------------------------------------------------------- HTTP entry

func setXHTTPResponseHeaders(w http.ResponseWriter, r *http.Request) {
	h := w.Header()

	if origin := r.Header.Get("Origin"); origin != "" {
		h.Set("Access-Control-Allow-Origin", origin)
	} else {
		h.Set("Access-Control-Allow-Origin", "*")
	}

	if r.Method == http.MethodOptions {
		method := r.Header.Get("Access-Control-Request-Method")
		if method == "" {
			method = "*"
		}
		h.Set("Access-Control-Allow-Methods", method)

		headers := r.Header.Get("Access-Control-Request-Headers")
		if headers == "" {
			headers = "*"
		}
		h.Set("Access-Control-Allow-Headers", headers)
	}

	// Same camouflage padding Xray's hub puts on every response. The client
	// does not validate it; it only keeps response headers from being a
	// fixed-size fingerprint.
	h.Set("X-Padding", strings.Repeat("X", 100+rand.Intn(901)))
	h.Set("Cache-Control", "no-store")
}

func (a *application) handleXHTTP(w http.ResponseWriter, r *http.Request) {
	base := a.cfg.publicXHTTPPath
	if base == "" {
		http.NotFound(w, r)
		return
	}

	setXHTTPResponseHeaders(w, r)

	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusOK)
		return
	}

	rest := r.URL.Path
	if base != "/" {
		rest = strings.TrimPrefix(rest, base)
	}
	rest = strings.TrimPrefix(rest, "/")

	if rest == "" {
		http.NotFound(w, r)
		return
	}

	parts := strings.Split(rest, "/")
	sessionID := parts[0]

	if !validXHTTPSessionID(sessionID) {
		http.NotFound(w, r)
		return
	}

	switch len(parts) {
	case 1: // download GET, or stream-up upload POST (no seq segment)
		switch r.Method {
		case http.MethodGet:
			a.serveXHTTPDownload(w, r, sessionID)
		case http.MethodPost, http.MethodPut, http.MethodPatch:
			a.serveXHTTPStreamUp(w, r, sessionID)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	case 2: // upload packet
		seq, err := strconv.ParseUint(parts[1], 10, 64)
		if err != nil {
			http.Error(w, "bad seq", http.StatusBadRequest)
			return
		}

		switch r.Method {
		case http.MethodPost, http.MethodGet, http.MethodPut, http.MethodPatch:
			a.serveXHTTPUpload(w, r, sessionID, seq)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	default:
		http.NotFound(w, r)
	}
}

func (a *application) serveXHTTPDownload(w http.ResponseWriter, r *http.Request, sessionID string) {
	sess, err := a.xhttpSessionFor(r, sessionID)
	if err != nil {
		w.Header().Set("Retry-After", "1")
		http.Error(w, "tunnel unavailable", http.StatusServiceUnavailable)
		return
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	// A second GET takes over from the first instead of 403: after a front
	// proxy drops the download response half-open, the client reopens the
	// GET while the old handler still looks bound, and refusing it killed
	// the session. The older loop notices its generation is stale and exits
	// without closing the session.
	sess.getMu.Lock()
	gen := sess.getGen.Add(1)
	sess.getMu.Unlock()
	sess.getBound.Store(true)
	if sess.stream != nil {
		sess.stream.wake() // let the superseded loop notice and exit
	}

	h := w.Header()
	h.Set("X-Accel-Buffering", "no") // tell nginx/apache/CF: do not buffer
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	flusher.Flush() // bind the session and let the client start reading now

	defer func() {
		if sess.getGen.Load() == gen {
			sess.close()
		}
	}()

	// Client went away (or the front proxy dropped the response): end the
	// stream instead of leaking it until the origin notices. Only the
	// current generation may close the session.
	go func() {
		select {
		case <-r.Context().Done():
			if sess.getGen.Load() == gen {
				sess.close()
			}
		case <-sess.done:
		}
	}()

	sess.downloadLoop(w, flusher, gen)
}

// downloadLoop is the XHTTP twin of tunnel.userWriter: it drains the
// stream's queue to the HTTP response, flushing after every batch.
func (s *xhttpSession) downloadLoop(w io.Writer, flusher http.Flusher, gen uint64) {
	a := s.app
	st := s.stream

	var batch [][]byte
	var buf []byte // coalesced batch, one Write+Flush per batch

	for {
		if s.getGen.Load() != gen {
			return // superseded by a newer download GET
		}
		select {
		case <-st.done:
			return
		case <-s.done:
			return
		case <-st.notify:
			for {
				select {
				case <-st.done:
					return
				case <-s.done:
					return
				default:
				}

				s.getMu.Lock()
				if s.getGen.Load() != gen {
					s.getMu.Unlock()
					return
				}

				var closing, alive bool
				var err error

				batch, closing, alive, err = st.take(a, batch)
				if err != nil {
					s.getMu.Unlock()
					log.Printf("xhttp session %s: disk queue error: %v", s.id, err)
					return
				}
				if !alive {
					s.getMu.Unlock()
					return
				}

				if len(batch) > 0 {
					// One Write per batch: many small Writes became many
					// small h2 DATA frames to the phone.
					buf = buf[:0]
					for _, p := range batch {
						buf = append(buf, p...)
					}
					if _, werr := w.Write(buf); werr != nil {
						s.getMu.Unlock()
						return
					}
					flusher.Flush()
					s.getMu.Unlock()
					st.lastDeliverAt.Store(time.Now().UnixNano())
					st.deliveredTotal.Add(int64(len(buf)))
					if ram, disk := st.queuedBytes(); ram+disk == 0 {
						st.queueSince.Store(0)
					}

					if !st.remoteClosed.Load() {
						st.addCredit(len(buf))
					}

					continue
				}
				s.getMu.Unlock()

				if closing {
					return // everything delivered; HTTP response just ends
				}

				break
			}
		}
	}
}

// serveXHTTPStreamUp is the stream-up upload shape: one long-lived POST
// whose body is the upload byte stream (no seq, no reordering, no post
// interval). Bytes are forwarded as they arrive. Note: a front proxy/CDN
// that buffers request bodies defeats this; packet-up remains the safe
// default through such middleboxes.
func (a *application) serveXHTTPStreamUp(w http.ResponseWriter, r *http.Request, sessionID string) {
	sess, err := a.xhttpSessionFor(r, sessionID)
	if err != nil {
		w.Header().Set("Retry-After", "1")
		http.Error(w, "tunnel unavailable", http.StatusServiceUnavailable)
		return
	}
	if !sess.streamUp.CompareAndSwap(false, true) {
		http.Error(w, "duplicate stream-up upload on session", http.StatusForbidden)
		return
	}

	// Do NOT send response headers early: on an HTTP/1.1 hop (front proxy
	// to this server) an early response makes the peer stop sending the
	// request body. The implicit 200 goes out when the upload ends;
	// h2 clients stream DATA frames regardless of response headers.
	w.Header().Set("X-Accel-Buffering", "no")

	a.xhttpStreamUp.Add(1)
	buf := make([]byte, 128*1024) // r15: stream-up bulk reads
	for {
		n, rerr := r.Body.Read(buf)
		if n > 0 {
			a.xhttpPosts.Add(1)
			a.xhttpPostBytes.Add(int64(n))
			chunk := append([]byte(nil), buf[:n]...)
			if !sess.deliver(chunk) {
				sess.close()
				return
			}
		}
		if rerr != nil {
			// Upload side finished. The download GET owns session teardown;
			// if it never bound, the session TTL reaper applies.
			return
		}
	}
}

func (a *application) serveXHTTPUpload(w http.ResponseWriter, r *http.Request, sessionID string, seq uint64) {
	sess, err := a.xhttpSessionFor(r, sessionID)
	if err != nil {
		w.Header().Set("Retry-After", "1")
		http.Error(w, "tunnel unavailable", http.StatusServiceUnavailable)
		return
	}

	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(30 * time.Second))
	body, err := io.ReadAll(io.LimitReader(r.Body, xhttpMaxPostBody+1))
	if err != nil {
		http.Error(w, "bad body", http.StatusBadRequest)
		return
	}

	if len(body) > xhttpMaxPostBody {
		http.Error(w, "upload packet too large", http.StatusRequestEntityTooLarge)
		return
	}

	a.xhttpPosts.Add(1)
	a.xhttpPostBytes.Add(int64(len(body)))

	select {
	case sess.pushCh <- xhttpPacket{seq: seq, payload: body}:
		w.WriteHeader(http.StatusOK)
	case <-sess.done:
		http.Error(w, "session closed", http.StatusServiceUnavailable)
	case <-r.Context().Done():
		return
	}
}

// ------------------------------------------------------------- upload pump

// uploadPump owns reordering: packets arrive from POST handlers in any
// order, leave for the tunnel strictly in seq order.
func (s *xhttpSession) uploadPump() {
	st := s.stream
	defer s.close() // a dead pump must not black-hole the session

	var heapBytes int64
	var gapSince time.Time
	gapTick := time.NewTicker(500 * time.Millisecond)
	defer gapTick.Stop()

	insert := func(pkt xhttpPacket) {
		if pkt.seq < s.nextSeq {
			return // duplicate of an already-delivered packet
		}
		at := sort.Search(len(s.heap), func(i int) bool { return s.heap[i].seq >= pkt.seq })
		if at < len(s.heap) && s.heap[at].seq == pkt.seq {
			return // duplicate of a buffered packet: inserting it wedged
			// the pump forever once nextSeq passed it (r11 upload freeze)
		}
		s.heap = append(s.heap, xhttpPacket{})
		copy(s.heap[at+1:], s.heap[at:])
		s.heap[at] = pkt
		heapBytes += int64(len(pkt.payload))
	}

	for {
		// Backpressure instead of session kill: when the reorder buffer is
		// full, stop taking packets; POST handlers block and the client's
		// post concurrency self-limits until the gap fills.
		var pushCh chan xhttpPacket
		if len(s.heap) < xhttpMaxBufferedPackets && heapBytes < xhttpMaxBufferedBytes {
			pushCh = s.pushCh
		}

		select {
		case <-s.done:
			return
		case <-st.done:
			return
		case now := <-gapTick.C:
			if len(s.heap) > 0 && s.heap[0].seq > s.nextSeq {
				if gapSince.IsZero() {
					gapSince = now
				} else if now.Sub(gapSince) > xhttpGapTimeout {
					log.Printf("xhttp session %s: upload seq %d missing for %s, closing for clean reconnect", s.id, s.nextSeq, xhttpGapTimeout)
					return
				}
			} else {
				gapSince = time.Time{}
			}
			continue
		case pkt := <-pushCh:
			insert(pkt)
		}

		// Drain everything already queued (non-blocking) so coalescing
		// below sees the full burst, with zero added latency when idle.
	drain:
		for {
			select {
			case pkt := <-s.pushCh:
				insert(pkt)
			default:
				break drain
			}
		}

		for len(s.heap) > 0 && s.heap[0].seq == s.nextSeq {
			// Coalesce consecutive in-order packets already here into one
			// delivery: tiny phone posts must not stay tiny tunnel frames.
			var merged []byte
			for len(s.heap) > 0 && s.heap[0].seq == s.nextSeq &&
				len(merged)+len(s.heap[0].payload) <= xhttpCoalesceBytes {
				p := s.heap[0]
				s.heap[0] = xhttpPacket{}
				s.heap = s.heap[1:]
				s.nextSeq++
				heapBytes -= int64(len(p.payload))
				merged = append(merged, p.payload...)
			}
			if len(s.heap) == 0 {
				s.heap = nil // release backing array of delivered packets
			}
			if len(merged) == 0 {
				// Head packet alone exceeds the coalesce size: deliver as-is.
				p := s.heap[0]
				s.heap[0] = xhttpPacket{}
				s.heap = s.heap[1:]
				s.nextSeq++
				heapBytes -= int64(len(p.payload))
				merged = p.payload
			}
			if !s.deliver(merged) {
				return
			}
		}
	}
}

// deliver forwards one in-order packet to the tunnel, honouring the same
// pre-READY pipelining, upload credit and chunking as the WS handler.
// False means the stream is ending and the pump should stop.
func (s *xhttpSession) deliver(payload []byte) bool {
	st := s.stream

	for len(payload) > 0 {
		n := len(payload)
		if cur := st.curTunnel(); cur != nil {
			if chunk := cur.uploadChunk(); int64(n) > chunk {
				n = int(chunk)
			}
		} else if n > mixedUploadChunk {
			n = mixedUploadChunk
		}

		chunk := payload[:n]
		payload = payload[n:]

		if st.remoteClosed.Load() {
			continue // origin already finished: discard like the WS path
		}

		select {
		case <-st.ready:
		default:
			if s.preReady+n > maxPreReadyBytes {
				select {
				case <-st.ready:
				case <-st.done:
					return false
				case <-s.done:
					return false
				}
			} else {
				s.preReady += n
			}
		}

		if !st.waitUpload() {
			return false
		}
		if !st.sendUpload(chunk) {
			return false
		}
	}

	return true
}
