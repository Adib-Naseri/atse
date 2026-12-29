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

	// Out-of-order upload packets buffered per session before the session
	// is torn down (Xray's queue uses scMaxBufferedPosts, default 30; the
	// client normally keeps far fewer in flight, so 128 is generous).
	xhttpMaxBufferedPackets = 128

	// POST handlers waiting to hand a packet to the session pump.
	xhttpPushChanCap = 256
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

	if s.tunnel != nil && s.stream != nil {
		s.tunnel.closeStream(s.stream.id, true)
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

	if err := t.write(frameOpen, st.id, t.openPayload(transportXHTTP)); err != nil {
		t.closeStream(st.id, true)
		return err
	}

	// Origin must confirm within readyTimeout (same as the WS path), and a
	// session whose download side never binds is reaped (Xray: 30 s). Both
	// timers settle through channels/atomics, so they need no stopping:
	// after READY / binding they fire into no-ops.
	go func() {
		timer := time.NewTimer(readyTimeout)
		defer timer.Stop()

		select {
		case <-timer.C:
			select {
			case <-st.ready:
			case <-sess.done:
			default:
				a.readyTimeouts.Add(1)
				t.readyTimeouts.Add(1)
				sess.close()
			}
		case <-st.ready:
		case <-sess.done:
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
	case 1: // download
		if r.Method != http.MethodGet {
			http.Error(w, "packet-up: POSTs carry a seq segment", http.StatusMethodNotAllowed)
			return
		}
		a.serveXHTTPDownload(w, r, sessionID)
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

	if !sess.getBound.CompareAndSwap(false, true) {
		http.Error(w, "duplicate download on session", http.StatusForbidden)
		return
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	h := w.Header()
	h.Set("X-Accel-Buffering", "no") // tell nginx/apache/CF: do not buffer
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	flusher.Flush() // bind the session and let the client start reading now

	defer sess.close()

	// Client went away (or the front proxy dropped the response): end the
	// stream instead of leaking it until the origin notices.
	go func() {
		select {
		case <-r.Context().Done():
			sess.close()
		case <-sess.done:
		}
	}()

	sess.downloadLoop(w, flusher)
}

// downloadLoop is the XHTTP twin of tunnel.userWriter: it drains the
// stream's queue to the HTTP response, flushing after every batch.
func (s *xhttpSession) downloadLoop(w io.Writer, flusher http.Flusher) {
	a := s.app
	t := s.tunnel
	st := s.stream

	var batch [][]byte

	for {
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

				var closing, alive bool
				var err error

				batch, closing, alive, err = st.take(a, batch)
				if err != nil {
					log.Printf("xhttp session %s: disk queue error: %v", s.id, err)
					return
				}
				if !alive {
					return
				}

				if len(batch) > 0 {
					size := 0
					for _, p := range batch {
						n, werr := w.Write(p)
						size += n
						if werr != nil {
							return
						}
					}
					flusher.Flush()

					if st.bp.Load() && !st.remoteClosed.Load() {
						t.addCredit(st, size)
					}

					continue
				}

				if closing {
					return // everything delivered; HTTP response just ends
				}

				break
			}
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

	for {
		select {
		case <-s.done:
			return
		case <-st.done:
			s.close()
			return
		case pkt := <-s.pushCh:
			if pkt.seq < s.nextSeq {
				continue // duplicate of an already-delivered packet
			}

			// Insert keeping the heap sorted by seq.
			at := sort.Search(len(s.heap), func(i int) bool { return s.heap[i].seq >= pkt.seq })
			s.heap = append(s.heap, xhttpPacket{})
			copy(s.heap[at+1:], s.heap[at:])
			s.heap[at] = pkt

			if len(s.heap) > xhttpMaxBufferedPackets {
				log.Printf("xhttp session %s: too many buffered upload packets, closing", s.id)
				s.close()
				return
			}

			for len(s.heap) > 0 && s.heap[0].seq == s.nextSeq {
				p := s.heap[0]
				s.heap = s.heap[1:]
				s.nextSeq++

				if len(p.payload) == 0 {
					continue
				}

				if !s.deliver(p.payload) {
					return
				}
			}
		}
	}
}

// deliver forwards one in-order packet to the tunnel, honouring the same
// pre-READY pipelining, upload credit and chunking as the WS handler.
// False means the stream is ending and the pump should stop.
func (s *xhttpSession) deliver(payload []byte) bool {
	st := s.stream
	t := s.tunnel

	for len(payload) > 0 {
		n := len(payload)
		if chunk := t.uploadChunk(); int64(n) > chunk {
			n = int(chunk)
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

		if !st.waitUpload(t) {
			return false
		}

		young := st.upSent.Load() < youngBytes

		st.upInflight.Add(int64(n))
		st.upSent.Add(int64(n))
		st.upAt.Store(time.Now().UnixNano())

		if err := t.writeP(young, frameData, st.id, chunk); err != nil {
			return false
		}
	}

	return true
}
