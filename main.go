package main

import (
	"context"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

const (
	tunnelSecret = "544d3ce2e42b1b885f232e6ddcd52e785507c282bfb0394b6fa6f25158ab8c49"
	publicWSPath = "/v1/orders/8472915360/current-location"
	tunnelPath   = "/__current/location"

	frameOpen  byte = 1
	frameData  byte = 2
	frameClose byte = 3
	framePing  byte = 4
	framePong  byte = 5
	frameReady byte = 7

	// Limit protection (kept in sync with the Worker).
	maxPayload = 2 * 1024 * 1024
	maxStreams = 128

	// Memory caps for data waiting to reach a user. There is no end-to-end
	// backpressure (Workers WebSockets cannot pause their origin), so these
	// are the only brake.
	maxStreamQueueBytes = 32 * 1024 * 1024
	maxTunnelQueueBytes = 96 * 1024 * 1024

	// Uploads larger than this are split so one heavy stream cannot hold the
	// shared tunnel write lock for long.
	maxUploadChunk = 32 * 1024

	// Merge queued download chunks into bounded WebSocket messages to reduce
	// per-message overhead without building large batches.
	maxBatchBytes = 64 * 1024

	writeTimeout   = 10 * time.Second
	readyTimeout   = 15 * time.Second
	tunnelWaitTime = 3 * time.Second // hold new users briefly during a reconnect

	// When the origin closes a stream, queued data is flushed to the user
	// first. This is the longest we wait for a stuck user.
	drainTimeout = 20 * time.Second

	tunnelPingEvery   = 20 * time.Second
	tunnelReadTimeout = 75 * time.Second

	// User sockets get keepalive pings (keeps NATs/CDNs from dropping idle
	// connections) but are only reaped after a very long silence, so a client
	// that never answers pings is not killed while idle.
	userPingEvery   = 30 * time.Second
	userReadTimeout = 10 * time.Minute

	deadlineRefresh = time.Second
)

var errClosed = errors.New("tunnel or stream closed")

var tunnelUpgrader = websocket.Upgrader{
	ReadBufferSize:   64 * 1024,
	WriteBufferSize:  64 * 1024,
	HandshakeTimeout: 10 * time.Second,
	CheckOrigin:      func(_ *http.Request) bool { return true },
}

var userUpgrader = websocket.Upgrader{
	ReadBufferSize:   32 * 1024,
	WriteBufferSize:  32 * 1024,
	HandshakeTimeout: 10 * time.Second,
	CheckOrigin:      func(_ *http.Request) bool { return true },
}

func decodeFrame(data []byte) (byte, uint32, []byte, bool) {
	if len(data) < 9 ||
		len(data)-9 > maxPayload ||
		uint64(binary.BigEndian.Uint32(data[5:9])) != uint64(len(data)-9) {
		return 0, 0, nil, false
	}

	kind := data[0]
	id := binary.BigEndian.Uint32(data[1:5])

	switch kind {
	case frameOpen, frameData, frameClose, frameReady:
		if id == 0 {
			return 0, 0, nil, false
		}
	case framePing, framePong:
		if id != 0 {
			return 0, 0, nil, false
		}
	default:
		return 0, 0, nil, false
	}

	if kind != frameData && len(data) != 9 {
		return 0, 0, nil, false
	}

	return kind, id, data[9:], true
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

type stream struct {
	id     uint32
	ws     *websocket.Conn
	ready  chan struct{}
	done   chan struct{}
	notify chan struct{} // capacity 1: "queue has data / state changed"

	// Guarded by tunnel.mu.
	queue       [][]byte
	queuedBytes int
	closing     bool // origin/tunnel finished: flush the queue, then close

	remoteClosed atomic.Bool

	readyOnce sync.Once
	stopOnce  sync.Once
}

func (s *stream) wake() {
	select {
	case s.notify <- struct{}{}:
	default:
	}
}

// stop closes the user's socket immediately (after a polite close frame).
func (s *stream) stop() {
	s.stopOnce.Do(func() {
		close(s.done)

		// Done in a goroutine so a stuck peer can never block the caller.
		if s.ws != nil {
			go func() {
				_ = s.ws.WriteControl(
					websocket.CloseMessage,
					websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""),
					time.Now().Add(time.Second),
				)
				_ = s.ws.Close()
			}()
		}
	})
}

type tunnel struct {
	app   *application
	ws    *websocket.Conn
	since time.Time

	done   chan struct{}
	stopOn sync.Once

	writeMu sync.Mutex
	hdr     [9]byte // guarded by writeMu

	mu          sync.Mutex
	streams     map[uint32]*stream
	nextID      uint32
	queuedBytes int

	framesIn      atomic.Uint64
	framesOut     atomic.Uint64
	unknownCloses atomic.Uint64
}

type application struct {
	secret  string
	started time.Time

	mu      sync.RWMutex
	current *tunnel

	tunnelsAccepted atomic.Uint64
	streamsOpened   atomic.Uint64
	busyRejects     atomic.Uint64
	readyTimeouts   atomic.Uint64
	overflowCloses  atomic.Uint64
	userTimeouts    atomic.Uint64
	drainedCloses   atomic.Uint64
}

func (a *application) getTunnel() *tunnel {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.current
}

// waitTunnel gives the Worker a moment to reconnect instead of failing the
// user immediately with a 503.
func (a *application) waitTunnel(ctx context.Context, max time.Duration) *tunnel {
	if t := a.getTunnel(); t != nil {
		return t
	}

	deadline := time.NewTimer(max)
	defer deadline.Stop()

	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-deadline.C:
			return nil
		case <-tick.C:
			if t := a.getTunnel(); t != nil {
				return t
			}
		}
	}
}

func (t *tunnel) shutdown() {
	t.stopOn.Do(func() {
		close(t.done)
		_ = t.ws.Close()

		a := t.app
		a.mu.Lock()
		if a.current == t {
			a.current = nil
		}
		a.mu.Unlock()

		t.mu.Lock()
		all := t.streams
		t.streams = make(map[uint32]*stream)
		t.queuedBytes = 0
		t.mu.Unlock()

		// Only streams of this tunnel. Data already received is still
		// delivered to the user before their socket is closed.
		for _, s := range all {
			t.drainStream(s)
		}
	})
}

// drainStream marks a stream (already removed from t.streams) as finished.
// Its writer flushes whatever is queued and then closes the user's socket.
func (t *tunnel) drainStream(s *stream) {
	t.mu.Lock()
	s.closing = true
	pending := len(s.queue) > 0
	t.mu.Unlock()

	s.remoteClosed.Store(true)
	s.wake()

	if pending {
		t.app.drainedCloses.Add(1)
		// Guard against a user that never reads.
		time.AfterFunc(drainTimeout, func() {
			// The stream was already removed by remoteClose. If the peer is
			// not reading, discard its remaining queue and release the tunnel-
			// wide byte budget before closing it.
			t.abortStream(s, false)
		})
	}
}

// write sends one frame. The header and payload go straight into the
// WebSocket writer, so there is no per-frame allocation or payload copy.
func (t *tunnel) write(kind byte, id uint32, payload []byte) error {
	t.writeMu.Lock()

	select {
	case <-t.done:
		t.writeMu.Unlock()
		return errClosed
	default:
	}

	err := t.writeLocked(kind, id, payload)
	t.writeMu.Unlock()

	if err != nil {
		t.shutdown()
		return err
	}

	t.framesOut.Add(1)
	return nil
}

func (t *tunnel) writeLocked(kind byte, id uint32, payload []byte) error {
	if err := t.ws.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil {
		return err
	}

	w, err := t.ws.NextWriter(websocket.BinaryMessage)
	if err != nil {
		return err
	}

	t.hdr[0] = kind
	binary.BigEndian.PutUint32(t.hdr[1:5], id)
	binary.BigEndian.PutUint32(t.hdr[5:9], uint32(len(payload)))

	_, err = w.Write(t.hdr[:])
	if err == nil && len(payload) > 0 {
		_, err = w.Write(payload)
	}

	if cerr := w.Close(); err == nil {
		err = cerr
	}

	return err
}

func (t *tunnel) addStream(ws *websocket.Conn) *stream {
	t.mu.Lock()
	defer t.mu.Unlock()

	select {
	case <-t.done:
		return nil
	default:
	}

	if len(t.streams) >= maxStreams {
		return nil
	}

	for {
		t.nextID++
		if t.nextID != 0 && t.streams[t.nextID] == nil {
			break
		}
	}

	s := &stream{
		id:     t.nextID,
		ws:     ws,
		ready:  make(chan struct{}),
		done:   make(chan struct{}),
		notify: make(chan struct{}, 1),
	}

	t.streams[s.id] = s
	return s
}

// closeStream aborts a stream right now; queued data is discarded. Use it for
// local failures (user gone, overflow, write error). Remote closes go through
// remoteClose, which flushes first.
func (t *tunnel) closeStream(id uint32, notify bool) {
	t.mu.Lock()
	s := t.streams[id]
	t.mu.Unlock()
	if s != nil {
		t.abortStream(s, notify)
	}
}

// abortStream releases queued data even when remoteClose already removed the
// stream from the map. This avoids stale tunnel-wide queue accounting when a
// slow or disconnected client cannot drain the final response.
func (t *tunnel) abortStream(s *stream, notify bool) {
	t.mu.Lock()
	wasRegistered := t.streams[s.id] == s
	if wasRegistered {
		delete(t.streams, s.id)
	}
	t.queuedBytes -= s.queuedBytes
	if t.queuedBytes < 0 {
		t.queuedBytes = 0
	}
	s.queuedBytes = 0
	s.queue = nil
	t.mu.Unlock()

	s.stop()
	if notify && wasRegistered {
		_ = t.write(frameClose, s.id, nil)
	}
}

// remoteClose handles a CLOSE from the Worker. It is never echoed back, and
// data that arrived before it is still delivered. Previously the user socket
// was cut immediately, which truncated responses whenever the origin closed
// right after sending its last bytes.
func (t *tunnel) remoteClose(id uint32) {
	t.mu.Lock()
	s := t.streams[id]
	if s != nil {
		delete(t.streams, id)
	}
	t.mu.Unlock()

	if s == nil {
		t.unknownCloses.Add(1)
		return
	}

	t.drainStream(s)
}

// enqueue never blocks: a slow user must not stall the shared tunnel reader.
// The queue is limited by bytes only.
func (t *tunnel) enqueue(id uint32, payload []byte) {
	if len(payload) == 0 {
		return
	}

	t.mu.Lock()

	s := t.streams[id]
	if s == nil {
		t.mu.Unlock()
		return
	}

	if s.queuedBytes+len(payload) > maxStreamQueueBytes ||
		t.queuedBytes+len(payload) > maxTunnelQueueBytes {
		t.mu.Unlock()
		t.app.overflowCloses.Add(1)
		t.closeStream(id, true)
		return
	}

	s.queue = append(s.queue, payload)
	s.queuedBytes += len(payload)
	t.queuedBytes += len(payload)

	t.mu.Unlock()

	s.wake()
}

// takeBatch removes queued messages and returns them in buf's storage.
func (t *tunnel) takeBatch(s *stream, buf [][]byte) (batch [][]byte, closing, alive bool) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.streams[s.id] != s && !s.closing {
		return buf[:0], false, false
	}

	closing = s.closing

	n, size := 0, 0
	for n < len(s.queue) {
		l := len(s.queue[n])
		if n > 0 && size+l > maxBatchBytes {
			break
		}
		size += l
		n++
	}

	batch = append(buf[:0], s.queue[:n]...)

	for i := 0; i < n; i++ {
		s.queue[i] = nil // let the GC reclaim sent buffers
	}

	if n == len(s.queue) {
		s.queue = s.queue[:0] // keep capacity
	} else {
		s.queue = s.queue[n:]
	}

	s.queuedBytes -= size
	t.queuedBytes -= size
	if t.queuedBytes < 0 {
		t.queuedBytes = 0
	}

	return batch, closing, true
}

func writeBatch(ws *websocket.Conn, batch [][]byte) error {
	if err := ws.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil {
		return err
	}

	if len(batch) == 1 {
		return ws.WriteMessage(websocket.BinaryMessage, batch[0])
	}

	w, err := ws.NextWriter(websocket.BinaryMessage)
	if err != nil {
		return err
	}

	for _, p := range batch {
		if _, err = w.Write(p); err != nil {
			_ = w.Close()
			return err
		}
	}

	return w.Close()
}

// userWriter is the only writer of the user's socket.
func (t *tunnel) userWriter(s *stream) {
	ping := time.NewTicker(userPingEvery)
	defer ping.Stop()

	var batch [][]byte

	for {
		select {
		case <-s.done:
			return

		case <-ping.C:
			err := s.ws.WriteControl(
				websocket.PingMessage,
				nil,
				time.Now().Add(writeTimeout),
			)
			if err != nil {
				t.abortStream(s, true)
				return
			}

		case <-s.notify:
			for {
				select {
				case <-s.done:
					return
				default:
				}

				var closing, alive bool
				batch, closing, alive = t.takeBatch(s, batch)

				if !alive {
					return
				}

				if len(batch) > 0 {
					if err := writeBatch(s.ws, batch); err != nil {
						t.abortStream(s, true)
						return
					}

					continue // look again: more data, or finished meanwhile
				}

				if closing {
					// Everything delivered; now it is safe to close.
					s.stop()
					return
				}

				break
			}
		}
	}
}

func (t *tunnel) pinger() {
	ticker := time.NewTicker(tunnelPingEvery)
	defer ticker.Stop()

	for {
		select {
		case <-t.done:
			return

		case <-ticker.C:
			// Native WebSocket ping, not an application frame.
			err := t.ws.WriteControl(
				websocket.PingMessage,
				nil,
				time.Now().Add(writeTimeout),
			)
			if err != nil {
				t.shutdown()
				return
			}
		}
	}
}

func (t *tunnel) run() error {
	defer t.shutdown()

	t.ws.SetReadLimit(maxPayload + 9)
	_ = t.ws.SetReadDeadline(time.Now().Add(tunnelReadTimeout))

	t.ws.SetPongHandler(func(string) error {
		return t.ws.SetReadDeadline(time.Now().Add(tunnelReadTimeout))
	})

	go t.pinger()

	lastRefresh := time.Now()

	for {
		messageType, data, err := t.ws.ReadMessage()
		if err != nil {
			return err
		}

		if messageType != websocket.BinaryMessage {
			return errors.New("non-binary message on tunnel")
		}

		// Any traffic proves the tunnel is alive (including the Worker's
		// application-level PING), not just native pongs.
		if now := time.Now(); now.Sub(lastRefresh) >= deadlineRefresh {
			_ = t.ws.SetReadDeadline(now.Add(tunnelReadTimeout))
			lastRefresh = now
		}

		kind, id, payload, ok := decodeFrame(data)
		if !ok {
			return errors.New("malformed frame")
		}

		t.framesIn.Add(1)

		switch kind {
		case frameData:
			t.enqueue(id, payload)

		case frameReady:
			t.mu.Lock()
			s := t.streams[id]
			t.mu.Unlock()

			if s != nil {
				s.readyOnce.Do(func() {
					close(s.ready)
				})
			}

		case frameClose:
			// Never echo a remote CLOSE.
			t.remoteClose(id)

		case framePing:
			if err := t.write(framePong, 0, nil); err != nil {
				return err
			}

		case framePong:
			// Nothing to do.

		default:
			return errors.New("unexpected frame type")
		}
	}
}

// authorized checks the Bearer header. With allowQuery it also accepts
// ?key=<secret>, because a browser cannot send an Authorization header.
func (a *application) authorized(next http.HandlerFunc, allowQuery bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ok := subtle.ConstantTimeCompare(
			[]byte(r.Header.Get("Authorization")),
			[]byte("Bearer "+a.secret),
		) == 1

		if !ok && allowQuery {
			ok = subtle.ConstantTimeCompare(
				[]byte(r.URL.Query().Get("key")),
				[]byte(a.secret),
			) == 1
		}

		if !ok {
			http.Error(w, "unauthorized (in a browser use ?key=<secret>)", http.StatusUnauthorized)
			return
		}

		next(w, r)
	}
}

func requireWS(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodGet || !websocket.IsWebSocketUpgrade(r) {
		http.Error(
			w,
			"websocket upgrade required",
			http.StatusUpgradeRequired,
		)
		return false
	}
	return true
}

func (a *application) handleTunnel(w http.ResponseWriter, r *http.Request) {
	if !requireWS(w, r) {
		return
	}

	if r.Header.Get("X-Tunnel-Version") != "2" {
		http.Error(
			w,
			"deploy the v2 Worker and Go relay together",
			http.StatusConflict,
		)
		return
	}

	ws, err := tunnelUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}

	t := &tunnel{
		app:     a,
		ws:      ws,
		since:   time.Now(),
		done:    make(chan struct{}),
		streams: make(map[uint32]*stream),
	}

	a.mu.Lock()
	old := a.current
	a.current = t
	a.mu.Unlock()

	if old != nil {
		log.Print("Replacing previous tunnel")
		old.shutdown()
	}

	a.tunnelsAccepted.Add(1)
	log.Printf("Tunnel connected (v2) from %s", r.RemoteAddr)

	err = t.run()

	log.Printf(
		"Tunnel disconnected after %s: %v",
		time.Since(t.since).Round(time.Second),
		err,
	)
}

func (a *application) handlePublic(w http.ResponseWriter, r *http.Request) {
	if !requireWS(w, r) {
		return
	}

	t := a.waitTunnel(r.Context(), tunnelWaitTime)
	if t == nil {
		w.Header().Set("Retry-After", "1")
		http.Error(w, "tunnel unavailable", http.StatusServiceUnavailable)
		return
	}

	ws, err := userUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}

	ws.SetReadLimit(maxPayload)
	_ = ws.SetReadDeadline(time.Now().Add(userReadTimeout))
	ws.SetPongHandler(func(string) error {
		return ws.SetReadDeadline(time.Now().Add(userReadTimeout))
	})

	s := t.addStream(ws)
	if s == nil {
		a.busyRejects.Add(1)
		_ = ws.WriteControl(
			websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.CloseTryAgainLater, "busy"),
			time.Now().Add(time.Second),
		)
		_ = ws.Close()
		return
	}

	a.streamsOpened.Add(1)

	defer s.stop() // runs last: guarantees the socket is closed
	defer t.abortStream(s, true)
	go t.userWriter(s)

	if err := t.write(frameOpen, s.id, nil); err != nil {
		return
	}

	timer := time.NewTimer(readyTimeout)
	defer timer.Stop()

	select {
	case <-s.ready:
	case <-s.done:
		return
	case <-timer.C:
		a.readyTimeouts.Add(1)
		return
	}

	lastRefresh := time.Now()

	// Do not read client payload until the origin is connected.
	for {
		kind, data, err := ws.ReadMessage()
		if err != nil {
			if isTimeout(err) {
				a.userTimeouts.Add(1)
			}
			return
		}

		if kind != websocket.BinaryMessage {
			return
		}

		if now := time.Now(); now.Sub(lastRefresh) >= deadlineRefresh {
			_ = ws.SetReadDeadline(now.Add(userReadTimeout))
			lastRefresh = now
		}

		select {
		case <-s.done:
			return
		default:
		}

		// The origin already closed; just let the queued data drain.
		if s.remoteClosed.Load() {
			continue
		}

		// Split big uploads so other streams can interleave on the tunnel.
		for len(data) > 0 {
			n := len(data)
			if n > maxUploadChunk {
				n = maxUploadChunk
			}

			if err := t.write(frameData, s.id, data[:n]); err != nil {
				return
			}

			data = data[n:]
		}
	}
}

func (a *application) handleHealth(w http.ResponseWriter, _ *http.Request) {
	result := map[string]any{
		"version":         "2r4",
		"tunnel":          "disconnected",
		"streams":         0,
		"uptimeSeconds":   int(time.Since(a.started).Seconds()),
		"tunnelsAccepted": a.tunnelsAccepted.Load(),
		"streamsOpened":   a.streamsOpened.Load(),
		"busyRejects":     a.busyRejects.Load(),
		"readyTimeouts":   a.readyTimeouts.Load(),
		"overflowCloses":  a.overflowCloses.Load(),
		"userTimeouts":    a.userTimeouts.Load(),
		"drainedCloses":   a.drainedCloses.Load(),
	}

	if t := a.getTunnel(); t != nil {
		t.mu.Lock()
		result["streams"] = len(t.streams)
		result["queuedBytes"] = t.queuedBytes
		t.mu.Unlock()

		result["tunnel"] = "connected"
		result["tunnelAgeSeconds"] = int(time.Since(t.since).Seconds())
		result["framesIn"] = t.framesIn.Load()
		result["framesOut"] = t.framesOut.Load()
		result["unknownCloses"] = t.unknownCloses.Load()
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(result)
}

func (a *application) handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc(tunnelPath, a.authorized(a.handleTunnel, false))
	mux.HandleFunc(publicWSPath, a.handlePublic)
	mux.HandleFunc("/__tunnel/health", a.authorized(a.handleHealth, true))

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" && r.Method == http.MethodGet {
			_, _ = w.Write([]byte("ok\n"))
			return
		}
		http.NotFound(w, r)
	})

	return mux
}

func main() {
	// Keep the original setup: TUNNEL_SECRET may override the built-in value,
	// but no additional secret configuration is required for the existing deployment.
	secret := os.Getenv("TUNNEL_SECRET")
	if secret == "" {
		secret = tunnelSecret
	}
	if len(secret) < 32 {
		log.Fatal("Tunnel secret must contain at least 32 characters")
	}

	port := os.Getenv("PORT")
	if port == "" {
		port = "80"
	}

	app := &application{secret: secret, started: time.Now()}

	server := &http.Server{
		Addr:              ":" + port,
		Handler:           app.handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       65 * time.Second,
		MaxHeaderBytes:    16 * 1024,
	}

	log.Printf(
		"v2 reverse relay on %s; public path %s",
		server.Addr,
		publicWSPath,
	)

	log.Fatal(server.ListenAndServe())
}
