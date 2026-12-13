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

	// Per-stream / per-tunnel memory caps for data waiting to reach a user.
	// There is no end-to-end backpressure (Workers WebSockets cannot pause
	// their origin), so these are the only brake. They were 4 MB / 16 MB,
	// which killed fast downloads to slower clients.
	maxStreamQueueBytes = 8 * 1024 * 1024
	maxTunnelQueueBytes = 48 * 1024 * 1024

	// Upload messages larger than this are split so one heavy stream cannot
	// hold the shared tunnel write lock for long (head-of-line blocking).
	maxUploadChunk = 32 * 1024

	// Small queued download messages are merged into one WebSocket message up
	// to this size (fewer syscalls and frames). Set to 0 to disable merging.
	maxBatchBytes = 64 * 1024

	writeTimeout   = 10 * time.Second
	readyTimeout   = 15 * time.Second
	tunnelWaitTime = 3 * time.Second // hold new users briefly during a reconnect

	tunnelPingEvery   = 20 * time.Second
	tunnelReadTimeout = 75 * time.Second

	userPingEvery   = 30 * time.Second
	userReadTimeout = 100 * time.Second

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
	notify chan struct{} // capacity 1: "queue has data"

	// Guarded by tunnel.mu.
	queue       [][]byte
	queuedBytes int

	readyOnce sync.Once
	stopOnce  sync.Once
}

func (s *stream) stop() {
	s.stopOnce.Do(func() {
		close(s.done)

		// Send a proper close frame so clients see a clean end instead of a
		// connection reset. Done in a goroutine so a stuck peer can never
		// block the caller (the tunnel reader, shutdown, ...).
		go func() {
			_ = s.ws.WriteControl(
				websocket.CloseMessage,
				websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""),
				time.Now().Add(time.Second),
			)
			_ = s.ws.Close()
		}()
	})
}

type tunnel struct {
	app    *application
	ws     *websocket.Conn
	since  time.Time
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

		// Only close streams belonging to this tunnel.
		for _, s := range all {
			s.stop()
		}
	})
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

func (t *tunnel) closeStream(id uint32, notify bool) {
	t.mu.Lock()

	s := t.streams[id]
	if s != nil {
		delete(t.streams, id)
		t.queuedBytes -= s.queuedBytes
		s.queuedBytes = 0
		s.queue = nil
	}

	t.mu.Unlock()

	// Unknown or already-closed streams never produce another CLOSE.
	if s == nil {
		return
	}

	s.stop()

	if notify {
		_ = t.write(frameClose, id, nil)
	}
}

// enqueue never blocks: a slow user must not stall the shared tunnel reader.
// The queue is limited by bytes only. (It used to also be limited to 64
// messages, which killed streams during ordinary bursts.)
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

	select {
	case s.notify <- struct{}{}:
	default:
	}
}

// takeBatch removes queued messages (up to maxBatchBytes in total, always at
// least one) and returns them in buf's storage.
func (t *tunnel) takeBatch(s *stream, buf [][]byte) (batch [][]byte, more, alive bool) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.streams[s.id] != s {
		return buf[:0], false, false
	}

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

	return batch, len(s.queue) > 0, true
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

// userWriter is the only writer of the user's socket. It also pings the user
// so dead mobile connections are reaped instead of leaking stream slots.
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
				t.closeStream(s.id, true)
				return
			}

		case <-s.notify:
			for {
				select {
				case <-s.done:
					return
				default:
				}

				var more, alive bool
				batch, more, alive = t.takeBatch(s, batch)

				if !alive {
					return
				}

				if len(batch) == 0 {
					break
				}

				if err := writeBatch(s.ws, batch); err != nil {
					t.closeStream(s.id, true)
					return
				}

				if !more {
					break
				}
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
		// application-level PING). Before, only native pongs extended the
		// deadline, so a busy-but-delayed or non-ponging link got dropped.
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
			t.mu.Lock()
			_, exists := t.streams[id]
			t.mu.Unlock()

			if !exists {
				t.unknownCloses.Add(1)
			}

			// Never echo a remote CLOSE.
			t.closeStream(id, false)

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

func (a *application) authorized(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actual := []byte(r.Header.Get("Authorization"))
		expected := []byte("Bearer " + a.secret)

		if subtle.ConstantTimeCompare(actual, expected) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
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

	defer t.closeStream(s.id, true)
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
		"version":         2,
		"tunnel":          "disconnected",
		"streams":         0,
		"uptimeSeconds":   int(time.Since(a.started).Seconds()),
		"tunnelsAccepted": a.tunnelsAccepted.Load(),
		"streamsOpened":   a.streamsOpened.Load(),
		"busyRejects":     a.busyRejects.Load(),
		"readyTimeouts":   a.readyTimeouts.Load(),
		"overflowCloses":  a.overflowCloses.Load(),
		"userTimeouts":    a.userTimeouts.Load(),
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

	mux.HandleFunc(tunnelPath, a.authorized(a.handleTunnel))
	mux.HandleFunc(publicWSPath, a.handlePublic)
	mux.HandleFunc("/__tunnel/health", a.authorized(a.handleHealth))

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
	// The existing secret is built in. An override is optional.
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
