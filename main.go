package main

import (
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"log"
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

	maxPayload          = 2 * 1024 * 1024
	maxStreams          = 128
	maxStreamQueueBytes = 4 * 1024 * 1024
	maxTunnelQueueBytes = 16 * 1024 * 1024
	writeTimeout        = 10 * time.Second
)

var errClosed = errors.New("tunnel or stream closed")

var upgrader = websocket.Upgrader{
	ReadBufferSize:   32 * 1024,
	WriteBufferSize:  32 * 1024,
	HandshakeTimeout: 10 * time.Second,
	CheckOrigin: func(_ *http.Request) bool {
		return true
	},
}

func encodeFrame(kind byte, id uint32, payload []byte) []byte {
	data := make([]byte, 9+len(payload))
	data[0] = kind
	binary.BigEndian.PutUint32(data[1:5], id)
	binary.BigEndian.PutUint32(data[5:9], uint32(len(payload)))
	copy(data[9:], payload)
	return data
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

type stream struct {
	id          uint32
	ws          *websocket.Conn
	ready       chan struct{}
	done        chan struct{}
	queue       chan []byte
	queuedBytes int
	readyOnce   sync.Once
	stopOnce    sync.Once
}

func (s *stream) stop() {
	s.stopOnce.Do(func() {
		close(s.done)
		_ = s.ws.Close()
	})
}

type tunnel struct {
	app           *application
	ws            *websocket.Conn
	done          chan struct{}
	stopOnce      sync.Once
	writeMu       sync.Mutex
	mu            sync.Mutex
	streams       map[uint32]*stream
	nextID        uint32
	queuedBytes   int
	framesIn      atomic.Uint64
	framesOut     atomic.Uint64
	unknownCloses atomic.Uint64
}

type application struct {
	secret  string
	mu      sync.RWMutex
	current *tunnel
}

func (a *application) getTunnel() *tunnel {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.current
}

func (t *tunnel) shutdown() {
	t.stopOnce.Do(func() {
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

func (t *tunnel) write(kind byte, id uint32, payload []byte) error {
	t.writeMu.Lock()

	select {
	case <-t.done:
		t.writeMu.Unlock()
		return errClosed
	default:
	}

	err := t.ws.SetWriteDeadline(time.Now().Add(writeTimeout))
	if err == nil {
		err = t.ws.WriteMessage(
			websocket.BinaryMessage,
			encodeFrame(kind, id, payload),
		)
	}

	t.writeMu.Unlock()

	if err != nil {
		t.shutdown()
	} else {
		t.framesOut.Add(1)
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
		id:    t.nextID,
		ws:    ws,
		ready: make(chan struct{}),
		done:  make(chan struct{}),
		queue: make(chan []byte, 64),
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

// A slow user must not block the shared tunnel reader.
func (t *tunnel) enqueue(id uint32, payload []byte) {
	t.mu.Lock()

	s := t.streams[id]
	if s == nil {
		t.mu.Unlock()
		return
	}

	queued := false

	if s.queuedBytes+len(payload) <= maxStreamQueueBytes &&
		t.queuedBytes+len(payload) <= maxTunnelQueueBytes {
		select {
		case s.queue <- payload:
			s.queuedBytes += len(payload)
			t.queuedBytes += len(payload)
			queued = true
		default:
		}
	}

	t.mu.Unlock()

	if !queued {
		t.closeStream(id, true)
	}
}

func (t *tunnel) userWriter(s *stream) {
	for {
		select {
		case <-s.done:
			return

		case payload := <-s.queue:
			t.mu.Lock()

			if t.streams[s.id] != s {
				t.mu.Unlock()
				return
			}

			s.queuedBytes -= len(payload)
			t.queuedBytes -= len(payload)
			t.mu.Unlock()

			err := s.ws.SetWriteDeadline(time.Now().Add(writeTimeout))
			if err == nil {
				err = s.ws.WriteMessage(websocket.BinaryMessage, payload)
			}

			if err != nil {
				t.closeStream(s.id, true)
				return
			}
		}
	}
}

func (t *tunnel) run() {
	defer t.shutdown()

	t.ws.SetReadLimit(maxPayload + 9)
	_ = t.ws.SetReadDeadline(time.Now().Add(70 * time.Second))

	t.ws.SetPongHandler(func(string) error {
		return t.ws.SetReadDeadline(time.Now().Add(70 * time.Second))
	})

	go func() {
		ticker := time.NewTicker(20 * time.Second)
		defer ticker.Stop()

		for {
			select {
			case <-t.done:
				return

			case <-ticker.C:
				// Native WebSocket ping, not an application DATA message.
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
	}()

	for {
		messageType, data, err := t.ws.ReadMessage()
		if err != nil {
			return
		}
		if messageType != websocket.BinaryMessage {
			return
		}

		kind, id, payload, ok := decodeFrame(data)
		if !ok {
			return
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
				return
			}

		case framePong:
			// Nothing to do.

		default:
			return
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

	ws, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}

	t := &tunnel{
		app:     a,
		ws:      ws,
		done:    make(chan struct{}),
		streams: make(map[uint32]*stream),
	}

	a.mu.Lock()
	old := a.current
	a.current = t
	a.mu.Unlock()

	if old != nil {
		old.shutdown()
	}

	log.Print("Tunnel connected (v2)")
	t.run()
	log.Print("Tunnel disconnected (v2)")
}

func (a *application) handlePublic(w http.ResponseWriter, r *http.Request) {
	if !requireWS(w, r) {
		return
	}

	t := a.getTunnel()
	if t == nil {
		w.Header().Set("Retry-After", "1")
		http.Error(w, "tunnel unavailable", http.StatusServiceUnavailable)
		return
	}

	ws, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}

	ws.SetReadLimit(maxPayload)

	s := t.addStream(ws)
	if s == nil {
		_ = ws.Close()
		return
	}

	defer t.closeStream(s.id, true)
	go t.userWriter(s)

	if err := t.write(frameOpen, s.id, nil); err != nil {
		return
	}

	timer := time.NewTimer(15 * time.Second)
	defer timer.Stop()

	select {
	case <-s.ready:
	case <-s.done:
		return
	case <-timer.C:
		return
	}

	// Do not read client payload until the origin is connected.
	for {
		kind, data, err := ws.ReadMessage()
		if err != nil || kind != websocket.BinaryMessage {
			return
		}

		select {
		case <-s.done:
			return
		default:
		}

		if err := t.write(frameData, s.id, data); err != nil {
			return
		}
	}
}

func (a *application) handleHealth(w http.ResponseWriter, _ *http.Request) {
	result := map[string]any{
		"version": 2,
		"tunnel":  "disconnected",
		"streams": 0,
	}

	if t := a.getTunnel(); t != nil {
		t.mu.Lock()
		result["streams"] = len(t.streams)
		result["queuedBytes"] = t.queuedBytes
		t.mu.Unlock()

		result["tunnel"] = "connected"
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

	server := &http.Server{
		Addr:              ":" + port,
		Handler:           (&application{secret: secret}).handler(),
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
