// Protocol v2. Cloudflare initiates the tunnel; Arvan never dials Cloudflare.
package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

const (
	// Admin dashboard password. Change this one line if desired; no env variable needed.
	adminPassword = "NxYPvv2nWA7RZgRnvSGcNXRH"
	// Embedded shared secret: the Go server does not read TUNNEL_SECRET from the environment.
	tunnelSecret             = "544d3ce2e42b1b885f232e6ddcd52e785507c282bfb0394b6fa6f25158ab8c49"
	publicWSPath             = "/v1/orders/8472915360/current-location"
	tunnelPath               = "/__tunnel/connect"
	frameOpen           byte = 1
	frameData           byte = 2
	frameClose          byte = 3
	framePing           byte = 4
	framePong           byte = 5
	frameReady          byte = 7 // origin connected; client may now send payload
	maxPayload               = 2 * 1024 * 1024
	maxStreams               = 128
	maxStreamQueueBytes      = 4 * 1024 * 1024
	maxTunnelQueueBytes      = 16 * 1024 * 1024
	writeTimeout             = 10 * time.Second
)

var errClosed = errors.New("tunnel or stream closed")
var upgrader = websocket.Upgrader{
	ReadBufferSize:   32 * 1024,
	WriteBufferSize:  32 * 1024,
	HandshakeTimeout: 10 * time.Second,
	// Native VLESS clients may omit Origin. VLESS authentication happens at
	// the fixed origin; this relay cannot choose arbitrary destinations.
	CheckOrigin: func(_ *http.Request) bool { return true },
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
	if len(data) < 9 || len(data)-9 > maxPayload || uint64(binary.BigEndian.Uint32(data[5:9])) != uint64(len(data)-9) {
		return 0, 0, nil, false
	}
	kind, id := data[0], binary.BigEndian.Uint32(data[1:5])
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
	created     time.Time
	readyAt     atomic.Int64
	uploaded    atomic.Uint64
	downloaded  atomic.Uint64
	id          uint32
	ws          *websocket.Conn
	ready       chan struct{}
	done        chan struct{}
	queue       chan []byte
	queuedBytes int // protected by tunnel.mu
	readyOnce   sync.Once
	stopOnce    sync.Once
}

func (s *stream) stop() {
	s.stopOnce.Do(func() {
		close(s.done)
		// Close is safe concurrently with readers/writers. Never wait on a
		// blocked write mutex in order to interrupt a slow/disconnected peer.
		_ = s.ws.Close()
	})
}

type tunnel struct {
	generation    uint64
	connectedAt   time.Time
	pingSent      atomic.Int64
	lastPong      atomic.Int64
	rttNanos      atomic.Int64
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
	started    time.Time
	initOnce   sync.Once
	stats      relayCounters
	configMu   sync.RWMutex
	config     relaySettings
	historyMu  sync.Mutex
	history    []trafficSample
	events     []relayEvent
	lastSample time.Time
	lastUp     uint64
	lastDown   uint64
	admin      adminState
	preview    bool
	secret     string
	mu         sync.RWMutex
	current    *tunnel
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
		// Only close THIS tunnel's streams. A stale reader cannot destroy a
		// replacement tunnel's connections.
		for _, s := range all {
			s.stop()
		}
		a.stats.closed.Add(uint64(len(all)))
		a.addEvent("warning", "Tunnel disconnected", "Existing streams were closed. Waiting for the Worker to reconnect.")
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
		err = t.ws.WriteMessage(websocket.BinaryMessage, encodeFrame(kind, id, payload))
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
	cfg := t.app.settings()
	if !cfg.AcceptNew || len(t.streams) >= cfg.MaxStreams {
		return nil
	}
	for {
		t.nextID++
		if t.nextID != 0 && t.streams[t.nextID] == nil {
			break
		}
	}
	s := &stream{created: time.Now(), id: t.nextID, ws: ws, ready: make(chan struct{}), done: make(chan struct{}), queue: make(chan []byte, 64)}
	t.streams[s.id] = s
	t.app.stats.opened.Add(1)
	return s
}

func (t *tunnel) closeStream(id uint32, notify bool) {
	t.mu.Lock()
	s := t.streams[id]
	if s != nil {
		delete(t.streams, id) // delete BEFORE any reader/writer can close again
		t.queuedBytes -= s.queuedBytes
		s.queuedBytes = 0
	}
	t.mu.Unlock()
	if s == nil {
		return
	} // unknown/duplicate CLOSE never receives a CLOSE
	s.stop()
	t.app.stats.closed.Add(1)
	if notify {
		_ = t.write(frameClose, id, nil)
	}
}

// A slow user cannot block the tunnel's reader (and all other users). Queues
// are bounded by both message count and bytes, including an aggregate cap.
func (t *tunnel) enqueue(id uint32, payload []byte) {
	t.mu.Lock()
	s := t.streams[id]
	if s == nil {
		t.mu.Unlock()
		return
	}
	queued := false
	if s.queuedBytes+len(payload) <= maxStreamQueueBytes && t.queuedBytes+len(payload) <= maxTunnelQueueBytes {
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
		t.app.stats.queueDrops.Add(1)
		t.app.addEvent("warning", "Slow stream closed", fmt.Sprintf("Stream #%d exceeded its bounded delivery queue.", id))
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
				t.app.stats.writeErrors.Add(1)
				t.closeStream(s.id, true)
				return
			}
			s.downloaded.Add(uint64(len(payload)))
			t.app.stats.downloaded.Add(uint64(len(payload)))
		}
	}
}

func (t *tunnel) run() {
	defer t.shutdown()
	t.ws.SetReadLimit(maxPayload + 9)
	_ = t.ws.SetReadDeadline(time.Now().Add(70 * time.Second))
	t.ws.SetPongHandler(func(payload string) error {
		now := time.Now()
		sent, err := strconv.ParseInt(payload, 10, 64)
		if err == nil && sent == t.pingSent.Load() && sent > 0 && now.UnixNano() >= sent {
			t.rttNanos.Store(now.UnixNano() - sent)
		}
		t.lastPong.Store(now.UnixNano())
		return t.ws.SetReadDeadline(now.Add(70 * time.Second))
	})
	go func() {
		ticker := time.NewTicker(20 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-t.done:
				return
			case <-ticker.C:
				// Native RFC6455 ping, NOT an application message. Cloudflare
				// responds without running a JS message handler.
				sent := time.Now().UnixNano()
				t.pingSent.Store(sent)
				if err := t.ws.WriteControl(websocket.PingMessage, []byte(strconv.FormatInt(sent, 10)), time.Now().Add(writeTimeout)); err != nil {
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
				s.readyOnce.Do(func() { s.readyAt.Store(time.Now().UnixNano()); close(s.ready) })
			}
		case frameClose:
			t.mu.Lock()
			pending := t.streams[id]
			exists := pending != nil
			t.mu.Unlock()
			if pending != nil && pending.readyAt.Load() == 0 {
				t.app.stats.openFailures.Add(1)
				t.app.addEvent("warning", "Stream could not open", fmt.Sprintf("Stream #%d closed before the origin was ready.", id))
			}
			if !exists {
				t.unknownCloses.Add(1)
			}
			t.closeStream(id, false) // remote close: do NOT echo it
		case framePing:
			if err := t.write(framePong, 0, nil); err != nil {
				return
			}
		case framePong:
		default:
			return
		}
	}
}

func (a *application) authorized(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+a.secret)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func requireWS(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodGet || !websocket.IsWebSocketUpgrade(r) {
		http.Error(w, "websocket upgrade required", http.StatusUpgradeRequired)
		return false
	}
	return true
}

func (a *application) handleTunnel(w http.ResponseWriter, r *http.Request) {
	a.initialize()
	if !requireWS(w, r) {
		return
	}
	if r.Header.Get("X-Tunnel-Version") != "2" {
		http.Error(w, "deploy the v2 Worker and Go relay together", http.StatusConflict)
		return
	}
	ws, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	t := &tunnel{generation: a.stats.connections.Add(1), connectedAt: time.Now(), app: a, ws: ws, done: make(chan struct{}), streams: make(map[uint32]*stream)}
	a.mu.Lock()
	old := a.current
	a.current = t
	a.mu.Unlock()
	if old != nil {
		old.shutdown()
	}
	a.addEvent("success", "Tunnel connected", "Cloudflare established the reverse connection.")
	log.Print("Tunnel connected (v2)")
	t.run()
	log.Print("Tunnel disconnected (v2)")
}

func (a *application) handlePublic(w http.ResponseWriter, r *http.Request) {
	if !requireWS(w, r) {
		return
	}
	cfg := a.settings()
	if !cfg.AcceptNew {
		w.Header().Set("Retry-After", "5")
		http.Error(w, "new connections are paused", http.StatusServiceUnavailable)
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
		a.stats.readyTimeouts.Add(1)
		a.addEvent("warning", "Origin readiness timed out", fmt.Sprintf("Stream #%d did not become ready within 15 seconds.", s.id))
		return
	}
	// Reading starts only AFTER the origin is connected. The v1 implementation
	// could discard the initial VLESS handshake during the asynchronous dial.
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
		s.uploaded.Add(uint64(len(data)))
		a.stats.uploaded.Add(uint64(len(data)))
	}
}

func (a *application) handleHealth(w http.ResponseWriter, _ *http.Request) {
	result := map[string]any{"version": 2, "tunnel": "disconnected", "streams": 0}
	if t := a.getTunnel(); t != nil {
		t.mu.Lock()
		result["streams"], result["queuedBytes"] = len(t.streams), t.queuedBytes
		t.mu.Unlock()
		result["tunnel"] = "connected"
		result["framesIn"], result["framesOut"] = t.framesIn.Load(), t.framesOut.Load()
		result["unknownCloses"] = t.unknownCloses.Load()
		if ns := t.rttNanos.Load(); ns > 0 {
			result["rttMs"] = float64(ns) / 1e6
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(result)
}

func (a *application) handler() http.Handler {
	a.initialize()
	mux := http.NewServeMux()
	mux.HandleFunc("/admin", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/admin/", http.StatusTemporaryRedirect)
	})
	mux.HandleFunc("/admin/", a.handleAdmin)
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
	port := os.Getenv("PORT")
	if port == "" {
		port = "80"
	}

	app := &application{secret: tunnelSecret}
	app.initialize()
	go app.sampleLoop()
	server := &http.Server{
		Addr:              ":" + port,
		Handler:           app.handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       65 * time.Second,
		MaxHeaderBytes:    16 * 1024,
	}

	log.Printf(
		"v2 reverse relay on %s; public path %s; config=embedded-secret-v2; dashboard=/admin/",
		server.Addr,
		publicWSPath,
	)
	log.Fatal(server.ListenAndServe())
}

// Everything below is the Arvan-only admin plane. It does not query Cloudflare.
type relayCounters struct {
	uploaded      atomic.Uint64
	downloaded    atomic.Uint64
	opened        atomic.Uint64
	closed        atomic.Uint64
	connections   atomic.Uint64
	queueDrops    atomic.Uint64
	readyTimeouts atomic.Uint64
	openFailures  atomic.Uint64
	writeErrors   atomic.Uint64
}

type relaySettings struct {
	AcceptNew  bool `json:"acceptNew"`
	MaxStreams int  `json:"maxStreams"`
}

type trafficSample struct {
	Time     int64   `json:"time"`
	Upload   float64 `json:"upload"`
	Download float64 `json:"download"`
	Streams  int     `json:"streams"`
}

type relayEvent struct {
	Time   int64  `json:"time"`
	Level  string `json:"level"`
	Title  string `json:"title"`
	Detail string `json:"detail"`
}

type adminSession struct {
	CSRF    string
	Expires time.Time
}

type loginBucket struct {
	Since time.Time
	Count int
}

type adminState struct {
	mu           sync.Mutex
	passwordHash [32]byte
	enabled      bool
	sessions     map[string]adminSession
	attempts     map[string]loginBucket
	global       loginBucket
}

func (a *application) initialize() {
	a.initOnce.Do(func() {
		a.started = time.Now()
		a.lastSample = a.started
		a.config = relaySettings{AcceptNew: true, MaxStreams: maxStreams}
		a.history = make([]trafficSample, 0, 720)
		a.events = make([]relayEvent, 0, 100)
		a.admin.passwordHash = sha256.Sum256([]byte(adminPassword))
		a.admin.enabled = len(adminPassword) >= 12 && adminPassword != a.secret
		a.admin.sessions = make(map[string]adminSession)
		a.admin.attempts = make(map[string]loginBucket)
	})
}

func (a *application) settings() relaySettings {
	a.initialize()
	a.configMu.RLock()
	defer a.configMu.RUnlock()
	return a.config
}

func (a *application) addEvent(level, title, detail string) {
	a.initialize()
	a.historyMu.Lock()
	defer a.historyMu.Unlock()
	if len(a.events) == 100 {
		copy(a.events, a.events[1:])
		a.events = a.events[:99]
	}
	a.events = append(a.events, relayEvent{Time: time.Now().UnixMilli(), Level: level, Title: title, Detail: detail})
}

func (a *application) sample() {
	a.initialize()
	count := 0
	if t := a.getTunnel(); t != nil {
		t.mu.Lock()
		count = len(t.streams)
		t.mu.Unlock()
	}
	a.historyMu.Lock()
	defer a.historyMu.Unlock()
	now := time.Now()
	up, down := a.stats.uploaded.Load(), a.stats.downloaded.Load()
	elapsed := now.Sub(a.lastSample).Seconds()
	if elapsed <= 0 {
		return
	}
	point := trafficSample{Time: now.UnixMilli(), Upload: float64(up-a.lastUp) / elapsed, Download: float64(down-a.lastDown) / elapsed, Streams: count}
	if len(a.history) == 720 {
		copy(a.history, a.history[1:])
		a.history = a.history[:719]
	}
	a.history = append(a.history, point)
	a.lastSample, a.lastUp, a.lastDown = now, up, down
}

func (a *application) sampleLoop() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		a.sample()
	}
}

type streamView struct {
	ID       uint32  `json:"id"`
	State    string  `json:"state"`
	Age      float64 `json:"age"`
	Upload   uint64  `json:"upload"`
	Download uint64  `json:"download"`
	Queued   int     `json:"queued"`
}

func (a *application) overview(window int) map[string]any {
	a.initialize()
	now := time.Now()
	result := map[string]any{
		"version": "2.1", "preview": a.preview, "started": a.started.UnixMilli(), "uptime": now.Sub(a.started).Seconds(),
		"settings": a.settings(), "connected": false, "generation": "", "tunnelAge": 0,
		"rtt": nil, "heartbeatAge": nil, "streams": []streamView{}, "pending": 0, "queued": 0,
		"upload": a.stats.uploaded.Load(), "download": a.stats.downloaded.Load(),
		"opened": a.stats.opened.Load(), "closed": a.stats.closed.Load(),
		"connections": a.stats.connections.Load(), "queueDrops": a.stats.queueDrops.Load(),
		"readyTimeouts": a.stats.readyTimeouts.Load(), "openFailures": a.stats.openFailures.Load(), "writeErrors": a.stats.writeErrors.Load(),
		"queueLimit": maxTunnelQueueBytes, "streamLimit": maxStreams, "uploadRate": float64(0), "downloadRate": float64(0),
	}
	if t := a.getTunnel(); t != nil {
		result["connected"], result["generation"] = true, strconv.FormatUint(t.generation, 10)
		result["tunnelAge"] = now.Sub(t.connectedAt).Seconds()
		result["framesIn"], result["framesOut"] = t.framesIn.Load(), t.framesOut.Load()
		result["unknownCloses"] = t.unknownCloses.Load()
		if ns := t.rttNanos.Load(); ns > 0 {
			result["rtt"] = float64(ns) / 1e6
		}
		if ns := t.lastPong.Load(); ns > 0 {
			result["heartbeatAge"] = float64(now.UnixNano()-ns) / 1e9
		}
		pending := 0
		rows := make([]streamView, 0)
		t.mu.Lock()
		result["queued"] = t.queuedBytes
		for id, s := range t.streams {
			status := "ready"
			if s.readyAt.Load() == 0 {
				status = "pending"
				pending++
			}
			rows = append(rows, streamView{ID: id, State: status, Age: now.Sub(s.created).Seconds(), Upload: s.uploaded.Load(), Download: s.downloaded.Load(), Queued: s.queuedBytes})
		}
		t.mu.Unlock()
		sort.Slice(rows, func(i, j int) bool { return rows[i].ID < rows[j].ID })
		result["streams"], result["pending"] = rows, pending
	}
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	result["heapBytes"], result["goroutines"] = mem.Alloc, runtime.NumGoroutine()
	a.historyMu.Lock()
	points := make([]trafficSample, 0, 120)
	eligible := make([]trafficSample, 0, len(a.history))
	for _, p := range a.history {
		if p.Time >= now.Add(-time.Duration(window)*time.Second).UnixMilli() {
			eligible = append(eligible, p)
		}
	}
	// Average buckets rather than dropping samples: chart rates remain representative.
	stride := (len(eligible) + 119) / 120
	if stride < 1 {
		stride = 1
	}
	for i := 0; i < len(eligible); i += stride {
		end := i + stride
		if end > len(eligible) {
			end = len(eligible)
		}
		p := eligible[end-1]
		p.Upload = 0
		p.Download = 0
		for _, x := range eligible[i:end] {
			p.Upload += x.Upload
			p.Download += x.Download
		}
		p.Upload /= float64(end - i)
		p.Download /= float64(end - i)
		points = append(points, p)
	}
	if n := len(a.history); n > 0 {
		result["uploadRate"], result["downloadRate"] = a.history[n-1].Upload, a.history[n-1].Download
	}
	events := append([]relayEvent{}, a.events...)
	a.historyMu.Unlock()
	result["history"], result["events"] = points, events
	return result
}

func randomToken() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func adminJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func adminError(w http.ResponseWriter, status int, message string) {
	adminJSON(w, status, map[string]string{"error": message})
}

func readAdminJSON(w http.ResponseWriter, r *http.Request, value any) bool {
	if strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]) != "application/json" {
		adminError(w, 415, "Use application/json")
		return false
	}
	if deadlineWriter, ok := w.(interface{ SetReadDeadline(time.Time) error }); ok {
		_ = deadlineWriter.SetReadDeadline(time.Now().Add(10 * time.Second))
		defer deadlineWriter.SetReadDeadline(time.Time{})
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2048)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		r.Close = true
		adminError(w, 400, "Invalid request")
		return false
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		r.Close = true
		adminError(w, 400, "Invalid request")
		return false
	}
	return true
}

func sameAdminOrigin(r *http.Request) bool {
	raw := r.Header.Get("Origin")
	if raw == "" {
		return true
	} // Non-browser clients still need a session and CSRF token.
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && strings.EqualFold(u.Host, r.Host) && u.User == nil && u.Path == "" && u.RawQuery == "" && u.Fragment == ""
}

func (a *application) loginAllowed(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	now := time.Now()
	a.admin.mu.Lock()
	defer a.admin.mu.Unlock()
	for key, b := range a.admin.attempts {
		if now.Sub(b.Since) > time.Minute {
			delete(a.admin.attempts, key)
		}
	}
	b := a.admin.attempts[host]
	if b.Since.IsZero() {
		b.Since = now
	}
	if now.Sub(a.admin.global.Since) > time.Minute {
		a.admin.global = loginBucket{Since: now}
	}
	if b.Count >= 10 || a.admin.global.Count >= 60 || (len(a.admin.attempts) >= 128 && b.Count == 0) {
		return false
	}
	b.Count++
	a.admin.global.Count++
	a.admin.attempts[host] = b
	return true
}

func (a *application) session(r *http.Request) (string, adminSession, bool) {
	cookie, err := r.Cookie("atse_admin")
	if err != nil || len(cookie.Value) != 64 {
		return "", adminSession{}, false
	}
	a.admin.mu.Lock()
	defer a.admin.mu.Unlock()
	s, ok := a.admin.sessions[cookie.Value]
	if !ok || time.Now().After(s.Expires) {
		delete(a.admin.sessions, cookie.Value)
		return "", adminSession{}, false
	}
	return cookie.Value, s, true
}

func (a *application) setAdminCookie(w http.ResponseWriter, value string, expires time.Time, maxAge int) {
	cookie := &http.Cookie{Name: "atse_admin", Value: value, Path: "/admin/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: maxAge, Expires: expires}
	// Only the isolated local demo supports embedding in Arena's preview frame.
	// Production always keeps SameSite=Strict and rejects framing.
	if a.preview {
		cookie.SameSite = http.SameSiteNoneMode
		w.Header().Add("Set-Cookie", cookie.String()+"; Partitioned")
		return
	}
	http.SetCookie(w, cookie)
}

func (a *application) handleAdmin(w http.ResponseWriter, r *http.Request) {
	a.initialize()
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if !a.preview {
		w.Header().Set("X-Frame-Options", "DENY")
	}
	path := r.URL.Path
	if path == "/admin/" {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			adminError(w, 405, "Use GET")
			return
		}
		nonce, err := randomToken()
		if err != nil {
			adminError(w, 503, "Random source unavailable")
			return
		}
		csp := "default-src 'none'; script-src 'nonce-" + nonce + "'; style-src 'nonce-" + nonce + "'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'"
		if !a.preview {
			csp += "; frame-ancestors 'none'"
		}
		w.Header().Set("Content-Security-Policy", csp)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		page := strings.ReplaceAll(adminPage, "__NONCE__", nonce)
		page = strings.ReplaceAll(page, "__PREVIEW__", strconv.FormatBool(a.preview))
		_, _ = io.WriteString(w, page)
		return
	}
	if !strings.HasPrefix(path, "/admin/api/") {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		adminError(w, 405, "Method not allowed")
		return
	}
	if r.Method == http.MethodPost && !sameAdminOrigin(r) {
		adminError(w, 403, "Origin rejected")
		return
	}
	if path == "/admin/api/login" {
		if r.Method != http.MethodPost {
			adminError(w, 405, "Use POST")
			return
		}
		if !a.admin.enabled {
			adminError(w, 503, "Set a separate adminPassword of at least 12 characters in main.go")
			return
		}
		if !a.loginAllowed(r) {
			w.Header().Set("Retry-After", "60")
			adminError(w, 429, "Too many attempts. Try again in one minute.")
			return
		}
		var body struct {
			Password string `json:"password"`
		}
		if !readAdminJSON(w, r, &body) {
			return
		}
		hash := sha256.Sum256([]byte(body.Password))
		if len(body.Password) > 128 || subtle.ConstantTimeCompare(hash[:], a.admin.passwordHash[:]) != 1 {
			adminError(w, 401, "Incorrect password")
			return
		}
		token, err := randomToken()
		if err != nil {
			adminError(w, 503, "Random source unavailable")
			return
		}
		csrf, err := randomToken()
		if err != nil {
			adminError(w, 503, "Random source unavailable")
			return
		}
		session := adminSession{CSRF: csrf, Expires: time.Now().Add(12 * time.Hour)}
		a.admin.mu.Lock()
		for key, s := range a.admin.sessions {
			if time.Now().After(s.Expires) {
				delete(a.admin.sessions, key)
			}
		}
		if len(a.admin.sessions) >= 8 {
			var oldest string
			var earliest time.Time
			for key, s := range a.admin.sessions {
				if oldest == "" || s.Expires.Before(earliest) {
					oldest = key
					earliest = s.Expires
				}
			}
			delete(a.admin.sessions, oldest)
		}
		a.admin.sessions[token] = session
		a.admin.mu.Unlock()
		a.setAdminCookie(w, token, session.Expires, 43200)
		adminJSON(w, 200, map[string]any{"csrf": csrf, "expires": session.Expires.UnixMilli()})
		return
	}
	token, session, ok := a.session(r)
	if !ok {
		adminError(w, 401, "Sign in to continue")
		return
	}
	if r.Method == http.MethodPost && subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(session.CSRF)) != 1 {
		adminError(w, 403, "Session verification failed; reload and try again")
		return
	}
	switch path {
	case "/admin/api/session":
		if r.Method != http.MethodGet {
			adminError(w, 405, "Use GET")
			return
		}
		adminJSON(w, 200, map[string]any{"csrf": session.CSRF, "expires": session.Expires.UnixMilli()})
	case "/admin/api/overview":
		if r.Method != http.MethodGet {
			adminError(w, 405, "Use GET")
			return
		}
		window, _ := strconv.Atoi(r.URL.Query().Get("window"))
		if window != 300 && window != 900 && window != 3600 {
			window = 900
		}
		adminJSON(w, 200, a.overview(window))
	case "/admin/api/logout":
		if r.Method != http.MethodPost {
			adminError(w, 405, "Use POST")
			return
		}
		a.admin.mu.Lock()
		delete(a.admin.sessions, token)
		a.admin.mu.Unlock()
		a.setAdminCookie(w, "", time.Unix(1, 0), -1)
		adminJSON(w, 200, map[string]bool{"ok": true})
	case "/admin/api/settings":
		if r.Method != http.MethodPost {
			adminError(w, 405, "Use POST")
			return
		}
		var body struct {
			AcceptNew  *bool `json:"acceptNew"`
			MaxStreams int   `json:"maxStreams"`
		}
		if !readAdminJSON(w, r, &body) {
			return
		}
		if body.AcceptNew == nil || body.MaxStreams < 1 || body.MaxStreams > maxStreams {
			adminError(w, 400, "Connection limit must be 1–128 and acceptNew must be provided")
			return
		}
		a.configMu.Lock()
		a.config = relaySettings{AcceptNew: *body.AcceptNew, MaxStreams: body.MaxStreams}
		a.configMu.Unlock()
		a.addEvent("info", "Connection settings updated", fmt.Sprintf("Accept new connections: %t. Maximum streams: %d. Existing streams are not interrupted.", *body.AcceptNew, body.MaxStreams))
		adminJSON(w, 200, map[string]bool{"ok": true})
	case "/admin/api/reconnect", "/admin/api/close":
		if r.Method != http.MethodPost {
			adminError(w, 405, "Use POST")
			return
		}
		var body struct {
			Generation string `json:"generation"`
			ID         uint32 `json:"id"`
		}
		if !readAdminJSON(w, r, &body) {
			return
		}
		t := a.getTunnel()
		if t == nil || body.Generation != strconv.FormatUint(t.generation, 10) {
			adminError(w, 409, "Tunnel changed. Refresh before trying again.")
			return
		}
		if path == "/admin/api/reconnect" {
			a.addEvent("warning", "Reconnect requested", "Administrator requested a fresh tunnel. Active users will reconnect.")
			t.shutdown()
		} else {
			t.mu.Lock()
			_, exists := t.streams[body.ID]
			t.mu.Unlock()
			if !exists {
				adminError(w, 409, "Stream already ended")
				return
			}
			a.addEvent("info", "Stream closed by administrator", fmt.Sprintf("Stream #%d was disconnected.", body.ID))
			t.closeStream(body.ID, true)
		}
		adminJSON(w, 200, map[string]bool{"ok": true})
	default:
		adminError(w, 404, "Not found")
	}
}

// Embedded UI: one main.go, no frontend build, CDN, fonts, or extra Docker COPY.
const adminPage = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light"><title>ATSE · Relay control</title>
<style nonce="__NONCE__">
:root{--ink:#1b302b;--muted:#7b8580;--green:#177a60;--pale:#e9f4ec;--line:#e4e8e2;--paper:#f5f6f2;--gold:#d4a15b;--red:#b4493f;--shadow:0 3px 14px #1a302b04}*{box-sizing:border-box}body{margin:0;background:var(--paper);color:var(--ink);font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}button,input,select{font:inherit}button,a,input,select{outline-offset:4px}button{cursor:pointer}button:disabled{opacity:.45;cursor:not-allowed}a{color:inherit;text-decoration:none}.hidden,[hidden]{display:none!important}.icon{width:18px;height:18px;fill:none;stroke:currentColor;stroke-width:1.7;stroke-linecap:round;stroke-linejoin:round;flex-shrink:0}.brand{display:flex;align-items:center;gap:11px;font-size:24px;letter-spacing:1px;font-weight:720}.brand-mark{display:grid;place-items:center;background:#cce5c4;border-radius:10px;width:36px;height:36px;color:#20372b}.brand-mark svg{width:23px;height:23px}.small-cap{font-size:10px;font-weight:650;letter-spacing:1.8px;text-transform:uppercase}.muted{color:var(--muted)}.mono{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;letter-spacing:-.3px}.btn{border:1px solid var(--line);border-radius:8px;background:white;color:var(--ink);padding:9px 14px;display:inline-flex;align-items:center;justify-content:center;gap:7px;font-size:12px;font-weight:550;white-space:nowrap;transition:background .15s}.btn:hover{background:#eef2eb}.btn-primary{background:#243d32;border-color:#243d32;color:white}.btn-primary:hover{background:#355442}.btn-danger{color:var(--red);border-color:#edcfc8;background:#fff9f7}.btn-quiet{background:transparent;border-color:transparent;color:var(--muted)}.btn-icon{width:34px;height:34px;padding:0}.pill{display:inline-flex;align-items:center;gap:6px;border-radius:5px;padding:4px 8px;background:var(--pale);color:var(--green);font-size:10px;font-weight:650;white-space:nowrap}.pill.warn{background:#fbf1df;color:#977333}.pill.off{background:#f7e9e4;color:var(--red)}.dot{width:6px;height:6px;background:currentColor;border-radius:50%;display:inline-block}.shell{min-height:100vh;display:grid;grid-template-columns:220px 1fr}.sidebar{background:#192d26;color:#ccd5cb;padding:32px 20px 22px;display:flex;flex-direction:column;position:fixed;inset:0 auto 0 0;width:220px;z-index:20}.sidebar .brand{color:#f5f5e9;padding-left:10px}.sidebar-sub{color:#7d9385;font-size:11px;margin:6px 0 42px 57px;letter-spacing:.2px}.nav-title{color:#78917f;padding:0 13px;margin-bottom:13px}.nav{display:flex;flex-direction:column;gap:5px}.nav button{border:0;background:transparent;color:#9fb3a4;border-radius:7px;display:flex;align-items:center;gap:12px;padding:12px 13px;text-align:left;font-size:12px}.nav button:hover{background:#ffffff08;color:white}.nav button.active{background:#d8e6cb;color:#213b2c;font-weight:650}.nav .nav-count{margin-left:auto;min-width:21px;border:1px solid currentColor;opacity:.65;font-size:9px;text-align:center;border-radius:4px}.sidebar-bottom{margin-top:auto}.sidebar-note{padding:17px 12px;margin-bottom:18px;border-top:1px solid #ffffff12}.sidebar-note .small-cap{color:#8aa08f;font-size:9px}.route{margin:10px 0 5px;display:flex;align-items:center;justify-content:space-between;font-size:11px;color:#d3dfce}.route svg{color:#78917f;width:40px}.sidebar-note p{font-size:10px;color:#819587;margin:10px 0 0;line-height:1.7}.account{border-top:1px solid #ffffff12;padding:18px 8px 0;display:flex;align-items:center;gap:9px}.avatar{display:grid;place-items:center;width:31px;height:31px;border-radius:50%;background:#31483a;color:#c5d8c3;font-size:11px}.account-name{font-size:11px;color:#dce5d6}.account-role{font-size:9px;color:#839c89}.account .btn{color:#8fa58f;margin-left:auto}.main{grid-column:2;min-width:0}.topbar{height:73px;border-bottom:1px solid var(--line);display:flex;justify-content:space-between;align-items:center;padding:0 37px;background:#fafbf8}.breadcrumb{font-size:11px;color:#90988d;display:flex;align-items:center;gap:12px}.breadcrumb strong{font-weight:500;color:#354b3c}.top-right{display:flex;align-items:center;gap:15px;font-size:10px;color:#7e887b}.top-right .pill{background:transparent;font-size:10px;padding:0}.top-right .avatar{background:#e6ecdf;color:#667c5e;border:3px solid #f4f6f0;width:34px;height:34px}.content{max-width:1540px;padding:30px 37px 22px;margin:auto}.page-heading{display:flex;justify-content:space-between;gap:18px;align-items:center;margin-bottom:25px}.page-heading h1{font-size:27px;letter-spacing:-1px;line-height:1.2;margin:0 0 8px;font-weight:600}.page-heading p{margin:0;font-size:11px;color:var(--muted)}.heading-actions{display:flex;gap:8px;align-items:center}.notice{padding:11px 14px;border:1px solid #eadbbf;border-radius:8px;background:#fcf6e9;color:#8c733a;font-size:11px;display:flex;align-items:center;gap:8px;margin-bottom:18px}.notice.error{border-color:#edcfc8;background:#fff2ee;color:#a14c40}.metrics{display:grid;grid-template-columns:repeat(4,1fr);gap:15px;margin-bottom:20px}.metric{background:white;border:1px solid var(--line);border-radius:10px;padding:19px 20px 17px;box-shadow:var(--shadow);position:relative;overflow:hidden}.metric-head{display:flex;align-items:center;justify-content:space-between;font-size:11px;color:#7c887e}.metric-head .icon-box{background:#f1f5ee;border-radius:6px;width:28px;height:28px;display:grid;place-items:center;color:#708570}.metric-head .icon{width:14px;height:14px}.metric-value{font-size:29px;font-weight:550;letter-spacing:-1px;line-height:1.2;margin:13px 0 10px;min-height:35px}.metric-value span{font-size:13px;font-weight:400;color:#879182;letter-spacing:0;margin-left:3px}.metric-foot{font-size:10px;display:flex;gap:6px;align-items:center;color:#8d968b}.metric-foot b{font-weight:500;color:var(--green)}.card{background:white;border:1px solid var(--line);border-radius:10px;box-shadow:var(--shadow);overflow:hidden}.card-head{display:flex;justify-content:space-between;align-items:center;padding:21px 22px 0;gap:12px}.card-head h2{font-size:13px;letter-spacing:-.15px;font-weight:600;margin:0}.card-head p{font-size:10px;margin:3px 0 0;color:var(--muted)}.card-head .btn{font-size:10px;padding:5px 7px}.middle{display:grid;grid-template-columns:minmax(0,1fr) 290px;gap:20px;margin-bottom:20px}.chart-card{min-width:0}.chart-tools{display:flex;gap:16px;align-items:center;font-size:10px}.legend-item{display:flex;align-items:center;gap:5px;color:#82907f}.legend-line{width:12px;height:2px;border-radius:2px;background:var(--green)}.legend-line.gold{background:var(--gold)}select{background:white;border:1px solid var(--line);color:#66745f;padding:6px 8px;border-radius:6px;font-size:10px;max-width:100%}.chart-summary{display:flex;gap:25px;padding:20px 22px 2px}.chart-current{font-size:17px;letter-spacing:-.4px}.chart-current small{font-size:10px;color:#8c9587;letter-spacing:0}.chart-label{font-size:9px;color:#899382;margin-top:2px}.chart-wrap{padding:0 18px 0 6px;position:relative;height:206px}.chart{width:100%;height:100%;display:block}.chart text{font-family:inherit;font-size:9px;fill:#9ba497}.chart-empty{position:absolute;inset:0;display:grid;place-items:center;color:#8b9684;font-size:11px}.chart-footer{border-top:1px solid #f0f2ed;padding:11px 22px;font-size:9px;color:#98a08f;display:flex;justify-content:space-between;gap:10px}.health-state{padding:23px 22px 20px;display:flex;align-items:center;gap:13px}.health-orb{width:44px;height:44px;border-radius:50%;background:#ecf5e7;display:grid;place-items:center;border:6px solid #f6faf3;color:#4a9365;flex-shrink:0}.health-orb.off{color:var(--red);background:#f8e7df;border-color:#fff5ef}.health-state strong{font-size:15px;font-weight:550}.health-state p{margin:3px 0 0;font-size:10px;color:#87947f}.health-list{padding:0 22px}.health-row{display:flex;align-items:center;justify-content:space-between;padding:10px 0;border-top:1px solid #f0f2ed;font-size:10px;color:#88917f}.health-row b{font-size:10px;color:#41563c;font-weight:500}.health-row .icon{width:13px;height:13px;vertical-align:middle;margin-right:6px}.health-foot{padding:16px 22px;font-size:9px;color:#99a08f;border-top:1px solid #f0f2ed;margin-top:7px}.section-bottom{display:grid;grid-template-columns:minmax(0,1fr) 290px;gap:20px;margin-bottom:20px}.table-wrap{overflow:auto;margin-top:15px}table{width:100%;border-collapse:collapse;text-align:left;white-space:nowrap}th{font-size:9px;text-transform:uppercase;letter-spacing:.65px;font-weight:500;color:#969f91;background:#fbfcf9;border-top:1px solid #f0f2ed;border-bottom:1px solid #f0f2ed;padding:10px 20px}td{font-size:11px;padding:12px 20px;border-bottom:1px solid #f0f2ed;color:#68785e}td:first-child{color:#344e33;font-weight:500}tbody tr:last-child td{border-bottom:0}tbody tr:hover{background:#fcfdf9}td .pill{font-size:9px;padding:3px 6px}.stream-name{display:flex;align-items:center;gap:8px}.stream-name svg{width:13px;height:13px;color:#7d9171}.row-close{border:0;background:transparent;color:#97a18d;border-radius:4px;padding:4px;display:flex}.row-close:hover{background:#faece5;color:#b75d44}.row-close svg{width:13px;height:13px}.empty-row{text-align:center;padding:32px;color:#99a28e;font-weight:400!important}.table-footer{padding:11px 21px;border-top:1px solid #f0f2ed;color:#98a18e;font-size:9px;display:flex;justify-content:space-between;align-items:center}.activity-list{padding:7px 22px 10px}#all-events{max-height:650px;overflow:auto}#active-dot{color:var(--green)}.event{display:flex;gap:11px;padding:14px 0;border-bottom:1px solid #f0f2ed}.event:last-child{border-bottom:0}.event-mark{width:25px;height:25px;border-radius:50%;display:grid;place-items:center;background:#f1f5eb;color:#739663;flex-shrink:0}.event-mark .icon{width:12px;height:12px}.event-mark.warning{background:#fbf0da;color:#bc9648}.event-title{font-size:10px;font-weight:550;color:#536849}.event-detail{font-size:9px;color:#929d87;margin-top:2px;line-height:1.6}.event-time{font-size:9px;color:#a0a894;margin-top:4px}.bottom-note{display:flex;justify-content:space-between;align-items:center;gap:10px;border-top:1px solid var(--line);padding-top:17px;color:#99a18f;font-size:9px}.bottom-note span{display:flex;align-items:center;gap:6px}.bottom-note .icon{width:12px;height:12px}.view{display:none}.view.active{display:block}.toolbar{padding:20px 22px 0;display:flex;justify-content:space-between;gap:10px;align-items:center}.search-wrap{position:relative;display:flex;align-items:center;gap:8px;border:1px solid var(--line);padding:8px 11px;border-radius:7px;background:#fcfdf9}.search-wrap .icon{width:14px;height:14px;color:#94a086}.search-wrap input{border:0;outline:none;background:transparent;font-size:11px;width:180px;color:var(--ink)}.settings-layout{display:grid;grid-template-columns:minmax(0,1fr) 290px;gap:20px}.settings-body{padding:8px 24px 22px}.setting-row{display:flex;justify-content:space-between;align-items:center;gap:24px;padding:23px 0;border-bottom:1px solid #edf0e8}.setting-row h3{font-size:12px;font-weight:550;margin:0 0 5px}.setting-row p{font-size:10px;color:#89957e;margin:0;max-width:400px}.setting-row input[type=number]{width:82px;padding:9px;border:1px solid var(--line);border-radius:7px;color:var(--ink);background:#fcfdf9;font-size:13px}.toggle{position:relative;display:inline-block;width:38px;height:22px;flex-shrink:0}.toggle input{position:absolute;opacity:0;width:100%;height:100%;margin:0;cursor:pointer;z-index:1}.toggle span{position:absolute;inset:0;background:#d4dbca;border-radius:30px;transition:.15s}.toggle span:after{content:"";position:absolute;width:16px;height:16px;left:3px;top:3px;border-radius:50%;background:white;box-shadow:0 1px 3px #0002;transition:.15s}.toggle input:checked+span{background:#417a4e}.toggle input:checked+span:after{transform:translateX(16px)}.toggle input:focus-visible+span{outline:2px solid #718e60;outline-offset:4px}.settings-actions{padding-top:22px;display:flex;align-items:center;gap:12px}.settings-actions small{font-size:10px;color:#98a18f}.side-copy{padding:22px;font-size:11px;color:#8a967e;line-height:1.9}.side-copy h3{color:#53694a;font-weight:550;font-size:12px;margin:0 0 12px}.side-copy ul{padding-left:16px;margin:0}.side-copy .icon{width:25px;height:25px;color:#769569;margin-bottom:14px}.login{min-height:100vh;display:grid;grid-template-columns:1.05fr 1fr}.login-art{background:#192d26;color:#d9e6cf;padding:55px 65px;display:flex;flex-direction:column;position:relative;overflow:hidden}.login-art:after{content:"";position:absolute;width:500px;height:500px;border:1px solid #a7c49717;border-radius:50%;right:-120px;bottom:-190px;box-shadow:0 0 0 60px #a7c49706,0 0 0 120px #a7c49705,0 0 0 180px #a7c49704}.login-art h1{font-size:48px;font-weight:450;letter-spacing:-2px;line-height:1.16;margin:0 0 20px}.login-art p{color:#92ab92;max-width:310px;line-height:1.9;font-size:13px}.login-art .tagline{margin:auto 0;z-index:1}.login-art .small-cap{color:#9ab094;margin-bottom:24px}.login-art footer{font-size:10px;color:#799476}.login-main{display:flex;align-items:center;justify-content:center;padding:30px}.login-form{max-width:330px;width:100%}.login-form h2{font-size:25px;letter-spacing:-.7px;font-weight:550;margin:0 0 8px}.login-form p{font-size:12px;color:#8a947f;margin:0 0 28px}.login-form label{display:block;font-size:11px;font-weight:550;margin-bottom:8px}.login-form input{padding:12px 14px;border:1px solid #dce2d4;background:white;border-radius:7px;width:100%;color:var(--ink);font-size:13px}.login-form .btn{margin-top:17px;width:100%;padding:12px}.login-form .login-help{font-size:10px;margin-top:24px;color:#9ca48f;line-height:1.8}.login-error{font-size:11px;color:var(--red);margin-top:10px;min-height:17px}.demo-note{border:1px solid #dfe7d5;border-radius:6px;background:#eaf1e0;padding:10px;color:#667d54;font-size:10px;margin-bottom:18px}.toast{position:fixed;bottom:25px;left:calc(50% + 110px);transform:translateX(-50%);background:#263f2c;color:#eef4e7;padding:12px 19px;border-radius:8px;font-size:12px;box-shadow:0 6px 30px #172b2630;z-index:100;max-width:90vw}.toast.error{background:#8e4536}dialog{border:1px solid var(--line);border-radius:14px;padding:28px;max-width:410px;width:calc(100% - 32px);box-shadow:0 20px 100px #16251f40;color:var(--ink)}dialog::backdrop{background:#15231c65;backdrop-filter:blur(3px)}dialog h2{font-size:20px;font-weight:550;margin:0 0 10px;letter-spacing:-.5px}dialog p{font-size:12px;color:#859176;line-height:1.8;margin:0 0 24px}.dialog-actions{display:flex;justify-content:flex-end;gap:8px}.mobile-brand,.mobile-menu{display:none}
@media(min-width:1500px){.chart-wrap{height:245px}.content{padding-top:37px}}@media(max-width:1200px){.sidebar{width:190px;padding-left:14px;padding-right:14px}.shell{grid-template-columns:190px 1fr}.content{padding:25px}.topbar{padding:0 25px}.middle,.section-bottom,.settings-layout{grid-template-columns:minmax(0,1fr) 255px;gap:15px}.metric{padding:16px}.metric-value{font-size:25px}.metrics{gap:12px}.chart-tools{gap:9px}.legend-item{display:none}th,td{padding-left:15px;padding-right:15px}.toast{left:calc(50% + 95px)}}@media(max-width:1000px){.middle,.section-bottom{grid-template-columns:1fr}.health-card{display:none}.section-bottom>.card:last-child{display:none}.settings-layout{grid-template-columns:1fr}.metrics{grid-template-columns:repeat(2,1fr)}.chart-wrap{height:240px}.legend-item{display:flex}.page-heading h1{font-size:25px}}@media(max-width:650px){.shell{grid-template-columns:1fr}.main{grid-column:1}.sidebar{transform:translateX(-100%);transition:.2s;width:220px;box-shadow:10px 0 80px #1d332b30}.sidebar.open{transform:translateX(0)}.topbar{height:60px;padding:0 18px}.mobile-menu{display:flex}.breadcrumb{gap:9px}.top-right{gap:10px}.top-right .top-time{display:none}.content{padding:23px 17px}.page-heading{align-items:flex-start;gap:10px;margin-bottom:20px}.page-heading h1{font-size:23px}.page-heading p{font-size:10px;max-width:220px}.heading-actions .btn{padding:8px}.heading-actions .btn .desktop-label{display:none}.metric{padding:15px}.metric-value{font-size:25px;margin-top:10px}.metric-foot{font-size:9px}.metrics{gap:10px;margin-bottom:15px}.metric-head{font-size:10px}.card-head{padding:18px 16px 0}.chart-summary{padding-left:16px}.chart-tools{gap:7px}.chart-tools .legend-item{display:none}.chart-wrap{height:195px}.chart-footer{padding:10px 16px;font-size:8px}.bottom-note{align-items:flex-start;font-size:8px;flex-direction:column;gap:7px}.toolbar{padding:17px 16px 0}.search-wrap input{width:110px}.table-wrap{margin-top:13px}.login{grid-template-columns:1fr}.login-art{display:none}.login-main{min-height:100vh;padding:25px}.mobile-brand{display:flex;margin-bottom:50px}.toast{left:50%;width:max-content;font-size:11px}.setting-row{gap:15px}.settings-actions{flex-wrap:wrap}.settings-body{padding-left:17px;padding-right:17px}.card-head h2{font-size:12px}}
</style></head><body>
<svg class="hidden" xmlns="http://www.w3.org/2000/svg"><defs>
<symbol id="i-grid" viewBox="0 0 24 24"><rect x="3" y="3" width="7" height="7" rx="1.4"/><rect x="14" y="3" width="7" height="7" rx="1.4"/><rect x="3" y="14" width="7" height="7" rx="1.4"/><rect x="14" y="14" width="7" height="7" rx="1.4"/></symbol>
<symbol id="i-link" viewBox="0 0 24 24"><path d="M10 13a5 5 0 0 0 7 0l3-3a5 5 0 0 0-7-7l-2 2M14 11a5 5 0 0 0-7 0l-3 3a5 5 0 0 0 7 7l2-2"/></symbol>
<symbol id="i-activity" viewBox="0 0 24 24"><path d="M2 12h5l3-8 4 16 3-8h5"/></symbol>
<symbol id="i-sliders" viewBox="0 0 24 24"><path d="M4 5h16M4 12h16M4 19h16"/><circle cx="9" cy="5" r="2" fill="currentColor"/><circle cx="15" cy="12" r="2" fill="currentColor"/><circle cx="8" cy="19" r="2" fill="currentColor"/></symbol>
<symbol id="i-down" viewBox="0 0 24 24"><path d="M12 3v13m-5-5 5 5 5-5M4 17v4h16v-4"/></symbol><symbol id="i-up" viewBox="0 0 24 24"><path d="M12 17V4m-5 5 5-5 5 5M4 17v4h16v-4"/></symbol>
<symbol id="i-clock" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 6v6l4 2"/></symbol><symbol id="i-check" viewBox="0 0 24 24"><path d="m5 12 4 4L19 6"/></symbol>
<symbol id="i-refresh" viewBox="0 0 24 24"><path d="M20 7v5h-5M4 17v-5h5M19 11a7 7 0 0 0-12-5L4 9m1 4a7 7 0 0 0 12 5l3-3"/></symbol>
<symbol id="i-arrow" viewBox="0 0 24 24"><path d="M4 12h16m-6-6 6 6-6 6"/></symbol><symbol id="i-exit" viewBox="0 0 24 24"><path d="M9 4H4v16h5m2-8h10m-4-4 4 4-4 4"/></symbol>
<symbol id="i-shield" viewBox="0 0 24 24"><path d="m12 2 8 4v6c0 5-8 10-8 10S4 17 4 12V6z"/><path d="m8 12 3 3 5-6"/></symbol><symbol id="i-close" viewBox="0 0 24 24"><path d="m6 6 12 12M6 18 18 6"/></symbol>
<symbol id="i-search" viewBox="0 0 24 24"><circle cx="10" cy="10" r="6"/><path d="m15 15 6 6"/></symbol><symbol id="i-menu" viewBox="0 0 24 24"><path d="M4 6h16M4 12h16M4 18h16"/></symbol><symbol id="i-info" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 11v6m0-10v1"/></symbol>
<symbol id="i-logo" viewBox="0 0 24 24"><path d="M5 18V9a7 7 0 0 1 14 0v9M9 18V9a3 3 0 0 1 6 0v9"/><path d="M3 21h18"/></symbol>
</defs></svg>
<section id="login" class="login">
 <div class="login-art"><div class="brand"><span class="brand-mark"><svg class="icon"><use href="#i-logo"/></svg></span>ATSE</div><div class="tagline"><div class="small-cap">A little more visibility.</div><h1>One tunnel.<br>A clearer view.</h1><p>A quiet control room for your connection. Know what is flowing, see what needs attention, and keep everything moving.</p></div><footer>REVERSE RELAY &nbsp; / &nbsp; PRIVATE CONTROL PLANE</footer></div>
 <div class="login-main"><form id="login-form" class="login-form"><div class="brand mobile-brand"><span class="brand-mark"><svg class="icon"><use href="#i-logo"/></svg></span>ATSE</div><div id="demo-login" class="demo-note hidden">Interactive preview · local sample traffic only.<br>Password: <b>demo-dashboard-only</b></div><h2>Welcome to your control room.</h2><p>Sign in to manage your Arvan relay.</p><label for="password">Admin password</label><input id="password" type="password" autocomplete="current-password" required maxlength="128" placeholder="Enter your admin password"><div id="login-error" class="login-error" role="alert"></div><button class="btn btn-primary" id="login-button" type="submit">Sign in <svg class="icon"><use href="#i-arrow"/></svg></button><p class="login-help">Use the <span class="mono">adminPassword</span> set near the top of main.go. This is separate from your tunnel secret.</p></form></div>
</section>
<div id="app" class="shell hidden">
 <aside class="sidebar" id="sidebar"><div class="brand"><span class="brand-mark"><svg class="icon"><use href="#i-logo"/></svg></span>ATSE</div><div class="sidebar-sub">Relay control</div><div class="small-cap nav-title">Workspace</div><nav class="nav" aria-label="Main navigation"><button data-view="overview" class="active"><svg class="icon"><use href="#i-grid"/></svg>Overview</button><button data-view="connections"><svg class="icon"><use href="#i-link"/></svg>Connections<span id="nav-count" class="nav-count">0</span></button><button data-view="activity"><svg class="icon"><use href="#i-activity"/></svg>Activity</button><button data-view="settings"><svg class="icon"><use href="#i-sliders"/></svg>Settings</button></nav><div class="sidebar-bottom"><div class="sidebar-note"><div class="small-cap">Your connection</div><div class="route"><span>Cloudflare</span><svg class="icon"><use href="#i-arrow"/></svg><span>Arvan</span></div><p>Reverse connection.<br>Same path. Better visibility.</p></div><div class="account"><span class="avatar">A</span><div><div class="account-name">Administrator</div><div class="account-role">Private workspace</div></div><button class="btn btn-icon btn-quiet" id="logout" aria-label="Sign out" title="Sign out"><svg class="icon"><use href="#i-exit"/></svg></button></div></div></aside>
 <main class="main"><header class="topbar"><div class="breadcrumb"><button class="btn btn-icon btn-quiet mobile-menu" id="menu" aria-label="Toggle navigation"><svg class="icon"><use href="#i-menu"/></svg></button><svg class="icon"><use href="#i-grid"/></svg><span>Workspace</span><span>/</span><strong id="breadcrumb-view">Overview</strong></div><div class="top-right"><span class="top-time" id="top-time"></span><span class="pill" id="live-status"><span class="dot"></span>Live updates</span><span class="avatar">A</span></div></header>
 <div class="content"><div class="page-heading"><div><h1 id="page-title">Tunnel overview</h1><p id="page-description">A clear picture of your connection, in real time.</p></div><div class="heading-actions"><button id="refresh" class="btn btn-icon" title="Refresh now" aria-label="Refresh now"><svg class="icon"><use href="#i-refresh"/></svg></button><button id="reconnect" class="btn btn-primary"><svg class="icon"><use href="#i-refresh"/></svg><span class="desktop-label">Reconnect tunnel</span></button></div></div>
 <div id="preview-note" class="notice hidden"><svg class="icon"><use href="#i-info"/></svg>Interactive preview · local echo traffic, not your production relay. Controls only affect this demo.</div><div id="connection-notice" class="notice hidden" role="status"></div><div id="error-banner" class="notice error hidden" role="alert"></div>
 <section id="view-overview" class="view active">
  <div class="metrics"><div class="metric"><div class="metric-head">Total download<span class="icon-box"><svg class="icon"><use href="#i-down"/></svg></span></div><div class="metric-value" id="total-down">—</div><div class="metric-foot"><b id="down-speed">—</b><span>current transfer rate</span></div></div><div class="metric"><div class="metric-head">Total upload<span class="icon-box"><svg class="icon"><use href="#i-up"/></svg></span></div><div class="metric-value" id="total-up">—</div><div class="metric-foot"><b id="up-speed">—</b><span>current transfer rate</span></div></div><div class="metric"><div class="metric-head">Active connections<span class="icon-box"><svg class="icon"><use href="#i-link"/></svg></span></div><div class="metric-value" id="active-count">—</div><div class="metric-foot"><span class="dot" id="active-dot"></span><span id="stream-capacity">Waiting for relay</span></div></div><div class="metric"><div class="metric-head">Tunnel round trip<span class="icon-box"><svg class="icon"><use href="#i-activity"/></svg></span></div><div class="metric-value" id="latency">—</div><div class="metric-foot"><span id="latency-note">Measured by the native heartbeat</span></div></div></div>
  <div class="middle"><div class="card chart-card"><div class="card-head"><div><h2>Traffic throughput</h2><p>Your connection, over time</p></div><div class="chart-tools"><span class="legend-item"><i class="legend-line"></i>Download</span><span class="legend-item"><i class="legend-line gold"></i>Upload</span><select id="window" aria-label="Chart time range"><option value="300">Last 5 minutes</option><option value="900" selected>Last 15 minutes</option><option value="3600">Last hour</option></select></div></div><div class="chart-summary"><div><div class="chart-current" id="chart-down">—</div><div class="chart-label">DOWNLOAD / SECOND</div></div><div><div class="chart-current" id="chart-up">—</div><div class="chart-label">UPLOAD / SECOND</div></div></div><div class="chart-wrap"><svg id="traffic-chart" class="chart" viewBox="0 0 700 205" preserveAspectRatio="none" role="img" aria-label="Download and upload throughput history"></svg><div class="chart-empty hidden" id="chart-empty">Collecting the first sample…</div></div><div class="chart-footer"><span>Sampled every 5 seconds · forwarded payload bytes</span><span id="chart-sample-count">0 samples</span></div></div>
   <div class="card health-card"><div class="card-head"><h2>Connection health</h2><svg class="icon muted"><use href="#i-shield"/></svg></div><div class="health-state"><div class="health-orb" id="health-orb"><svg class="icon"><use href="#i-check"/></svg></div><div><strong id="health-title">Connecting</strong><p id="health-sub">Waiting for a tunnel</p></div></div><div class="health-list"><div class="health-row"><span><svg class="icon"><use href="#i-clock"/></svg>Tunnel uptime</span><b id="tunnel-age">—</b></div><div class="health-row"><span>Pending connections</span><b id="pending-count">0</b></div><div class="health-row"><span>Delivery queue</span><b id="queue-size">0 B</b></div><div class="health-row"><span>Reconnects since restart</span><b id="reconnect-count">0</b></div><div class="health-row"><span>Go heap</span><b id="heap-size">—</b></div></div><div class="health-foot">Protected by bounded queues &amp; write deadlines.</div></div></div>
  <div class="section-bottom"><div class="card"><div class="card-head"><div><h2>Active connections <span class="pill" id="connection-chip">0 live</span></h2><p>Individual streams through your relay</p></div><button class="btn btn-quiet" data-view="connections">View all <svg class="icon"><use href="#i-arrow"/></svg></button></div><div class="table-wrap"><table><thead><tr><th>Connection</th><th>Status</th><th>Duration</th><th>Download</th><th></th></tr></thead><tbody id="overview-rows"></tbody></table></div><div class="table-footer"><span id="overview-footer">No active streams</span><span>No browsing contents recorded</span></div></div><div class="card"><div class="card-head"><h2>Recent activity</h2><button class="btn btn-quiet" data-view="activity" aria-label="View all activity"><svg class="icon"><use href="#i-arrow"/></svg></button></div><div class="activity-list" id="recent-events"></div></div></div>
 </section>
 <section id="view-connections" class="view"><div class="card"><div class="toolbar"><div class="search-wrap"><svg class="icon"><use href="#i-search"/></svg><input id="stream-search" placeholder="Find a stream ID…" aria-label="Find a stream ID"></div><select id="stream-filter" aria-label="Filter stream status"><option value="all">All connections</option><option value="ready">Ready</option><option value="pending">Pending</option></select></div><div class="table-wrap"><table><thead><tr><th>Connection</th><th>Status</th><th>Duration</th><th>Download</th><th>Upload</th><th>Queued</th><th></th></tr></thead><tbody id="all-rows"></tbody></table></div><div class="table-footer"><span id="all-footer"></span><div><button id="prev-page" class="btn btn-quiet" aria-label="Previous page">←</button><span id="page-number"></span><button id="next-page" class="btn btn-quiet" aria-label="Next page">→</button></div></div></div></section>
 <section id="view-activity" class="view"><div class="metrics"><div class="metric"><div class="metric-head">Failed initial connections</div><div class="metric-value" id="open-failures">0</div><div class="metric-foot">Closed before origin READY</div></div><div class="metric"><div class="metric-head">Readiness timeouts</div><div class="metric-value" id="ready-timeouts">0</div><div class="metric-foot">Origin wait exceeded 15 seconds</div></div><div class="metric"><div class="metric-head">Queue overflows</div><div class="metric-value" id="queue-drops">0</div><div class="metric-foot">Slow streams closed safely</div></div><div class="metric"><div class="metric-head">Client write failures</div><div class="metric-value" id="write-errors">0</div><div class="metric-foot">Disconnected or slow clients</div></div></div><div class="card"><div class="card-head"><div><h2>Relay event log</h2><p>The last 100 operational events. No payloads, passwords, or client IPs.</p></div><button class="btn" id="export"><svg class="icon"><use href="#i-down"/></svg>Export diagnostics</button></div><div class="activity-list" id="all-events"></div></div></section>
 <section id="view-settings" class="view"><div class="settings-layout"><div class="card"><div class="card-head"><div><h2>Connection controls</h2><p>Small, reversible changes. Your data path stays the same.</p></div><span class="pill warn hidden" id="unsaved">Unsaved</span></div><form id="settings-form" class="settings-body"><div class="setting-row"><div><h3>Accept new connections</h3><p>Pausing prevents new client connections. Existing streams continue normally.</p></div><label class="toggle"><input type="checkbox" id="accept-new" aria-label="Accept new connections"><span></span></label></div><div class="setting-row"><div><h3>Maximum simultaneous streams</h3><p>Between 1 and 128. Lowering the limit does not disconnect existing streams.</p></div><input id="max-streams" type="number" min="1" max="128" required aria-label="Maximum simultaneous streams"></div><div class="setting-row"><div><h3>Reconnect the tunnel</h3><p>Disconnects all active streams. The Worker will reconnect; clients may need to retry.</p></div><button type="button" class="btn btn-danger" id="settings-reconnect">Reconnect</button></div><div class="settings-actions"><button type="submit" class="btn btn-primary" id="save-settings">Save changes</button><small>Settings reset on container restart.</small></div></form></div><div class="card"><div class="side-copy"><svg class="icon"><use href="#i-shield"/></svg><h3>Keep the working parts working.</h3><ul><li>The tunnel protocol and origin remain unchanged.</li><li>Charts live in memory, for up to one hour.</li><li>Dashboard requests stay on Arvan.</li><li>Latency uses the existing native heartbeat.</li></ul><br><h3>Local metrics, not a bill.</h3>These counters do not show Cloudflare's remaining account quota. Billing must be checked in Cloudflare.<br><br><h3>Admin access</h3>Change <span class="mono">adminPassword</span> in main.go and redeploy to change your password. Sessions expire after 12 hours or a restart.</div></div></div></section>
 <footer class="bottom-note"><span><svg class="icon"><use href="#i-shield"/></svg>Private control plane · No extra DO polling · Memory-only history</span><span id="footer-time">ATSE v2.1</span></footer></div></main>
</div>
<div class="toast hidden" id="toast" role="status"></div><dialog id="confirm"><h2 id="confirm-title"></h2><p id="confirm-description"></p><div class="dialog-actions"><button class="btn" id="confirm-cancel">Cancel</button><button class="btn btn-danger" id="confirm-yes">Confirm</button></div></dialog>
<script nonce="__NONCE__">
'use strict';
const PREVIEW=__PREVIEW__;
const $=id=>document.getElementById(id);
let csrf='',data=null,timer=null,inFlight=null,toastTimer=null,view='overview',page=1,dirty=false,operation=false,confirmAction=null;
const labels={overview:['Tunnel overview','A clear picture of your connection, in real time.'],connections:['Active connections','Every stream, without the noise.'],activity:['Relay activity','The useful details behind a healthy connection.'],settings:['Workspace settings','Safe controls for the relay you already trust.']};
function icon(name){return '<svg class="icon"><use href="#i-'+name+'"/></svg>'}
function esc(value){return String(value).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
function bytes(n){n=Math.max(0,Number(n)||0);let u=0;const units=['B','KB','MB','GB','TB'];while(n>=1024&&u<units.length-1){n/=1024;u++}return [n.toFixed(u===0?0:n>=100?0:n>=10?1:2),units[u]]}
function fmt(n){return bytes(n).join(' ')}
function metric(n){const b=bytes(n);return b[0]+'<span>'+b[1]+'</span>'}
function age(s){s=Math.max(0,Math.floor(s||0));if(s<60)return s+'s';if(s<3600)return Math.floor(s/60)+'m '+s%60+'s';if(s<86400)return Math.floor(s/3600)+'h '+Math.floor(s%3600/60)+'m';return Math.floor(s/86400)+'d '+Math.floor(s%86400/3600)+'h'}
function ago(ms){return age((Date.now()-ms)/1000)+' ago'}
function toast(message,bad=false){clearTimeout(toastTimer);$('toast').textContent=message;$('toast').className='toast'+(bad?' error':'');toastTimer=setTimeout(()=>$('toast').classList.add('hidden'),4500)}
async function api(path,body){const controller=new AbortController();const timeout=setTimeout(()=>controller.abort(),10000);try{const response=await fetch('/admin/api/'+path,{method:body===undefined?'GET':'POST',credentials:'same-origin',cache:'no-store',headers:body===undefined?{}:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:body===undefined?undefined:JSON.stringify(body),signal:controller.signal});let result;try{result=await response.json()}catch{throw new Error('Unexpected server response')}if(!response.ok){if(response.status===401&&path!=='login')showLogin();throw new Error(result.error||'Request failed')}return result}finally{clearTimeout(timeout)}}
function showLogin(){clearTimeout(timer);csrf='';data=null;$('app').classList.add('hidden');$('login').classList.remove('hidden');if($('confirm').open)$('confirm').close()}
function showApp(){dirty=false;page=1;$('login').classList.add('hidden');$('app').classList.remove('hidden');$('login-error').textContent='';$('password').value='';refresh()}
$('login-form').addEventListener('submit',async event=>{event.preventDefault();$('login-button').disabled=true;$('login-error').textContent='';try{const result=await api('login',{password:$('password').value});csrf=result.csrf;showApp()}catch(error){$('login-error').textContent=error.message}finally{$('login-button').disabled=false}});
$('logout').addEventListener('click',async()=>{try{await api('logout',{});showLogin()}catch(e){toast(e.message,true)}});
function switchView(next){if(!(next in labels))return;if(view==='settings'&&dirty&&next!=='settings'){confirm('Discard unsaved changes?','These settings have not been applied to the relay.',()=>{dirty=false;switchView(next);if(data)render(data)},'Discard changes');return}view=next;document.querySelectorAll('.view').forEach(x=>x.classList.toggle('active',x.id==='view-'+next));document.querySelectorAll('.nav button').forEach(x=>x.classList.toggle('active',x.dataset.view===next));$('page-title').textContent=labels[next][0];$('page-description').textContent=labels[next][1];$('breadcrumb-view').textContent=next[0].toUpperCase()+next.slice(1);$('sidebar').classList.remove('open');if(data)render(data)}
document.querySelectorAll('[data-view]').forEach(button=>button.addEventListener('click',()=>switchView(button.dataset.view)));
$('menu').addEventListener('click',()=>$('sidebar').classList.toggle('open'));
function confirm(title,description,action,label='Confirm'){if(operation)return;$('confirm-title').textContent=title;$('confirm-description').textContent=description;$('confirm-yes').textContent=label;confirmAction=action;$('confirm').showModal()}
$('confirm-cancel').addEventListener('click',()=>$('confirm').close());$('confirm-yes').addEventListener('click',async()=>{const action=confirmAction;confirmAction=null;$('confirm').close();if(action)await action()});
async function mutate(path,body,message){if(operation)return;operation=true;document.querySelectorAll('#reconnect,#settings-reconnect,#save-settings,.row-close').forEach(b=>b.disabled=true);try{await api(path,body);toast(message);await refresh(true)}catch(e){toast(e.message,true)}finally{operation=false;if(data)render(data)}}
function reconnect(){if(!data||!data.connected)return;const generation=data.generation;confirm('Reconnect the tunnel?','All active streams will disconnect. The Worker will establish a new tunnel, usually within a few seconds. Clients may need to retry.',()=>mutate('reconnect',{generation:generation,id:0},'Reconnect requested. Waiting for the Worker…'),'Reconnect tunnel')}
$('reconnect').addEventListener('click',reconnect);$('settings-reconnect').addEventListener('click',reconnect);
document.addEventListener('click',event=>{const button=event.target.closest('[data-close]');if(!button||!data)return;const id=Number(button.dataset.close),generation=button.dataset.generation;confirm('Close stream #'+id+'?','Only this connection will be closed. The client may automatically open a replacement stream.',()=>mutate('close',{generation:generation,id:id},'Stream #'+id+' closed'),'Close stream')});
$('settings-form').addEventListener('input',()=>{dirty=true;$('unsaved').classList.remove('hidden')});
$('settings-form').addEventListener('submit',async event=>{event.preventDefault();if(operation)return;const limit=Number($('max-streams').value),accept=$('accept-new').checked;if(!Number.isInteger(limit)||limit<1||limit>128){toast('Choose a connection limit between 1 and 128.',true);return}const apply=async()=>{operation=true;$('save-settings').disabled=true;try{await api('settings',{acceptNew:accept,maxStreams:limit});dirty=false;toast('Settings saved. Existing streams stay connected.');await refresh(true)}catch(e){toast(e.message,true)}finally{operation=false;if(data)render(data)}};if(!accept&&data.settings.acceptNew)confirm('Pause new connections?','Existing streams will keep running. New clients cannot connect until you enable this setting again.',apply,'Pause new connections');else await apply()});
$('window').addEventListener('change',()=>refresh(true));$('refresh').addEventListener('click',()=>refresh());
$('stream-search').addEventListener('input',()=>{page=1;if(data)renderRows()});$('stream-filter').addEventListener('change',()=>{page=1;if(data)renderRows()});$('prev-page').addEventListener('click',()=>{page--;renderRows()});$('next-page').addEventListener('click',()=>{page++;renderRows()});
function rowsHTML(rows,full){if(!rows.length)return '<tr><td colspan="'+(full?7:5)+'" class="empty-row">No matching active connections. Your tunnel can stay connected while idle.</td></tr>';return rows.map(s=>'<tr><td><span class="stream-name">'+icon('link')+'<span class="mono">Stream #'+s.id+'</span></span></td><td><span class="pill'+(s.state==='pending'?' warn':'')+'"><span class="dot"></span>'+esc(s.state==='ready'?'Ready':'Pending')+'</span></td><td>'+age(s.age)+'</td><td class="mono">'+fmt(s.download)+'</td>'+(full?'<td class="mono">'+fmt(s.upload)+'</td><td class="mono">'+fmt(s.queued)+'</td>':'')+'<td><button class="row-close" data-close="'+s.id+'" data-generation="'+esc(data.generation)+'" aria-label="Close stream '+s.id+'" title="Close stream" '+(operation?'disabled':'')+'>'+icon('close')+'</button></td></tr>').join('')}
function renderRows(){const query=$('stream-search').value.trim().replace(/^#/,'');const filtered=data.streams.filter(s=>(!query||String(s.id).includes(query))&&($('stream-filter').value==='all'||s.state===$('stream-filter').value));const pages=Math.max(1,Math.ceil(filtered.length/15));page=Math.min(Math.max(1,page),pages);$('all-rows').innerHTML=rowsHTML(filtered.slice((page-1)*15,page*15),true);$('overview-rows').innerHTML=rowsHTML(data.streams.slice(0,4),false);$('all-footer').textContent=filtered.length+' matching connections · '+data.streams.length+' total';$('page-number').textContent=page+' / '+pages;$('prev-page').disabled=page<=1;$('next-page').disabled=page>=pages;$('overview-footer').textContent='Showing '+Math.min(4,data.streams.length)+' of '+data.streams.length+' connections'}
function eventsHTML(events){if(!events.length)return '<div class="event-detail empty-row">No events yet. Connection changes will appear here.</div>';return events.map(e=>'<div class="event"><span class="event-mark '+esc(e.level)+'">'+icon(e.level==='warning'?'info':e.level==='success'?'check':'sliders')+'</span><div><div class="event-title">'+esc(e.title)+'</div><div class="event-detail">'+esc(e.detail)+'</div><div class="event-time" title="'+esc(new Date(e.time).toLocaleString())+'">'+ago(e.time)+'</div></div></div>').join('')}
function chart(points){const width=700,left=58,right=681,top=17,bottom=173;let maximum=Math.max(1024,...points.map(p=>Math.max(p.download,p.upload)))*1.15;const earliest=points.length?points[0].time:Date.now()-Number($('window').value)*1000,latest=points.length>1?points[points.length-1].time:Date.now();const span=Math.max(1,latest-earliest);const x=p=>left+(p.time-earliest)/span*(right-left),y=n=>bottom-Math.min(n,maximum)/maximum*(bottom-top);let html='<defs><linearGradient id="area-fill" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#6f9c6e" stop-opacity=".17"/><stop offset="100%" stop-color="#6f9c6e" stop-opacity=".015"/></linearGradient></defs>';for(let i=0;i<4;i++){let value=maximum*(3-i)/3,yy=y(value);html+='<line x1="'+left+'" y1="'+yy+'" x2="'+right+'" y2="'+yy+'" stroke="#edf0e9" stroke-dasharray="3 4"/><text x="'+(left-9)+'" y="'+(yy+3)+'" text-anchor="end">'+fmt(value)+'</text>'}for(let i=0;i<5;i++){const xx=left+(right-left)*i/4;const t=new Date(earliest+span*i/4);html+='<text x="'+xx+'" y="195" text-anchor="'+(i===0?'start':i===4?'end':'middle')+'">'+t.toLocaleTimeString([],{hour:'2-digit',minute:'2-digit'})+'</text>'}if(points.length>1){const line=key=>points.map((p,i)=>(i?'L':'M')+x(p).toFixed(1)+','+y(p[key]).toFixed(1)).join(' ');const d=line('download');html+='<path d="'+d+' L'+right+','+bottom+' L'+left+','+bottom+' Z" fill="url(#area-fill)"/><path d="'+d+'" fill="none" stroke="#378366" stroke-width="2" stroke-linejoin="round"/><path d="'+line('upload')+'" fill="none" stroke="#d3aa68" stroke-width="1.5" stroke-linejoin="round"/>'}$('traffic-chart').innerHTML=html;$('chart-empty').classList.toggle('hidden',points.length>1);$('chart-sample-count').textContent=points.length+' plotted samples'}
function render(d){data=d;$('preview-note').classList.toggle('hidden',!d.preview);$('open-failures').textContent=d.openFailures;$('ready-timeouts').textContent=d.readyTimeouts;$('queue-drops').textContent=d.queueDrops;$('write-errors').textContent=d.writeErrors;$('nav-count').textContent=d.streams.length;$('total-down').innerHTML=metric(d.download);$('total-up').innerHTML=metric(d.upload);$('down-speed').textContent=fmt(d.downloadRate)+'/s';$('up-speed').textContent=fmt(d.uploadRate)+'/s';$('active-count').innerHTML=d.streams.length+'<span>/ '+d.settings.maxStreams+'</span>';$('stream-capacity').textContent=d.pending?d.pending+' waiting for origin':d.settings.acceptNew?'Accepting new connections':'New connections paused';$('latency').innerHTML=d.rtt===null?'—':(d.rtt<1?'&lt;1':Math.round(d.rtt))+'<span>ms</span>';$('latency-note').textContent=d.rtt===null?'Waiting for the next heartbeat':d.heartbeatAge>45?'Last measurement is stale':'Arvan ↔ Cloudflare · native RTT';$('chart-down').innerHTML=fmt(d.downloadRate)+' <small>/s</small>';$('chart-up').innerHTML=fmt(d.uploadRate)+' <small>/s</small>';$('health-title').textContent=d.connected?'Connected':'Disconnected';$('health-sub').textContent=d.connected?'Reverse tunnel is established':'Waiting for the Worker';$('health-orb').classList.toggle('off',!d.connected);$('tunnel-age').textContent=d.connected?age(d.tunnelAge):'—';$('pending-count').textContent=d.pending;$('queue-size').textContent=fmt(d.queued);$('reconnect-count').textContent=Math.max(0,d.connections-1);$('heap-size').textContent=fmt(d.heapBytes);$('connection-chip').textContent=d.streams.length+' live';$('footer-time').textContent='ATSE v'+d.version+' · Process uptime '+age(d.uptime);$('top-time').textContent=new Date().toLocaleDateString([],{month:'short',day:'numeric',year:'numeric'});$('reconnect').disabled=!d.connected||operation;$('settings-reconnect').disabled=!d.connected||operation;$('save-settings').disabled=operation;if(!dirty){$('accept-new').checked=d.settings.acceptNew;$('max-streams').value=d.settings.maxStreams}$('unsaved').classList.toggle('hidden',!dirty);const notice=!d.connected?'Tunnel disconnected. Waiting for the Worker to reconnect.':!d.settings.acceptNew?'New connections are paused. Existing streams are unaffected. Change this in Settings.':'';$('connection-notice').textContent=notice;$('connection-notice').classList.toggle('hidden',!notice);renderRows();const events=[...d.events].reverse();$('recent-events').innerHTML=eventsHTML(events.slice(0,3));$('all-events').innerHTML=eventsHTML(events);chart(d.history)}
async function refresh(force=false){if(!csrf)return;if(inFlight){if(force){await inFlight;return refresh()}return inFlight;}clearTimeout(timer);inFlight=(async()=>{try{const d=await api('overview?window='+$('window').value);if(!csrf)return;render(d);$('error-banner').classList.add('hidden');$('live-status').innerHTML='<span class="dot"></span>Live updates';$('live-status').className='pill'}catch(e){if(csrf){$('error-banner').textContent='Updates unavailable: '+e.message+'. Displayed values may be stale.';$('error-banner').classList.remove('hidden');$('live-status').textContent='Updates paused';$('live-status').className='pill warn'}}finally{inFlight=null;if(csrf&&!document.hidden)timer=setTimeout(refresh,5000)}})();return inFlight}
document.addEventListener('visibilitychange',()=>{clearTimeout(timer);if(!document.hidden&&csrf)refresh()});
$('export').addEventListener('click',()=>{if(!data)return;const copy={...data,exportedAt:new Date().toISOString(),note:'Arvan-local counters, not Cloudflare billing. Resets on process restart.'};const blob=new Blob([JSON.stringify(copy,null,2)],{type:'application/json'});const url=URL.createObjectURL(blob);const a=document.createElement('a');a.href=url;a.download='atse-diagnostics-'+new Date().toISOString().slice(0,10)+'.json';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000)});
(async()=>{if(PREVIEW){$('demo-login').classList.remove('hidden');$('password').value='demo-dashboard-only'}try{const result=await api('session');csrf=result.csrf;showApp()}catch{if(PREVIEW){try{const result=await api('login',{password:'demo-dashboard-only'});csrf=result.csrf;showApp()}catch{showLogin()}}}})();
</script></body></html>`
