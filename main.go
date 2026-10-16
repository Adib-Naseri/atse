// Protocol v3. Cloudflare initiates the tunnel; Arvan never dials Cloudflare.
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log"
	"math/big"
	"mime"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

const (
	// Change userPathKeyHex only if you intentionally want to invalidate all generated user paths.
	userPathKeyHex = "f37786fe276584324c8cc4a27feec10242391427cd65f3b2e41651b44b22b6a6"
	// Change this separate password if desired. It is only for the private /gen page.
	generatorPassword = "03hgR-MMwgAZTlzsL8XpZuANL7VwqpFP"
	tunnelSecret      = "544d3ce2e42b1b885f232e6ddcd52e785507c282bfb0394b6fa6f25158ab8c49"

	publicPathPrefix = "/v1/orders/"
	publicPathSuffix = "/current-location"
	tunnelPath       = "/__tunnel/connect"

	frameOpen  byte = 1
	frameData  byte = 2
	frameClose byte = 3
	framePing  byte = 4
	framePong  byte = 5
	frameReady byte = 7

	maxPayload          = 2 * 1024 * 1024
	maxOpenPayload      = 32
	maxUsernameBytes    = 32
	pathMACDigits       = 39 // decimal encoding of a 128-bit HMAC-SHA-256 tag
	maxStreams          = 128
	maxStreamQueueBytes = 4 * 1024 * 1024
	maxTunnelQueueBytes = 16 * 1024 * 1024
	writeTimeout        = 10 * time.Second
	protocolVersion     = "3"
)

var userPathKey = mustDecodeUserPathKey()

func mustDecodeUserPathKey() []byte {
	key, err := hex.DecodeString(userPathKeyHex)
	if err != nil || len(key) != 32 {
		panic("userPathKeyHex must be a 32-byte hexadecimal key")
	}
	return key
}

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
	if len(data) < 9 || uint64(binary.BigEndian.Uint32(data[5:9])) != uint64(len(data)-9) {
		return 0, 0, nil, false
	}
	kind, id := data[0], binary.BigEndian.Uint32(data[1:5])
	payloadLen := len(data) - 9
	switch kind {
	case frameOpen:
		if id == 0 || payloadLen < 1 || payloadLen > maxOpenPayload {
			return 0, 0, nil, false
		}
	case frameData:
		if id == 0 || payloadLen > maxPayload {
			return 0, 0, nil, false
		}
	case frameClose, frameReady:
		if id == 0 || payloadLen != 0 {
			return 0, 0, nil, false
		}
	case framePing, framePong:
		if id != 0 || payloadLen != 0 {
			return 0, 0, nil, false
		}
	default:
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
	pingSent      atomic.Int64
	lastPong      atomic.Int64
	rttNanos      atomic.Int64
}

type application struct {
	secret  string
	mu      sync.RWMutex
	current *tunnel

	generatorMu       sync.Mutex
	generatorAttempts map[string]rateBucket
	generatorGlobal   rateBucket
}

type rateBucket struct {
	since time.Time
	count int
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
	if len(t.streams) >= maxStreams {
		return nil
	}
	for {
		t.nextID++
		if t.nextID != 0 && t.streams[t.nextID] == nil {
			break
		}
	}
	s := &stream{id: t.nextID, ws: ws, ready: make(chan struct{}), done: make(chan struct{}), queue: make(chan []byte, 64)}
	t.streams[s.id] = s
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
				s.readyOnce.Do(func() { close(s.ready) })
			}
		case frameClose:
			t.mu.Lock()
			pending := t.streams[id]
			exists := pending != nil
			t.mu.Unlock()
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
	if !requireWS(w, r) {
		return
	}
	if r.Header.Get("X-Tunnel-Version") != protocolVersion {
		http.Error(w, "deploy the matching v3 Worker and Go relay together", http.StatusConflict)
		return
	}
	ws, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	t := &tunnel{app: a, ws: ws, done: make(chan struct{}), streams: make(map[uint32]*stream)}
	a.mu.Lock()
	old := a.current
	a.current = t
	a.mu.Unlock()
	if old != nil {
		old.shutdown()
	}
	log.Print("Tunnel connected (v3)")
	t.run()
	log.Print("Tunnel disconnected (v3)")
}

func (a *application) handlePublic(w http.ResponseWriter, r *http.Request) {
	username, ok := decodePublicPath(r.URL.Path)
	if !ok {
		http.NotFound(w, r)
		return
	}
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
	// Username rides in the existing OPEN frame: no extra tunnel message/DO request.
	if err := t.write(frameOpen, s.id, []byte(username)); err != nil {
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
	// Reading starts only AFTER the origin is connected. This prevents losing
	// the initial VLESS handshake while the Worker asynchronously dials Xray.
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
	result := map[string]any{"version": 3, "tunnel": "disconnected", "streams": 0}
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

type generatorPageData struct {
	Username string
	Path     string
	Error    string
}

var generatorPage = template.Must(template.New("generator").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light"><title>ATSE path generator</title>
<style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:#f3f5f1;color:#20332b;font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;padding:20px}.card{width:min(100%,510px);background:#fff;border:1px solid #dfe5dc;border-radius:14px;padding:30px;box-shadow:0 12px 40px #20332b0d}h1{font-size:25px;margin:0 0 5px}p{color:#68776c;font-size:13px}.field{display:block;margin:18px 0 0;font-size:13px;font-weight:600}.field input,.field textarea{display:block;width:100%;margin-top:7px;padding:11px 12px;border:1px solid #d5ddd3;border-radius:8px;font:14px system-ui;color:#20332b;background:#fff}.field textarea{resize:vertical;min-height:75px;font-family:ui-monospace,SFMono-Regular,Consolas,monospace;word-break:break-all}.button{margin-top:20px;border:0;border-radius:8px;padding:11px 16px;background:#243d32;color:white;font:600 14px system-ui;cursor:pointer}.button:hover{background:#355442}.error{padding:10px 12px;border:1px solid #edcfc8;border-radius:8px;background:#fff2ee;color:#a14c40}.note{margin:20px 0 0;border-top:1px solid #edf0e9;padding-top:15px;font-size:12px}.small{font-size:11px;color:#879187}
</style></head><body><main class="card">
<h1>ATSE path generator</h1><p>Generate a signed VLESS path for an Xray username.</p>
{{if .Error}}<p class="error" role="alert">{{.Error}}</p>{{end}}
<form method="post" action="/gen" autocomplete="off">
<label class="field">Xray username<input name="username" required maxlength="32" pattern="[A-Za-z0-9._-]{1,32}" value="{{.Username}}" autocomplete="off"></label>
<label class="field">Generator password<input name="password" type="password" required maxlength="128" autocomplete="off"></label>
<button class="button" type="submit">Generate path</button>
</form>
{{if .Path}}<label class="field">Generated path<textarea readonly>{{.Path}}</textarea></label><p class="small">Select and copy the complete path into that user's VLESS WebSocket path.</p>{{end}}
<p class="note">Keep generated paths private: each path grants access to its selected Xray user. The username query is added by the Worker and is not part of the client path.</p>
</main></body></html>`))

var generatorPasswordHash = sha256.Sum256([]byte(generatorPassword))

func (a *application) generatorAllowed(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || host == "" {
		host = r.RemoteAddr
	}
	now := time.Now()
	a.generatorMu.Lock()
	defer a.generatorMu.Unlock()
	if a.generatorAttempts == nil {
		a.generatorAttempts = make(map[string]rateBucket)
	}
	for key, bucket := range a.generatorAttempts {
		if now.Sub(bucket.since) >= time.Minute {
			delete(a.generatorAttempts, key)
		}
	}
	if now.Sub(a.generatorGlobal.since) >= time.Minute {
		a.generatorGlobal = rateBucket{since: now}
	}
	bucket := a.generatorAttempts[host]
	if bucket.since.IsZero() {
		bucket.since = now
	}
	if bucket.count >= 20 || a.generatorGlobal.count >= 60 || (len(a.generatorAttempts) >= 128 && bucket.count == 0) {
		return false
	}
	bucket.count++
	a.generatorGlobal.count++
	a.generatorAttempts[host] = bucket
	return true
}

func generatorRequestAllowed(r *http.Request) bool {
	// Browser metadata is based on the public URL and survives TLS termination.
	// No session cookie is used; requests without this header still need the
	// hardcoded password in the POST body.
	site := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
	return site == "" || site == "same-origin" || site == "none"
}

func (a *application) renderGenerator(w http.ResponseWriter, status int, data generatorPageData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = generatorPage.Execute(w, data)
}

func (a *application) handleGenerator(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	if len(generatorPassword) < 20 || generatorPassword == tunnelSecret || generatorPassword == userPathKeyHex {
		http.Error(w, "generator password is not configured safely", http.StatusServiceUnavailable)
		return
	}
	switch r.Method {
	case http.MethodGet:
		a.renderGenerator(w, http.StatusOK, generatorPageData{})
	case http.MethodPost:
		if !generatorRequestAllowed(r) {
			http.Error(w, "request rejected", http.StatusForbidden)
			return
		}
		if !a.generatorAllowed(r) {
			w.Header().Set("Retry-After", "60")
			http.Error(w, "too many attempts; try again in one minute", http.StatusTooManyRequests)
			return
		}
		mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mediaType != "application/x-www-form-urlencoded" {
			http.Error(w, "submit the form over HTTPS", http.StatusUnsupportedMediaType)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1024)
		if err := r.ParseForm(); err != nil {
			r.Close = true
			http.Error(w, "invalid form", http.StatusBadRequest)
			return
		}
		username, password := r.PostForm.Get("username"), r.PostForm.Get("password")
		providedHash := sha256.Sum256([]byte(password))
		if len(password) > 128 || subtle.ConstantTimeCompare(providedHash[:], generatorPasswordHash[:]) != 1 {
			a.renderGenerator(w, http.StatusUnauthorized, generatorPageData{Username: username, Error: "Incorrect generator password."})
			return
		}
		path, err := makePublicPath(username)
		if err != nil {
			a.renderGenerator(w, http.StatusBadRequest, generatorPageData{Username: username, Error: err.Error()})
			return
		}
		a.renderGenerator(w, http.StatusOK, generatorPageData{Username: username, Path: path})
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (a *application) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/gen", a.handleGenerator)
	mux.HandleFunc(tunnelPath, a.authorized(a.handleTunnel))
	mux.HandleFunc(publicPathPrefix, a.handlePublic)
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

func runPathCommand() bool {
	if len(os.Args) < 2 || os.Args[1] != "path" {
		return false
	}
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: go run main.go path <username>")
		os.Exit(2)
	}
	path, err := makePublicPath(os.Args[2])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	fmt.Println(path)
	return true
}

func main() {
	if runPathCommand() {
		return
	}
	port := os.Getenv("PORT")
	if port == "" {
		port = "80"
	}

	app := &application{secret: tunnelSecret}
	server := &http.Server{
		Addr:              ":" + port,
		Handler:           app.handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       65 * time.Second,
		MaxHeaderBytes:    16 * 1024,
	}

	log.Printf(
		"v3 reverse relay on %s; public path /v1/orders/{signed-user-token}/current-location; config=embedded-secret-v3",
		server.Addr,
	)
	log.Fatal(server.ListenAndServe())
}

// Numeric user paths are deterministic signed capabilities, not a plain reversible username encoding.
// A 128-bit HMAC prevents a client from changing the encoded username to another account.
func usernameCode(b byte) (int, bool) {
	switch {
	case b >= 'a' && b <= 'z':
		return int(b-'a') + 1, true
	case b >= '0' && b <= '9':
		return int(b-'0') + 30, true
	case b == '-':
		return 40, true
	case b == '_':
		return 41, true
	case b == '.':
		return 42, true
	case b >= 'A' && b <= 'Z':
		return int(b-'A') + 50, true
	default:
		return 0, false
	}
}

func usernameChar(code int) (byte, bool) {
	switch {
	case code >= 1 && code <= 26:
		return byte('a' + code - 1), true
	case code >= 30 && code <= 39:
		return byte('0' + code - 30), true
	case code == 40:
		return '-', true
	case code == 41:
		return '_', true
	case code == 42:
		return '.', true
	case code >= 50 && code <= 75:
		return byte('A' + code - 50), true
	default:
		return 0, false
	}
}

func pathMAC(username string) string {
	mac := hmac.New(sha256.New, userPathKey)
	_, _ = mac.Write([]byte("atse-user-path-v1:" + username))
	digits := new(big.Int).SetBytes(mac.Sum(nil)[:16]).String()
	return strings.Repeat("0", pathMACDigits-len(digits)) + digits
}

func makePublicPath(username string) (string, error) {
	if len(username) == 0 || len(username) > maxUsernameBytes {
		return "", fmt.Errorf("username must be 1–%d ASCII characters", maxUsernameBytes)
	}
	var encoded strings.Builder
	encoded.Grow(len(username) * 2)
	for i := 0; i < len(username); i++ {
		code, ok := usernameCode(username[i])
		if !ok {
			return "", fmt.Errorf("unsupported username character %q; use letters, digits, dot, hyphen, or underscore", username[i])
		}
		encoded.WriteByte(byte('0' + code/10))
		encoded.WriteByte(byte('0' + code%10))
	}
	token := fmt.Sprintf("%02d%s%s", len(username), encoded.String(), pathMAC(username))
	return publicPathPrefix + token + publicPathSuffix, nil
}

func decodePublicPath(path string) (string, bool) {
	if !strings.HasPrefix(path, publicPathPrefix) || !strings.HasSuffix(path, publicPathSuffix) {
		return "", false
	}
	token := path[len(publicPathPrefix) : len(path)-len(publicPathSuffix)]
	if len(token) < 2+2+pathMACDigits || len(token) > 2+2*maxUsernameBytes+pathMACDigits {
		return "", false
	}
	for i := 0; i < len(token); i++ {
		if token[i] < '0' || token[i] > '9' {
			return "", false
		}
	}
	length, err := strconv.Atoi(token[:2])
	if err != nil || length < 1 || length > maxUsernameBytes || len(token) != 2+2*length+pathMACDigits {
		return "", false
	}
	var username strings.Builder
	username.Grow(length)
	for i := 0; i < length; i++ {
		pair := token[2+i*2 : 4+i*2]
		code, err := strconv.Atoi(pair)
		if err != nil {
			return "", false
		}
		character, ok := usernameChar(code)
		if !ok {
			return "", false
		}
		username.WriteByte(character)
	}
	name := username.String()
	providedMAC := token[2+2*length:]
	return name, subtle.ConstantTimeCompare([]byte(providedMAC), []byte(pathMAC(name))) == 1
}
