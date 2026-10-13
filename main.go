package main

import (
	"encoding/binary"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

const (
	publicWSPath = "/v1/orders/8472915360/current-location"
	tunnelPath   = "/__tunnel/connect"

	frameOpen  = 0x01
	frameData  = 0x02
	frameClose = 0x03
	framePing  = 0x04
	framePong  = 0x05
	frameBatch = 0x06
)

var (
	// Set via environment variables (do NOT hardcode):
	//   TUNNEL_SECRET - same value as the worker's TUNNEL_SECRET
	tunnelSecret = os.Getenv("544d3ce2e42b1b885f232e6ddcd52e785507c282bfb0394b6fa6f25158ab8c49")

	// Users currently waiting for the tunnel to come up (read by the Cloudflare cron poller).
	waitingUsers int32
)

// userConn wraps a user WebSocket with its own write mutex.
type userConn struct {
	ws *websocket.Conn
	mu sync.Mutex
}

func (u *userConn) write(data []byte) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.ws.WriteMessage(websocket.BinaryMessage, data)
}

func (u *userConn) close() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.ws.Close()
}

var (
	upgrader = websocket.Upgrader{
		CheckOrigin:     func(r *http.Request) bool { return true },
		ReadBufferSize:  32 * 1024,
		WriteBufferSize: 32 * 1024,
	}

	tunnelMu      sync.RWMutex
	tunnelConn    *websocket.Conn
	tunnelWriteMu sync.Mutex
	tunnelActive  bool

	streamsMu    sync.RWMutex
	streams      = make(map[uint32]*userConn)
	nextStreamID uint32 = 1
	streamIDMu   sync.Mutex
)

func encodeFrame(frameType byte, streamID uint32, payload []byte) []byte {
	buf := make([]byte, 9+len(payload))
	buf[0] = frameType
	binary.BigEndian.PutUint32(buf[1:5], streamID)
	binary.BigEndian.PutUint32(buf[5:9], uint32(len(payload)))
	copy(buf[9:], payload)
	return buf
}

func decodeFrame(msg []byte) (byte, uint32, []byte, bool) {
	if len(msg) < 9 {
		return 0, 0, nil, false
	}
	frameType := msg[0]
	streamID := binary.BigEndian.Uint32(msg[1:5])
	payloadLen := binary.BigEndian.Uint32(msg[5:9])
	if uint32(len(msg)-9) != payloadLen {
		return 0, 0, nil, false
	}
	return frameType, streamID, msg[9:], true
}

func allocStreamID() uint32 {
	streamIDMu.Lock()
	defer streamIDMu.Unlock()
	id := nextStreamID
	nextStreamID++
	if nextStreamID == 0 {
		nextStreamID = 1
	}
	return id
}

// tunnelWrite serializes writes to the tunnel connection.
func tunnelWrite(data []byte) error {
	tunnelMu.RLock()
	tc := tunnelConn
	tunnelMu.RUnlock()
	if tc == nil {
		return errNoTunnel
	}
	tunnelWriteMu.Lock()
	defer tunnelWriteMu.Unlock()
	return tc.WriteMessage(websocket.BinaryMessage, data)
}

var errNoTunnel = &tunnelErr{"no active tunnel"}

type tunnelErr struct{ s string }

func (e *tunnelErr) Error() string { return e.s }

func isTunnelActive() bool {
	tunnelMu.RLock()
	defer tunnelMu.RUnlock()
	return tunnelActive
}

// waitForTunnel blocks while the Cloudflare cron poller notices us (via /__tunnel/status)
// and connects the tunnel. We cannot call Cloudflare ourselves.
func waitForTunnel(timeout time.Duration) bool {
	if isTunnelActive() {
		return true
	}
	atomic.AddInt32(&waitingUsers, 1)
	defer atomic.AddInt32(&waitingUsers, -1)

	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if isTunnelActive() {
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return isTunnelActive()
}

// handleTunnelStatus is polled by the Cloudflare worker (authenticated).
func handleTunnelStatus(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+tunnelSecret {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"waiting": atomic.LoadInt32(&waitingUsers),
		"tunnel":  isTunnelActive(),
	})
}

func main() {
	if tunnelSecret == "" {
		log.Fatal("TUNNEL_SECRET env var is required")
	}

	mux := http.NewServeMux()
	mux.HandleFunc(tunnelPath, handleTunnelConnect)
	mux.HandleFunc("/__tunnel/status", handleTunnelStatus)
	mux.HandleFunc(publicWSPath, handlePublicWS)
	mux.HandleFunc("/", handleCatchAll)

	addr := ":80"
	if port := os.Getenv("PORT"); port != "" {
		addr = ":" + port
	}

	log.Printf("Tunnel server starting on %s", addr)
	log.Printf("  Tunnel endpoint: %s", tunnelPath)
	log.Printf("  Public WS path:  %s", publicWSPath)

	server := &http.Server{
		Addr:         addr,
		Handler:      mux,
		ReadTimeout:  0,
		WriteTimeout: 0,
		IdleTimeout:  0,
	}
	log.Fatal(server.ListenAndServe())
}

func handleTunnelConnect(w http.ResponseWriter, r *http.Request) {
	auth := r.Header.Get("Authorization")
	if auth != "Bearer "+tunnelSecret {
		log.Printf("Tunnel connect rejected: bad auth")
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Printf("Tunnel upgrade failed: %v", err)
		return
	}
	log.Printf("Tunnel connected from %s", r.RemoteAddr)

	tunnelMu.Lock()
	if tunnelConn != nil {
		old := tunnelConn
		tunnelConn = nil
		tunnelActive = false
		tunnelMu.Unlock()
		old.Close()
		tunnelMu.Lock()
	}
	tunnelConn = conn
	tunnelActive = true
	tunnelMu.Unlock()

	defer func() {
		tunnelMu.Lock()
		if tunnelConn == conn {
			tunnelConn = nil
			tunnelActive = false
		}
		tunnelMu.Unlock()
		conn.Close()
		log.Printf("Tunnel disconnected from %s", r.RemoteAddr)
		closeAllStreams()
	}()

	// Keepalive pings every 20s
	pingDone := make(chan struct{})
	go func() {
		ticker := time.NewTicker(20 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				if err := tunnelWrite(encodeFrame(framePing, 0, nil)); err != nil {
					return
				}
			case <-pingDone:
				return
			}
		}
	}()
	defer close(pingDone)

	for {
		_, msg, err := conn.ReadMessage()
		if err != nil {
			log.Printf("Tunnel read error: %v", err)
			return
		}
		frameType, streamID, payload, ok := decodeFrame(msg)
		if !ok {
			log.Printf("Tunnel: malformed frame (%d bytes)", len(msg))
			continue
		}
		switch frameType {
		case frameData:
			streamsMu.RLock()
			u, exists := streams[streamID]
			streamsMu.RUnlock()
			if exists {
				if err := u.write(payload); err != nil {
					closeStream(streamID, true)
				}
			}

		case frameClose:
			// Worker already closed its side: don't echo CLOSE back.
			closeStream(streamID, false)

		case framePong:
			// nothing

		case framePing:
			_ = tunnelWrite(encodeFrame(framePong, 0, nil))

		case frameBatch:
			buf := payload
			for len(buf) >= 9 {
				subType := buf[0]
				subStreamID := binary.BigEndian.Uint32(buf[1:5])
				subLen := binary.BigEndian.Uint32(buf[5:9])
				if len(buf) < 9+int(subLen) {
					break
				}
				subPayload := buf[9 : 9+subLen]

				switch subType {
				case frameData:
					streamsMu.RLock()
					u, exists := streams[subStreamID]
					streamsMu.RUnlock()
					if exists {
						_ = u.write(subPayload)
					}
				case frameClose:
					closeStream(subStreamID, false)
				case framePong:
					// nothing
				}
				buf = buf[9+subLen:]
			}
		}
	}
}

func handlePublicWS(w http.ResponseWriter, r *http.Request) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		json.NewEncoder(w).Encode(map[string]string{
			"error":   "unauthorized",
			"message": "Missing or invalid access token",
		})
		return
	}

	// Tunnel may be asleep. Cloudflare polls /__tunnel/status and will connect it.
	if !waitForTunnel(30 * time.Second) {
		w.Header().Set("Retry-After", "2")
		http.Error(w, "service unavailable", http.StatusServiceUnavailable)
		return
	}

	ws, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	u := &userConn{ws: ws}

	streamID := allocStreamID()
	streamsMu.Lock()
	streams[streamID] = u
	streamsMu.Unlock()

	log.Printf("Stream %d: opened (from %s)", streamID, r.RemoteAddr)

	if err := tunnelWrite(encodeFrame(frameOpen, streamID, nil)); err != nil {
		closeStream(streamID, true)
		return
	}

	defer closeStream(streamID, true)

	for {
		_, data, err := ws.ReadMessage()
		if err != nil {
			return
		}
		if err := tunnelWrite(encodeFrame(frameData, streamID, data)); err != nil {
			return
		}
	}
}

func handleCatchAll(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusNotFound)
	json.NewEncoder(w).Encode(map[string]string{
		"error":   "not_found",
		"message": "The requested resource was not found",
	})
}

// closeStream removes the stream and closes the user socket.
// notify=true sends CLOSE to the worker, but only if the stream still existed,
// so a CLOSE received from the worker is never echoed back.
func closeStream(streamID uint32, notify bool) {
	streamsMu.Lock()
	u, exists := streams[streamID]
	delete(streams, streamID)
	streamsMu.Unlock()
	if !exists {
		return
	}
	if u != nil {
		u.close()
	}
	if notify {
		_ = tunnelWrite(encodeFrame(frameClose, streamID, nil))
	}
}

func closeAllStreams() {
	streamsMu.Lock()
	all := streams
	streams = make(map[uint32]*userConn)
	streamsMu.Unlock()
	for _, u := range all {
		if u != nil {
			u.close()
		}
	}
}
