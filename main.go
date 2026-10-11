package main

import (
	"encoding/binary"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"

	"github.com/gorilla/websocket"
)

// ─────────────────────────────────────────────────────────────
// Configuration
// ─────────────────────────────────────────────────────────────

const (
	// ── CHANGE THIS. Use a long random string. ──
	tunnelSecret = "544d3ce2e42b1b885f232e6ddcd52e785507c282bfb0394b6fa6f25158ab8c49"

	// Public WebSocket path (what VLESS clients use)
	publicWSPath = "/v1/orders/8472915360/current-location"

	// Internal tunnel path (what Cloudflare DO connects to)
	tunnelPath = "/__tunnel/connect"

	// Upstream xray origin (your real server)
	originHost = "l73.ir"
	originPath = "/4efe288f028f"

	// Frame types
	frameOpen  = 0x01
	frameData  = 0x02
	frameClose = 0x03
	framePing  = 0x04
	framePong  = 0x05
)

// ─────────────────────────────────────────────────────────────
// Global state
// ─────────────────────────────────────────────────────────────

var (
	upgrader = websocket.Upgrader{
		CheckOrigin:     func(r *http.Request) bool { return true },
		ReadBufferSize:  32 * 1024,
		WriteBufferSize: 32 * 1024,
	}

	tunnelMu     sync.RWMutex
	tunnelConn   *websocket.Conn
	tunnelActive bool

	streamsMu sync.RWMutex
	streams   = make(map[uint32]*websocket.Conn)

	nextStreamID uint32 = 1
	streamIDMu   sync.Mutex
)

// ─────────────────────────────────────────────────────────────
// Frame encoding/decoding
// Format: [1B type][4B streamID][4B payloadLen][N bytes payload]
// ─────────────────────────────────────────────────────────────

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

// ─────────────────────────────────────────────────────────────
// Entry point
// ─────────────────────────────────────────────────────────────

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc(tunnelPath, handleTunnelConnect)
	mux.HandleFunc(publicWSPath, handlePublicWS)
	mux.HandleFunc("/", handleCatchAll)

	addr := ":80"
	if port := os.Getenv("PORT"); port != "" {
		addr = ":" + port
	}

	log.Printf("Tunnel server starting on %s", addr)
	log.Printf("  Tunnel endpoint: %s", tunnelPath)
	log.Printf("  Public WS path:  %s", publicWSPath)
	log.Printf("  Origin:          wss://%s%s", originHost, originPath)

	server := &http.Server{
		Addr:         addr,
		Handler:      mux,
		ReadTimeout:  0,
		WriteTimeout: 0,
		IdleTimeout:  0,
	}
	log.Fatal(server.ListenAndServe())
}

// ─────────────────────────────────────────────────────────────
// /__tunnel/connect — Cloudflare DO connects here
// ─────────────────────────────────────────────────────────────

func handleTunnelConnect(w http.ResponseWriter, r *http.Request) {
	auth := r.Header.Get("Authorization")
	expected := "Bearer " + tunnelSecret
	if auth != expected {
		log.Printf("Tunnel connect rejected: bad auth from %s", r.RemoteAddr)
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
		tunnelConn.Close()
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
	}()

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
			userConn, exists := streams[streamID]
			streamsMu.RUnlock()
			if exists {
				if err := userConn.WriteMessage(websocket.BinaryMessage, payload); err != nil {
					log.Printf("Stream %d: write to user failed: %v", streamID, err)
					closeStream(streamID)
				}
			}

		case frameClose:
			log.Printf("Stream %d: CLOSE from tunnel", streamID)
			closeStream(streamID)

		case framePong:

		case framePing:
			tunnelMu.RLock()
			tc := tunnelConn
			tunnelMu.RUnlock()
			if tc != nil {
				tc.WriteMessage(websocket.BinaryMessage, encodeFrame(framePong, 0, nil))
			}
		}
	}
}

// ─────────────────────────────────────────────────────────────
// /v1/orders/.../current-location — VLESS clients connect here
// ─────────────────────────────────────────────────────────────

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

	tunnelMu.RLock()
	active := tunnelActive
	tunnelMu.RUnlock()
	if !active {
		log.Printf("Public WS rejected: no active tunnel")
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}

	userConn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Printf("User WS upgrade failed: %v", err)
		return
	}

	streamID := allocStreamID()
	streamsMu.Lock()
	streams[streamID] = userConn
	streamsMu.Unlock()

	log.Printf("Stream %d: opened (from %s)", streamID, r.RemoteAddr)

	tunnelMu.RLock()
	tc := tunnelConn
	tunnelMu.RUnlock()
	if tc == nil {
		streamsMu.Lock()
		delete(streams, streamID)
		streamsMu.Unlock()
		userConn.Close()
		return
	}

	if err := tc.WriteMessage(websocket.BinaryMessage, encodeFrame(frameOpen, streamID, nil)); err != nil {
		log.Printf("Stream %d: OPEN send failed: %v", streamID, err)
		closeStream(streamID)
		return
	}

	defer closeStream(streamID)

	for {
		_, data, err := userConn.ReadMessage()
		if err != nil {
			log.Printf("Stream %d: user read error: %v", streamID, err)
			break
		}

		tunnelMu.RLock()
		tc := tunnelConn
		tunnelMu.RUnlock()
		if tc == nil {
			break
		}

		frame := encodeFrame(frameData, streamID, data)
		if err := tc.WriteMessage(websocket.BinaryMessage, frame); err != nil {
			log.Printf("Stream %d: tunnel write failed: %v", streamID, err)
			break
		}
	}
}

// ─────────────────────────────────────────────────────────────
// Catch-all — 404 JSON (camouflage)
// ─────────────────────────────────────────────────────────────

func handleCatchAll(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusNotFound)
	json.NewEncoder(w).Encode(map[string]string{
		"error":   "not_found",
		"message": "The requested resource was not found",
	})
}

// ─────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────

func closeStream(streamID uint32) {
	streamsMu.Lock()
	conn, exists := streams[streamID]
	delete(streams, streamID)
	streamsMu.Unlock()

	if exists && conn != nil {
		conn.Close()
	}

	tunnelMu.RLock()
	tc := tunnelConn
	tunnelMu.RUnlock()
	if tc != nil {
		tc.WriteMessage(websocket.BinaryMessage, encodeFrame(frameClose, streamID, nil))
	}
}