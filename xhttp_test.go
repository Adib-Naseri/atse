package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// fakeWorker connects as a v6 tunnel and echoes DATA frames back, prefixed
// handling OPEN/READY like the real Worker.
func fakeWorker(t *testing.T, wsURL, secret string, wantTransport byte) {
	t.Helper()

	hdr := http.Header{}
	hdr.Set("Authorization", "Bearer "+secret)
	hdr.Set("X-Tunnel-Version", "6")
	hdr.Set("X-Tunnel-Slot", "0")

	conn, resp, err := websocket.DefaultDialer.Dial(wsURL, hdr)
	if err != nil {
		t.Fatalf("tunnel dial: %v (resp %v)", err, resp)
	}
	t.Cleanup(func() { conn.Close() })

	go func() {
		for {
			_, data, err := conn.ReadMessage()
			if err != nil {
				return
			}

			kind, id, payload, ok := decodeFrame(data)
			if !ok {
				return
			}

			switch kind {
			case frameOpen:
				if len(payload) != 1 || payload[0] != wantTransport {
					t.Errorf("OPEN payload = %v, want [%d]", payload, wantTransport)
				}
				_ = conn.WriteMessage(websocket.BinaryMessage, encodeFrameForTest(frameReady, id, nil))
			case frameData:
				_ = conn.WriteMessage(websocket.BinaryMessage, encodeFrameForTest(frameData, id, payload))
			case framePing:
				_ = conn.WriteMessage(websocket.BinaryMessage, encodeFrameForTest(framePong, 0, nil))
			}
		}
	}()
}

func encodeFrameForTest(kind byte, id uint32, payload []byte) []byte {
	out := make([]byte, 9+len(payload))
	out[0] = kind
	out[1] = byte(id >> 24)
	out[2] = byte(id >> 16)
	out[3] = byte(id >> 8)
	out[4] = byte(id)
	n := len(payload)
	out[5] = byte(n >> 24)
	out[6] = byte(n >> 16)
	out[7] = byte(n >> 8)
	out[8] = byte(n)
	copy(out[9:], payload)
	return out
}

func TestXHTTPDownloadAndOutOfOrderUpload(t *testing.T) {
	secret := strings.Repeat("s", 40)
	app := newApplication(secret)
	app.cfg.publicWSPath = "/ws"
	app.cfg.publicXHTTPPath = "/xhttp"
	app.cfg.spillMax = 0
	app.spill = nil

	srv := httptest.NewServer(app.handler())
	defer srv.Close()

	fakeWorker(t, "ws"+strings.TrimPrefix(srv.URL, "http")+tunnelPath, secret, transportXHTTP)
	time.Sleep(200 * time.Millisecond) // let the tunnel register

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Download first (creates the session): GET /xhttp/session1
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/xhttp/session1", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("download GET: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("download status = %d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Errorf("Content-Type = %q, want text/event-stream", ct)
	}

	// Uploads out of order: seq 1 arrives before seq 0.
	for _, p := range []struct {
		seq  int
		body string
	}{{1, "world"}, {0, "hello-"}} {
		r, err := http.Post(srv.URL+"/xhttp/session1/"+string(rune('0'+p.seq)), "application/octet-stream", strings.NewReader(p.body))
		if err != nil {
			t.Fatalf("POST seq %d: %v", p.seq, err)
		}
		if r.StatusCode != http.StatusOK {
			t.Fatalf("POST seq %d status = %d, want 200", p.seq, r.StatusCode)
		}
		r.Body.Close()
	}

	// The echo stream must reassemble in seq order: "hello-world".
	got := make([]byte, len("hello-world"))
	if _, err := io.ReadFull(resp.Body, got); err != nil {
		t.Fatalf("reading download stream: %v", err)
	}

	if string(got) != "hello-world" {
		t.Fatalf("download body = %q, want %q", got, "hello-world")
	}

	// A second GET on a bound session must be refused.
	r2, err := http.Get(srv.URL + "/xhttp/session1")
	if err != nil {
		t.Fatalf("second GET: %v", err)
	}
	r2.Body.Close()

	if r2.StatusCode != http.StatusForbidden {
		t.Fatalf("second GET status = %d, want 403", r2.StatusCode)
	}

	// Bare base path and junk sessions are 404.
	for _, u := range []string{"/xhttp", "/xhttp/", "/xhttp/badbad/0/extra"} {
		r, err := http.Get(srv.URL + u)
		if err != nil {
			t.Fatalf("GET %s: %v", u, err)
		}
		r.Body.Close()

		if r.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s status = %d, want 404", u, r.StatusCode)
		}
	}
}

// The original WS path must keep working and must now send OPEN with the
// WS transport byte (1) to a v6 Worker.
func TestWSPathStillWorks(t *testing.T) {
	secret := strings.Repeat("s", 40)
	app := newApplication(secret)
	app.cfg.publicWSPath = "/ws"
	app.cfg.publicXHTTPPath = "/xhttp"
	app.cfg.spillMax = 0
	app.spill = nil

	srv := httptest.NewServer(app.handler())
	defer srv.Close()

	fakeWorker(t, "ws"+strings.TrimPrefix(srv.URL, "http")+tunnelPath, secret, transportWS)
	time.Sleep(200 * time.Millisecond)

	conn, resp, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+"/ws", nil)
	if err != nil {
		t.Fatalf("public WS dial: %v (resp %v)", err, resp)
	}
	defer conn.Close()

	if err := conn.WriteMessage(websocket.BinaryMessage, []byte("hello-ws")); err != nil {
		t.Fatalf("write: %v", err)
	}

	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))

	_, msg, err := conn.ReadMessage()
	if err != nil {
		t.Fatalf("read echo: %v", err)
	}

	if string(msg) != "hello-ws" {
		t.Fatalf("echo = %q, want %q", msg, "hello-ws")
	}
}

func TestNormalizePublicPath(t *testing.T) {
	for in, want := range map[string]string{
		"":         "",
		"abc":      "",
		"/":        "",
		"/x-htt p": "/x-htt p",
		"/abc/":    "/abc",
		"/a/b/c":   "/a/b/c",
		"  /sp  ":  "/sp",
	} {
		if got := normalizePublicPath(in); got != want {
			t.Errorf("normalizePublicPath(%q) = %q, want %q", in, got, want)
		}
	}
}
