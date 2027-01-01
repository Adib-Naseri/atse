package main

import (
	"context"
	cryptorand "crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/net/http2/h2c"
)

// Revision 15-final - resume + discipline (protocol v8, deploy Go and
// Node module TOGETHER in one sitting; health version stays 2r15).
// Clean-room ideas (no copied code): stream resume across tunnel death
// (per-stream byte offsets, cumulative ACK, bounded replay ring,
// RESUME exchange on migration, dedup/reorder at the receiver),
// pathDoctor load-feel scoring, link penalty/failback, stall guard.
// r15 strengths kept: ctrl-first never-paced scheduler (Node), credit
// windows/autotune, pathDoctor bulk guard, adaptive slicing/batching.
// No camouflage changes.
// v8 wire: OPEN = transport u8 + epoch u64 (Go incarnation);
// DATA = offset u64 + bytes; ACK(9) = contiguous received offset u64;
// RESUME(10) = epoch u64 | recvContig u64 | gen u32 | flags u8 |
// transport u8. Replay ring caps: 2 MiB/stream, 32 MiB global (Go).
// Credit resets on resume (lost WINDOW frames); replay is
// credit-exempt but ring-bounded. Closed streams never resurrect:
// unknown/epoch-mismatch RESUME is answered with CLOSE.
//
// Revision 15 - performance (protocol v7 unchanged, deploy in any order).
// NL topology (~90 ms idle RTT, 8 tunnels, stream-up daily):
//  - Adaptive upload chunk 32 KiB -> up to 128 KiB, only when the path is
//    clean (low retransmits, RTT near propagation floor, ack rate high)
//    AND the tunnel is not carrying interactive/young streams; 8/16/32 KiB
//    under loss, queueing or mixed load. Fewer frames and lock holds/byte.
//  - Download credit: min window 512 -> 256 KiB (~23 Mbit/s floor at
//    90 ms; autotune grows past it), windows sized from propagation RTT
//    (rttMin) not queue-inflated smoothed RTT, growth 2x delivered per
//    grant, credit batch 25 ms/256 KiB cap -> 40 ms/512 KiB cap and the
//    batch threshold/tail-flush actually honour it (WINDOW frame rate
//    capped ~40/s/stream instead of ~200/s from the 5 ms tail flush).
//    initialWindow stays 1 MiB: it is the peer's initial grant, so Go's
//    accounting must match it in any deploy order; the floor and growth
//    changes are where the queue actually was. Upload gate starts at
//    512 KiB (Go-side only) and autotunes from ack rate x 1.5 prop-RTT.
//  - Warm trickle 120 -> 400 ms (~67 -> ~20 pkt/s idle across 8 tunnels
//    into the Node module); app ping stays 3 s. pathDoctor: drain only
//    when p50 > max(150 ms, best + max(50 ms, best/2)); bulk guard kept
//    and extended to bulk download.
//  - Placement: finer queue-byte scoring (both directions), mixed
//    bulk-up+bulk-down tunnels penalised extra, so new interactive
//    streams avoid saturated tunnels (bulk streams are never migrated).
//  - Write path: credit grants batched under one prioLock hold (frames
//    stay separate WS messages - wire format unchanged), write deadline
//    refreshed at most 1/s, shared OPEN payloads (no per-stream alloc),
//    pooled upload read buffers for the XHTTP pump.
//  - TCP: explicit NoDelay/keepalive/read+write buffers via *net.TCPConn
//    on tunnel (1 MiB) and user (256 KiB) sockets, on top of tuneTCP.
//  - Health: version 2r15, frames/s, bytes/frame in+out, per-tunnel
//    queue bytes, exact chunk size.
//
// Revision 12 - latency/upload repair (protocol v7, deploy with Worker r12).
// From live /health + code audit:
//  - Ping/pong now carry an 8-byte timestamp echo. Before, warm-trickle pings
//    were untimestamped and their pongs were attributed to the 3 s app ping,
//    fabricating ~1 ms RTTs; pathDoctor then executed healthy tunnels (19
//    recycles in 2 h, each killing its live streams). pathDoctor is now
//    drain-only: it marks a tunnel no-new-streams and closes it only once
//    empty, and only on p50 evidence far outside the fleet norm.
//  - Per-stream credit windows 4 MB -> 1 MB initial / 512 KB floor / 8 MB max
//    (Worker INITIAL_WINDOW in sync): 35 streams x 4 MB was bufferbloat that
//    small objects queued behind. Credit is granted on delivery only, in
//    >=64 KB batches (was 16 KB + a WINDOW-frame flood at high priority).
//  - Upload frames coalesced (xhttp.go) and capped at 32 KB; prioLock is
//    byte-fair (128 KB of high-priority bytes per low grant, was 16 frames,
//    which starved bulk upload made of small frames).
//  - XHTTP: duplicate-seq wedge, pump-exit black hole, heap-count session
//    kill and missing-seq indefinite stall fixed; stream-up upload and
//    download-GET takeover added (xhttp.go).
//  - h2 receive buffers 64/16 MB -> 4/1 MB (http2_tuning.go).
//
// Revision 11 - wire-speed repair. From live /health: cwndPackets 10 on every
// tunnel at 91 ms RTT (~160 KB/s per tunnel ceiling), bbrNotApplied 8352 with
// bbrApplied 0, 920-byte XHTTP upload POSTs, origin pool off 23% of the time.
//
//  - The kernel is tuned by the program itself (tuning_linux.go sysctlTune),
//    retried and reported. Where the container forbids it, monitor()'s warm
//    trickle keeps every tunnel socket out of idle so cwnd never collapses to
//    10 packets between page loads - the actual cause of stepped image loads.
//  - h2c with 64 MiB connection / 16 MiB stream receive windows
//    (http2_tuning.go): one connection carries every phone-facing XHTTP
//    session, so 1 MiB defaults made downloads starve uploads.
//  - maxPreReadyBytes 64 KB -> 1 MB: a cold origin dial is ~3 RTT and a phone
//    outran the old budget before READY, which closed the stream.
//  - maxStreams 192 -> 256 (Worker in sync); readyTimeout 9 s -> 6 s so a bad
//    dial fails fast instead of hanging.
//  - Per-stream window 2 MB -> 4 MB; non-bp credit batches 4-64 KB ->
//    16-128 KB; tunnel TCP_NOTSENT_LOWAT 96 KB -> 64 KB.
//  - /health reports xhttpPostBytesPerPost and the live congestion control.
//
// Revision 10 - throughput repair: tunnel scoring penalties are tie-breakers
// again (max ~20); accepted connections get TCP_NOTSENT_LOWAT=32KB.
//
// Revision 9 - adaptive tunnel: credit batching from measured rate, upload
// chunk from measured retransmits/RTT, path quality in tunnel scoring.
//
// Revision 8 - XHTTP (packet-up) public endpoint (xhttp.go); protocol v6 OPEN
// carries a transport byte.
//
// Revision 7 - credit window is the bandwidth-delay product; priority writes;
// Linux socket tuning; per-tunnel RTT/jitter/kernel statistics; path doctor.
//
// Revision 6 - tunnel health pings and suspect tunnels; upload flow control
// with Worker-returned credit; WORKER_START_URL kicking; recentEvents history.
//
// Revision 5 - download queue in RAM then disk so a slow user cannot trigger a
// kill; credit returned on receive unless the Worker uses real backpressure;
// long write timeouts; new streams avoid bulk tunnels.

const (
	tunnelSecret = "544d3ce2e42b1b885f232e6ddcd52e785507c282bfb0394b6fa6f25158ab8c49" // r15-final: paste same secret as module, or set TUNNEL_SECRET env

	tunnelPath = "/__current/location"

	// Public paths. Both are overridable by environment (PUBLIC_WS_PATH / PUBLIC_XHTTP_PATH).

	// Transport kinds carried in the OPEN frame (protocol v6).
	transportWS    byte = 1
	transportXHTTP byte = 2

	defaultPublicWSPath    = "/v1/orders/8472915360/current-location"
	defaultPublicXHTTPPath = "/v1/orders/8472915368/current-location"

	frameOpen   byte = 1
	frameData   byte = 2
	frameClose  byte = 3
	framePing   byte = 4
	framePong   byte = 5
	frameWindow byte = 6 // payload = uint32 credit (bytes). Go -> Worker: download credit. Worker -> Go: upload credit.
	frameReady  byte = 7
	frameFlags  byte = 8  // Worker -> Go: payload = 1 byte of flags
	frameAck    byte = 9  // v8: payload = u64 contiguous received offset
	frameResume byte = 10 // v8: epoch|recvContig|gen|flags|transport (22B)

	resumeFlagAck   byte = 1
	resumeFlagReady byte = 2

	flagBackpressure byte = 1 // Worker really stops reading the origin when out of credit

	// Limit protection (keep in sync with the Worker).
	maxPayload = 2 * 1024 * 1024
	maxStreams = 256 // across all tunnels

	maxTunnelSlots = 8

	// Flow control. The Worker starts every stream with initialWindow bytes of
	// credit; sustained downloads are granted extra credit up to maxWindow.
	// initialWindow is the peer's initial per-stream grant: Go's window
	// accounting must start at the same value or every later grant is
	// offset by the difference (protocol v7, any deploy order). At
	// ~90 ms RTT 512 KiB would cover ~45 Mbit/s of BDP, but lowering
	// only this side would not lower the peer's grant - it would just
	// mis-account it. The retune is in minWindow/growth instead.
	initialWindow = 1 * 1024 * 1024
	// r15: 256 KiB floor = ~23 Mbit/s per stream at 90 ms before
	// autotune; half the standing queue of the old 512 KiB floor.
	minWindow = 256 * 1024
	maxWindow = 8 * 1024 * 1024
	// Bytes of pending credit before a WINDOW frame is sent (non-bp streams).
	// bp streams (XHTTP, raw-socket WS) bypass this and are credited
	// immediately on delivery (see addCredit).
	creditThreshold = 64 * 1024

	// A stream that received more than bulkBytes in the last 2 seconds counts
	// as a bulk download when choosing a tunnel for a new stream.
	bulkBytes = 2 * 1024 * 1024

	// Data a user may send before the Worker confirms the origin is connected.
	// Keep in sync with the Worker's MAX_PENDING_BYTES.
	maxPreReadyBytes = 512 * 1024

	// Uploads larger than the tunnel's current adaptive chunk are split
	// so one heavy stream cannot hold the shared tunnel write lock for
	// long. r15: the cap is 128 KiB, reached only on a clean, fast,
	// non-interactive tunnel (uploadChunkForPath + uploadChunk); the
	// mixed-load cap stays at mixedUploadChunk.
	maxUploadChunk   = 128 * 1024
	mixedUploadChunk = 32 * 1024

	// Read buffer the XHTTP stream-up pump should use (xhttp.go adopts
	// getUploadBuf; until then its 32 KiB buffer caps stream-up reads
	// and the larger chunk only helps WS/coalesced deliveries).
	streamUpReadBufSize = 128 * 1024

	// Messages read back from the disk queue are at most this large.
	spillReadSize = 256 * 1024

	// Queued in-memory download messages are merged into one WebSocket
	// message up to this many bytes (cfg.batchBytes, MAX_BATCH_KB). Only data
	// that is already queued is merged, so live traffic is not delayed.
	// r15: 256 KiB; only already-queued data is merged, so this adds
	// no latency, just fewer/larger writes to the user socket.
	defaultBatchBytes = 256 * 1024

	readyTimeout   = 6 * time.Second
	tunnelWaitTime = 3 * time.Second

	tunnelPingEvery   = 20 * time.Second
	tunnelReadTimeout = 35 * time.Second

	userPingEvery   = 30 * time.Second
	userReadTimeout = 10 * time.Minute

	// Upload credit window (bytes in flight to the Worker per stream).
	upMinWindow = 64 * 1024 // r14: was 512K floor; slow drain = seconds of queue
	upMaxWindow = 4 * 1024 * 1024
	// r15: Go-side upload gate at stream start (not a wire value, so
	// any deploy order): 512 KiB ~ 45 Mbit/s of BDP at 90 ms, half the
	// old 1 MiB standing queue; sampleAck autotunes from there.
	upInitialWindow = 512 * 1024

	monitorEvery = 200 * time.Millisecond

	// Warm trickle: a no-op frame this often on an otherwise idle tunnel keeps
	// the socket active so the kernel does not collapse cwnd to the initial
	// window (see monitor).
	// r15: 400 ms. 120 ms x 8 tunnels was ~67 idle pkt/s waking the
	// Node module's event loop; 400 ms is ~20 pkt/s and still far
	// inside every idle/RTO horizon. Trade-off: if slow_start_after_idle
	// could not be disabled on this host, cwnd may dip between trickles
	// on a fully idle tunnel - the first burst then reopens it, which
	// the audit judged cheaper than the constant wakeups.
	warmEvery = 400 * time.Millisecond

	// Interactive traffic first: a stream that is still loading (young) makes
	// the bulk streams on the same tunnel wait for credit, for at most maxDefer.
	youngAge   = 3 * time.Second
	youngBytes = 64 * 1024
	deferGrace = 1500 * time.Millisecond // then bulk runs undisturbed for a while

	controlWriteTimeout = 10 * time.Second
	deadlineRefresh     = time.Second
	statsLogEvery       = 60 * time.Second
)

// config holds the tunables that can be changed by environment variables
// (and by tests).
type config struct {
	totalRAM  int64 // bytes of RAM for queued download data, all streams together
	streamRAM int64 // bytes one stream may queue in RAM (before spilling to disk)

	spillDir string
	spillMax int64 // bytes of disk for queued download data; 0 = disabled
	spillSeg int64 // size of one spill file segment

	// A user that accepts no data at all for this long is dropped. Long on
	// purpose: dead peers are found by TCP keepalive and pings, and a slow
	// but alive phone must not lose its download.
	userWriteTimeout   time.Duration
	tunnelWriteTimeout time.Duration

	// Tunnel health: ping interval, silence after which a tunnel gets no new
	// streams, silence after which it is closed.
	appPingEvery time.Duration
	suspectAfter time.Duration
	deadAfter    time.Duration

	// A ping that has had no answer (and nothing else has arrived) for this
	// long makes the tunnel suspect right away.
	pingOverdue time.Duration

	// An upload that gets no credit for this long is dropped.
	upStallTimeout time.Duration

	// Optional "interactive first": while a new stream is loading, hold the
	// credit of bulk streams on the same tunnel for at most this long. 0 = off
	// (default). Measured: it costs ~18% of bulk speed on a saturated tunnel and
	// bought no latency, so it is opt-in (INTERACTIVE_HOLD_MS=600 to try it).
	interactiveHold time.Duration

	// Optional: Worker /start URL, called when no tunnel is connected.
	workerStartURL string

	// Public (phone-facing) paths, from PUBLIC_WS_PATH / PUBLIC_XHTTP_PATH.
	publicWSPath    string
	publicXHTTPPath string // "" = XHTTP endpoint disabled

	batchBytes int64 // download coalescing limit (MAX_BATCH_KB)

	// r15-final resume/stall bounds (env-tunable for tests).
	resumeWindow    time.Duration
	stallTimeout    time.Duration
	stallBacklog    int64
	replayStreamCap int64
	replayGlobalCap int64
}

var cfg = config{
	batchBytes:         defaultBatchBytes,
	publicWSPath:       defaultPublicWSPath,
	publicXHTTPPath:    defaultPublicXHTTPPath,
	totalRAM:           128 << 20,
	streamRAM:          16 << 20,
	spillSeg:           32 << 20,
	userWriteTimeout:   2 * time.Minute,
	tunnelWriteTimeout: 10 * time.Second,
	appPingEvery:       3 * time.Second,
	suspectAfter:       8 * time.Second,
	deadAfter:          30 * time.Second,
	pingOverdue:        3 * time.Second,
	upStallTimeout:     30 * time.Second, // of zero credit progress (waitUpload)
	resumeWindow:       60 * time.Second,
	stallTimeout:       30 * time.Second,
	stallBacklog:       64 * 1024,
	replayStreamCap:    2 * 1024 * 1024,
	replayGlobalCap:    32 * 1024 * 1024,
}

var errClosed = errors.New("tunnel or stream closed")

var tunnelUpgrader = websocket.Upgrader{
	ReadBufferSize:   256 * 1024,
	WriteBufferSize:  256 * 1024,
	HandshakeTimeout: 10 * time.Second,
	CheckOrigin:      func(_ *http.Request) bool { return true },
}

var userUpgrader = websocket.Upgrader{
	ReadBufferSize:   128 * 1024,
	WriteBufferSize:  128 * 1024,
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
	case frameOpen, frameData, frameClose, frameReady, frameFlags, frameWindow, frameAck, frameResume:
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

	switch kind {
	case frameData: // v8: u64 offset prefix
		if len(data) < 17 {
			return 0, 0, nil, false
		}
	case frameOpen: // v8: transport u8 + epoch u64
		if len(data) != 18 {
			return 0, 0, nil, false
		}
	case frameFlags:
		if len(data) != 10 {
			return 0, 0, nil, false
		}
	case frameWindow:
		if len(data) != 13 {
			return 0, 0, nil, false
		}
	case frameAck:
		if len(data) != 17 {
			return 0, 0, nil, false
		}
	case frameResume:
		if len(data) != 31 {
			return 0, 0, nil, false
		}
	case framePing, framePong:
		// v7: 8-byte timestamp echo; 0 = legacy peer.
		if len(data) != 9 && len(data) != 17 {
			return 0, 0, nil, false
		}
	default:
		if len(data) != 9 {
			return 0, 0, nil, false
		}
	}

	return kind, id, data[9:], true
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func clientAddr(r *http.Request) string {
	if v := r.Header.Get("X-Forwarded-For"); v != "" {
		return v
	}
	return r.RemoteAddr
}

func min64(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}

// ---------------------------------------------------------------- histogram

var histLabels = [7]string{"<250ms", "<500ms", "<1s", "<2s", "<4s", "<8s", ">=8s"}
var histBounds = [6]time.Duration{
	250 * time.Millisecond, 500 * time.Millisecond, time.Second,
	2 * time.Second, 4 * time.Second, 8 * time.Second,
}

type hist struct{ b [7]atomic.Uint64 }

func (h *hist) observe(d time.Duration) {
	i := 0
	for i < len(histBounds) && d >= histBounds[i] {
		i++
	}
	h.b[i].Add(1)
}

func (h *hist) snapshot() []string {
	out := make([]string, 0, len(histLabels))
	for i, label := range histLabels {
		out = append(out, fmt.Sprintf("%s: %d", label, h.b[i].Load()))
	}
	return out
}

// -------------------------------------------------------------- disk spill

var errSpillFull = errors.New("disk queue full")

// spillManager owns the directory and the global disk budget for queued data.
type spillManager struct {
	dir string
	max int64
	seg int64

	used atomic.Int64
	peak atomic.Int64

	totalSpilled atomic.Uint64 // bytes ever written
	streams      atomic.Uint64 // streams that ever spilled
	errors       atomic.Uint64
}

func newSpillManager(dir string, max, seg int64) (*spillManager, error) {
	if max <= 0 {
		return nil, nil
	}

	if seg <= 0 {
		seg = 32 << 20
	}

	// dir is a sub-directory this program owns; leftovers of a crash go away.
	// Refuse to recursively delete anything that is not our own leaf name.
	if filepath.Base(dir) != "relay-spill" {
		return nil, fmt.Errorf("refusing spill dir %q: leaf must be relay-spill", dir)
	}
	if err := os.RemoveAll(dir); err != nil {
		return nil, err
	}

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}

	return &spillManager{dir: dir, max: max, seg: seg}, nil
}

func (m *spillManager) reserve(n int64) bool {
	for {
		cur := m.used.Load()
		if cur+n > m.max {
			return false
		}

		if m.used.CompareAndSwap(cur, cur+n) {
			if now := cur + n; now > m.peak.Load() {
				m.peak.Store(now) // approximate peak; fine for diagnostics
			}
			return true
		}
	}
}

func (m *spillManager) release(n int64) { m.used.Add(-n) }

type spillSeg struct {
	f    *os.File
	path string
	size int64 // bytes written
}

// spillQueue is a FIFO of bytes stored in a chain of files. Fully read files
// are deleted immediately, so disk use follows the backlog.
type spillQueue struct {
	m       *spillManager
	id      uint32
	segs    []*spillSeg
	rOff    int64 // read offset inside segs[0]
	pending int64
	seq     int
}

func newSpillQueue(m *spillManager, id uint32) *spillQueue {
	return &spillQueue{m: m, id: id}
}

func (q *spillQueue) append(p []byte) error {
	n := int64(len(p))

	if !q.m.reserve(n) {
		return errSpillFull
	}

	var seg *spillSeg
	if len(q.segs) > 0 {
		seg = q.segs[len(q.segs)-1]
	}

	if seg == nil || seg.size >= q.m.seg {
		path := filepath.Join(q.m.dir, fmt.Sprintf("s%d-%d.bin", q.id, q.seq))
		q.seq++

		f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_EXCL, 0o600)
		if err != nil {
			q.m.release(n)
			q.m.errors.Add(1)
			return err
		}

		seg = &spillSeg{f: f, path: path}
		q.segs = append(q.segs, seg)
	}

	if _, err := seg.f.WriteAt(p, seg.size); err != nil {
		q.m.release(n)
		q.m.errors.Add(1)
		return err
	}

	seg.size += n
	q.pending += n
	q.m.totalSpilled.Add(uint64(n))

	return nil
}

func (q *spillQueue) removeFirst() {
	seg := q.segs[0]
	_ = seg.f.Close()
	_ = os.Remove(seg.path)
	q.segs = q.segs[1:]
	q.rOff = 0
}

// read fills buf with the oldest queued bytes (0 if none).
func (q *spillQueue) read(buf []byte) (int, error) {
	for len(q.segs) > 0 {
		seg := q.segs[0]
		avail := seg.size - q.rOff

		if avail <= 0 {
			if len(q.segs) == 1 {
				return 0, nil // the segment still being written to
			}

			q.removeFirst()
			continue
		}

		n := min64(int64(len(buf)), avail)

		m, err := seg.f.ReadAt(buf[:n], q.rOff)
		if int64(m) != n {
			if err == nil {
				err = io.ErrUnexpectedEOF
			}
			q.m.errors.Add(1)
			return 0, err
		}

		q.rOff += n
		q.pending -= n
		q.m.release(n)

		if q.pending == 0 {
			q.closeAll(false) // drained: free the disk right away
		}

		return int(n), nil
	}

	return 0, nil
}

func (q *spillQueue) closeAll(releasePending bool) {
	for _, seg := range q.segs {
		_ = seg.f.Close()
		_ = os.Remove(seg.path)
	}

	q.segs = nil
	q.rOff = 0

	if releasePending && q.pending > 0 {
		q.m.release(q.pending)
	}

	q.pending = 0
}

// connCtxKey carries the accepted net.Conn through request contexts so
// XHTTP streams (which have no user WebSocket) can still be socket-tuned
// and sampled like WS ones.
type connCtxKey struct{}

func connFromContext(ctx context.Context) net.Conn {
	c, _ := ctx.Value(connCtxKey{}).(net.Conn)
	return c
}

// ------------------------------------------------------------------- stream

type stream struct {
	id        uint32
	app       *application
	ws        *websocket.Conn // nil for XHTTP streams (no user WebSocket)
	netConn   net.Conn        // XHTTP only: underlying HTTP connection (sampling)
	transport byte            // transportWS or transportXHTTP
	opened    time.Time
	ready     chan struct{}
	done      chan struct{}
	notify    chan struct{} // capacity 1: "queue has data / state changed"

	// Download queue. Guarded by qmu.
	qmu      sync.Mutex
	mem      [][]byte
	memBytes int64
	sp       *spillQueue
	rbuf     []byte
	closing  bool // origin/tunnel finished: flush the queue, then close
	dead     bool // aborted: everything queued was discarded

	window        atomic.Int64 // credit window (creditLoop + resume reset)
	creditPending atomic.Int64 // delivered/received bytes not yet credited
	lastGrantAt   atomic.Int64 // unix nanos of last WINDOW grant (tail-flush pacing)
	creditQueued  atomic.Bool  // stream is already in the creditLoop ready list
	bp            atomic.Bool  // Worker honours credit with real backpressure
	remoteClosed  atomic.Bool

	recvTotal atomic.Int64
	recvAt    atomic.Int64 // unix nanos of the last DATA frame

	// Upload flow control (user -> Worker).
	upInflight atomic.Int64 // bytes sent to the Worker and not yet credited back
	upSent     atomic.Int64
	upAt       atomic.Int64 // unix nanos of the last upload chunk
	upWake     chan struct{}

	readyOnce sync.Once
	stopOnce  sync.Once

	// r15-final resume state. tmu guards cur/orphan/resumeGen and both
	// replay rings + reorder map.
	tmu          sync.Mutex
	cur          *tunnel // current tunnel; nil while orphaned
	orphanSince  time.Time
	resuming     bool
	resumeGen    uint32
	resumeSentAt time.Time
	closedFlag   atomic.Bool // fully closed: never resumable

	upRing      []ringChunk // upload replay ring (Go -> Node)
	upRingHead  int
	upRingBytes int64
	upNextOff   int64
	upAcked     int64

	downExpected     int64 // contiguous download offset received
	downReorder      map[int64][]byte
	downReorderBytes int64
	downAckSent      int64
	downAckDirtyAt   time.Time

	lastDeliverAt  atomic.Int64 // unix nanos of last delivery to user
	deliveredTotal atomic.Int64
	queueSince     atomic.Int64 // unix nanos download queue became non-empty
}

// ringChunk is one sent-but-unacked upload chunk retained for replay.
type ringChunk struct {
	off  int64
	data []byte
	sent bool // written to some tunnel at least once
}

func (s *stream) curTunnel() *tunnel {
	s.tmu.Lock()
	defer s.tmu.Unlock()
	return s.cur
}

func (s *stream) isOrphan() bool {
	s.tmu.Lock()
	defer s.tmu.Unlock()
	return s.cur == nil && !s.closedFlag.Load() && !s.remoteClosed.Load()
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
		if s.ws != nil {
			s.app.sampleUserSocket(s.ws.UnderlyingConn())
		} else if s.netConn != nil {
			s.app.sampleUserSocket(s.netConn)
		}

		close(s.done)

		if s.ws == nil {
			return // XHTTP stream: the HTTP handlers own the user side
		}

		// Done in a goroutine so a stuck peer can never block the caller.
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

// push queues one DATA payload for the user: RAM while it fits, otherwise the
// disk queue. Order is kept: once the disk queue holds data, everything newer
// goes behind it.
func (s *stream) push(a *application, p []byte) (queued, overflow bool) {
	s.qmu.Lock()
	defer s.qmu.Unlock()

	if s.dead || s.closing {
		return false, false
	}

	n := int64(len(p))

	if s.sp != nil && s.sp.pending > 0 {
		if err := s.sp.append(p); err != nil {
			return false, true
		}
		return true, false
	}

	if s.memBytes+n <= a.cfg.streamRAM && a.ramQueued.Load()+n <= a.cfg.totalRAM {
		s.mem = append(s.mem, p)
		s.memBytes += n
		a.ramQueued.Add(n)
		return true, false
	}

	if a.spill == nil {
		return false, true
	}

	if s.sp == nil {
		s.sp = newSpillQueue(a.spill, s.id)
		a.spill.streams.Add(1)
	}

	if err := s.sp.append(p); err != nil {
		return false, true
	}

	return true, false
}

// take removes the next queued data. Memory first (it is older), then disk.
// The returned slices are valid until the next call.
func (s *stream) take(a *application, buf [][]byte) (batch [][]byte, closing, alive bool, err error) {
	s.qmu.Lock()
	defer s.qmu.Unlock()

	if s.dead {
		return buf[:0], false, false, nil
	}

	closing = s.closing
	batch = buf[:0]

	if len(s.mem) > 0 {
		n, size := 0, int64(0)
		for n < len(s.mem) {
			l := int64(len(s.mem[n]))
			if n > 0 && size+l > a.cfg.batchBytes {
				break
			}
			size += l
			n++
		}

		batch = append(batch, s.mem[:n]...)

		for i := 0; i < n; i++ {
			s.mem[i] = nil // let the GC reclaim sent buffers
		}

		if n == len(s.mem) {
			s.mem = s.mem[:0]
		} else {
			s.mem = s.mem[n:]
		}

		s.memBytes -= size
		a.ramQueued.Add(-size)

		return batch, closing, true, nil
	}

	if s.sp != nil && s.sp.pending > 0 {
		if s.rbuf == nil {
			s.rbuf = make([]byte, spillReadSize)
		}

		n, rerr := s.sp.read(s.rbuf)
		if rerr != nil {
			return batch, closing, true, rerr
		}

		if n > 0 {
			batch = append(batch, s.rbuf[:n])
		}
	}

	return batch, closing, true, nil
}

// markClosing: the origin (or tunnel) is finished. Reports whether data is
// still queued.
func (s *stream) markClosing() bool {
	s.qmu.Lock()
	defer s.qmu.Unlock()

	s.closing = true

	return s.memBytes > 0 || (s.sp != nil && s.sp.pending > 0)
}

// abortQueue discards everything queued and frees RAM and disk.
func (s *stream) abortQueue(a *application) {
	s.qmu.Lock()
	defer s.qmu.Unlock()

	s.dead = true

	if s.memBytes > 0 {
		a.ramQueued.Add(-s.memBytes)
	}

	s.memBytes = 0
	s.mem = nil

	if s.sp != nil {
		s.sp.closeAll(true)
		s.sp = nil
	}

	s.rbuf = nil
}

func (s *stream) queuedBytes() (ram, disk int64) {
	s.qmu.Lock()
	defer s.qmu.Unlock()

	ram = s.memBytes
	if s.sp != nil {
		disk = s.sp.pending
	}

	return
}

// ------------------------------------------------------------------- tunnel

type tunnel struct {
	app     *application
	ws      *websocket.Conn
	slot    int
	version string
	flow    bool // Worker speaks handshake v3+ (download credits)
	upFlow  bool // Worker speaks handshake v5 (upload credits)
	since   time.Time

	// Health, measured by monitor().
	lastRx   atomic.Int64 // unix nanos of the last frame from the Worker
	lastTx   atomic.Int64 // unix nanos of the last frame written to the Worker
	pingSent atomic.Int64
	rttNs    atomic.Int64 // smoothed ping round trip
	rttMinNs atomic.Int64 // lowest ping round trip in the last 2 minutes (propagation)
	rttMinAt atomic.Int64

	rmu   sync.Mutex
	rtts  [32]int64 // last ping round trips (ns), for percentiles and jitter
	rttsN int

	tmu            sync.Mutex
	tcp            tcpStat // last kernel TCP_INFO sample
	tcpN           uint64
	tcpPrevRetrans uint32
	tcpPrevAt      time.Time
	retransPerMin  float64

	creditBatch      atomic.Int64 // adaptive grant batch (creditBatchFor)
	upChunk          atomic.Int64 // adaptive upload chunk (uploadChunkFor)
	retransRateMilli atomic.Int64 // retransPerMin x1000, mirror for lock-free scoring

	// Upload credit accounting (monitor only, except the atomics).
	ackBytes atomic.Int64 // upload credit returned by the Worker
	ackRate  float64
	ackAt    time.Time
	ackPrev  int64
	upLimit  atomic.Int64 // per-stream upload window right now

	readyTimeouts atomic.Uint64

	done     chan struct{}
	stopOn   sync.Once
	draining atomic.Bool // pathDoctor: no new streams, close when empty

	wl  *prioLock // write lock: control frames and young streams go first
	hdr [9]byte   // guarded by wl

	mu      sync.Mutex
	streams map[uint32]*stream

	cmu         sync.Mutex
	cready      []*stream
	cwake       chan struct{}
	deferred    []*stream // bulk streams whose credit waits for a young stream
	deferSince  time.Time
	noDeferTill time.Time

	// Measured tunnel throughput, used to size credit windows (creditLoop only,
	// except rxBytes).
	rxBytes   atomic.Int64
	rate      float64 // bytes/second, smoothed
	rateAt    time.Time
	rateBytes int64

	framesIn      atomic.Uint64
	framesOut     atomic.Uint64
	txBytes       atomic.Int64 // frame bytes written (health bytes/frame)
	unknownCloses atomic.Uint64

	// Frame-rate sampling (monitor only, except the atomics).
	fpsPrevIn, fpsPrevOut uint64
	fpsPrevAt             time.Time
	framesInPerSecMilli   atomic.Int64
	framesOutPerSecMilli  atomic.Int64

	writeDeadlineAt atomic.Int64 // unix nanos; refreshed at most 1/s
}

// suspect: nothing has been heard from the Worker for a while (it answers our
// pings every few seconds), so this tunnel is probably stalled.
func (t *tunnel) suspect(now time.Time) bool {
	last := t.lastRx.Load()

	if now.Sub(time.Unix(0, last)) > t.app.cfg.suspectAfter {
		return true
	}

	// A ping went out, nothing has come back since: do not wait for the
	// longer silence limit.
	if sent := t.pingSent.Load(); sent != 0 &&
		last < sent &&
		now.UnixNano()-sent > t.app.cfg.pingOverdue.Nanoseconds() {
		return true
	}

	return false
}

func (t *tunnel) load() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.streams)
}

// queueBytes is the tunnel's total queued/inflight bytes both directions
// (health + diagnostics; score() computes the same inline under its lock).
func (t *tunnel) queueBytes() int64 {
	t.mu.Lock()
	defer t.mu.Unlock()

	var n int64
	for _, s := range t.streams {
		ram, disk := s.queuedBytes()
		n += ram + disk + s.upInflight.Load() + s.creditPending.Load()
	}
	return n
}

// propRTT is the propagation round trip for window sizing: the recent
// minimum (a ping queued behind bulk data is slower, never faster), so
// windows do not grow on queue-inflated samples and feed the queue.
// Falls back to the smoothed RTT before any minimum is measured.
func (t *tunnel) propRTT() time.Duration {
	if m := t.rttMinNs.Load(); m > 0 {
		return time.Duration(m)
	}
	return time.Duration(t.rttNs.Load())
}

// loadFeelMs scores a tunnel by felt page-load (ms, lower is better):
// smoothed RTT + inflation over the propagation floor + queue-drain
// wait. Clean-room adaptation of the doctor-ranking idea; mirrored in
// the Node module health.
func loadFeelMs(rttSmooth, rttMin time.Duration, queueBytes int64, rateBps float64) int64 {
	smooth := rttSmooth.Milliseconds()
	floor := rttMin.Milliseconds()
	if smooth == 0 {
		smooth = floor
	}
	if floor == 0 {
		floor = smooth
	}
	inflation := smooth - floor
	if inflation < 0 {
		inflation = 0
	}
	if rateBps < 256*1024 {
		rateBps = 256 * 1024
	}
	queueWait := int64(float64(queueBytes) / rateBps * 1000)
	if queueWait > 2000 {
		queueWait = 2000
	}
	return smooth + inflation + queueWait
}

// doctorShouldDrain: drain only on p50 evidence far outside the fleet
// norm AND load-feel far worse than the best tunnel, and never when
// recent bulk explains the queueing (r14/r15 bulk guard, kept).
func doctorShouldDrain(p50, best, feel, bestFeel int64, bulkRecent bool) bool {
	if bulkRecent {
		return false
	}
	delta := best / 2
	if delta < 50 {
		delta = 50
	}
	threshold := best + delta
	if threshold < 150 {
		threshold = 150
	}
	if p50 <= threshold {
		return false
	}
	feelDelta := bestFeel / 2
	if feelDelta < 100 {
		feelDelta = 100
	}
	return feel > bestFeel+feelDelta
}

// score ranks tunnels for new streams: lower is better. Tunnels carrying bulk
// downloads count heavily, so small requests do not queue behind them.
func (t *tunnel) score(now time.Time) int {
	t.mu.Lock()
	defer t.mu.Unlock()

	score := len(t.streams)
	cutoff := now.Add(-2 * time.Second).UnixNano()

	if t.suspect(now) {
		score += 10000 // only if every tunnel is suspect
	}

	upCutoff := now.Add(-time.Second).UnixNano()
	var queued int64
	bulkUp, bulkDown := false, false
	for _, s := range t.streams {
		if s.recvTotal.Load() > bulkBytes && s.recvAt.Load() > cutoff {
			score += 12 // r15: was 8; download saturation queues new streams too
			bulkDown = true
		}
		// A tunnel saturating on upload looks empty to a download-only
		// score and attracts the small streams that then queue behind it.
		if s.upSent.Load() > 256*1024 && s.upAt.Load() > upCutoff {
			score += 20 // r14: keep interactive off upload-busy tunnels
			bulkUp = true
		}
		ram, disk := s.queuedBytes()
		// Both directions: download queue + upload inflight + credit
		// already earned but not yet granted (about to become download).
		queued += ram + disk + s.upInflight.Load() + s.creditPending.Load()
	}
	// r15 separation: a tunnel saturated in both directions is the worst
	// home for a new interactive stream; bulk streams stay pinned where
	// they are (no migration exists), new streams route around them.
	if bulkUp && bulkDown {
		score += 10
	}
	if q := int(queued / (128 * 1024)); q > 0 {
		if q > 24 {
			q = 24
		}
		score += q
	}

	// Path quality: penalty from the smoothed ping RTT (v7 timestamped
	// pings; rttMin alone was fabricable by warm-trickle pongs).
	if ms := t.rttNs.Load(); ms > 0 {
		penalty := int(ms/int64(time.Millisecond)) / 25

		if penalty > 12 {
			penalty = 12
		}

		score += penalty
	}

	// r15-final load-feel: queue wait + RTT inflation deprioritise a
	// tunnel that feels slow even when raw RTT looks acceptable.
	feel := loadFeelMs(time.Duration(t.rttNs.Load()), time.Duration(t.rttMinNs.Load()), queued, t.rate)
	if pen := int(feel / 50); pen > 0 {
		if pen > 16 {
			pen = 16
		}
		score += pen
	}
	// Link discipline: a recently flapping slot is deprioritised until
	// its penalty expires (failback is automatic after that).
	if until := t.app.slotPenaltyUntil[t.slot].Load(); until > now.UnixNano() {
		score += 8
	}

	if r := t.retransRateMilli.Load(); r > 0 {
		r /= 1000 // back to per-minute units
		penalty := int(r) / 10

		if penalty > 12 {
			penalty = 12
		}

		score += penalty
	}

	return score
}

// tcpStat is the kernel's view of one TCP connection (Linux TCP_INFO).
type tcpStat struct {
	RTTus, RTTVarus, Cwnd, SndMSS uint32
	Unacked, Lost, Retrans        uint32 // packets
	TotalRetrans, RTO             uint32
}

// rttHist: milliseconds-scale buckets for round trips.
var rttBounds = [6]time.Duration{
	20 * time.Millisecond, 40 * time.Millisecond, 80 * time.Millisecond,
	160 * time.Millisecond, 320 * time.Millisecond, 640 * time.Millisecond,
}
var rttLabels = [7]string{"<20ms", "<40ms", "<80ms", "<160ms", "<320ms", "<640ms", ">=640ms"}

type rttHist struct{ b [7]atomic.Uint64 }

func (h *rttHist) observe(d time.Duration) {
	i := 0
	for i < len(rttBounds) && d >= rttBounds[i] {
		i++
	}
	h.b[i].Add(1)
}

func (h *rttHist) snapshot() []string {
	out := make([]string, 0, len(rttLabels))
	for i, label := range rttLabels {
		out = append(out, fmt.Sprintf("%s: %d", label, h.b[i].Load()))
	}
	return out
}

// eventLog keeps the last events (tunnel connects and drops, ...) for /health,
// so a problem that is over can still be diagnosed.
type eventLog struct {
	mu    sync.Mutex
	items []string
}

func (e *eventLog) add(msg string) {
	e.mu.Lock()
	defer e.mu.Unlock()

	e.items = append(e.items, time.Now().UTC().Format("01-02 15:04:05Z ")+msg)

	if len(e.items) > 60 {
		e.items = e.items[len(e.items)-60:]
	}
}

func (e *eventLog) snapshot() []string {
	e.mu.Lock()
	defer e.mu.Unlock()

	return append([]string(nil), e.items...)
}

// event logs a line and remembers it for /health.
func (a *application) event(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	log.Print(msg)
	a.events.add(msg)
}

type application struct {
	secret  string
	started time.Time
	cfg     config // copied from the global cfg when the application is created

	mu      sync.RWMutex
	tunnels [maxTunnelSlots]*tunnel

	epoch uint64 // Go incarnation id, carried in OPEN/RESUME (v8)

	smu     sync.Mutex
	streams map[uint32]*stream // all live streams incl. orphans

	replayHeld     atomic.Int64
	resumes        atomic.Uint64
	replayBytes    atomic.Uint64
	resumeFailures atomic.Uint64
	stallCuts      atomic.Uint64
	ackFrames      atomic.Uint64
	dedupBytes     atomic.Uint64

	slotFlaps        [maxTunnelSlots]atomic.Int64
	slotPenaltyUntil [maxTunnelSlots]atomic.Int64

	addMu  sync.Mutex // serialises stream creation (global stream cap)
	rr     atomic.Uint32
	nextID atomic.Uint32

	spill     *spillManager
	ramQueued atomic.Int64

	tunnelsAccepted atomic.Uint64
	streamsOpened   atomic.Uint64
	busyRejects     atomic.Uint64
	readyTimeouts   atomic.Uint64
	overflowCloses  atomic.Uint64
	userTimeouts    atomic.Uint64
	drainedCloses   atomic.Uint64
	windowFramesOut atomic.Uint64
	bpStreams       atomic.Uint64
	upStalls        atomic.Uint64
	creditDeferrals atomic.Uint64
	lastRecycle     time.Time // path doctor only

	// Phone side ("domestic"): kernel TCP statistics sampled when a user
	// connection ends.
	userSampled        atomic.Uint64
	userWithRetrans    atomic.Uint64
	userRetransTotal   atomic.Uint64
	userRTT            rttHist
	tuneBBR, tuneNoBBR atomic.Uint64
	pathRecycles       atomic.Uint64
	kicks              atomic.Uint64
	deadTunnels        atomic.Uint64

	events eventLog

	readyHist hist // OPEN -> READY, as seen by Go (includes the Worker's dial)

	// XHTTP (packet-up) public endpoint state (see xhttp.go).
	xhttpMu        sync.Mutex
	xhttpSessions  map[string]*xhttpSession
	xhttpOpened    atomic.Uint64
	xhttpPosts     atomic.Uint64
	xhttpPostBytes atomic.Int64
	xhttpStreamUp  atomic.Uint64
}

func newApplication(secret string) *application {
	a := &application{secret: secret, started: time.Now(), cfg: cfg, streams: make(map[uint32]*stream)}
	var eb [8]byte
	if _, err := cryptorand.Read(eb[:]); err == nil {
		a.epoch = binary.BigEndian.Uint64(eb[:])
	} else {
		a.epoch = uint64(time.Now().UnixNano())
	}
	go a.resumeLoop()

	if a.cfg.spillMax > 0 {
		m, err := newSpillManager(a.cfg.spillDir, a.cfg.spillMax, a.cfg.spillSeg)
		if err != nil {
			log.Printf("disk queue disabled: %v", err)
		}
		a.spill = m
	}

	return a
}

// sampleUserSocket records the kernel's round trip and retransmit count of a
// phone connection that is about to close: it shows how good the domestic
// leg (phone <-> this server) is.
func (a *application) sampleUserSocket(c net.Conn) {
	st, ok := readTCPInfo(c)
	if !ok {
		return
	}

	a.userSampled.Add(1)
	a.userRTT.observe(time.Duration(st.RTTus) * time.Microsecond)

	if st.TotalRetrans > 0 {
		a.userWithRetrans.Add(1)
		a.userRetransTotal.Add(uint64(st.TotalRetrans))
	}
}

func (a *application) allocID() uint32 {
	for {
		if id := a.nextID.Add(1); id != 0 {
			return id
		}
	}
}

// pickTunnel returns the connected tunnel with the lowest score (ties rotate).
func (a *application) pickTunnel() *tunnel { return a.pickTunnelExcluding(nil) }

// pickTunnelExcluding also skips slots in exclude (already tried and failed)
// and draining tunnels, unless every tunnel is draining.
func (a *application) pickTunnelExcluding(exclude map[int]bool) *tunnel {
	a.mu.RLock()
	defer a.mu.RUnlock()

	start := int(a.rr.Add(1) % maxTunnelSlots)
	now := time.Now()

	var best, bestDraining *tunnel
	bestScore, bestDrainingScore := 0, 0

	for i := 0; i < maxTunnelSlots; i++ {
		t := a.tunnels[(start+i)%maxTunnelSlots]
		if t == nil || exclude[t.slot] {
			continue
		}

		sc := t.score(now)
		if t.draining.Load() {
			if bestDraining == nil || sc < bestDrainingScore {
				bestDraining, bestDrainingScore = t, sc
			}
			continue
		}
		if best == nil || sc < bestScore {
			best, bestScore = t, sc
		}
	}

	if best != nil {
		return best
	}
	return bestDraining
}

func (a *application) totalStreams() int {
	a.smu.Lock()
	defer a.smu.Unlock()
	return len(a.streams)
}

func (a *application) lookupStream(id uint32) *stream {
	a.smu.Lock()
	defer a.smu.Unlock()
	return a.streams[id]
}

func (a *application) unregisterStream(s *stream) {
	a.smu.Lock()
	if a.streams[s.id] == s {
		delete(a.streams, s.id)
	}
	a.smu.Unlock()
	if t := s.curTunnel(); t != nil {
		t.mu.Lock()
		if t.streams[s.id] == s {
			delete(t.streams, s.id)
		}
		t.mu.Unlock()
	}
}

// newStream picks a tunnel and registers a stream on it, enforcing the global
// stream cap. busy is true when the cap is reached.
func (a *application) newStream(ws *websocket.Conn, transport byte) (t *tunnel, s *stream, busy bool) {
	a.addMu.Lock()
	defer a.addMu.Unlock()

	tried := map[int]bool{}
	for i := 0; i < maxTunnelSlots; i++ {
		t = a.pickTunnelExcluding(tried)
		if t == nil {
			return nil, nil, false
		}

		if a.totalStreams() >= maxStreams {
			return t, nil, true
		}

		if s = t.addStream(ws, a.allocID(), transport); s != nil {
			return t, s, false
		}
		tried[t.slot] = true // died under us: do not deterministically re-pick it
	}

	return nil, nil, false
}

// waitAnyTunnel gives the Worker a moment to reconnect instead of failing the
// user immediately with a 503.
func (a *application) waitAnyTunnel(ctx context.Context, max time.Duration) bool {
	if a.pickTunnel() != nil {
		return true
	}

	deadline := time.NewTimer(max)
	defer deadline.Stop()

	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()

	for {
		select {
		case <-ctx.Done():
			return false
		case <-deadline.C:
			return false
		case <-tick.C:
			if a.pickTunnel() != nil {
				return true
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
		if a.tunnels[t.slot] == t {
			a.tunnels[t.slot] = nil
		}
		a.mu.Unlock()

		t.mu.Lock()
		all := t.streams
		t.streams = make(map[uint32]*stream)
		t.mu.Unlock()

		// Link discipline: a slot dying young earns an exponential
		// placement penalty; a long-lived slot resets it (failback).
		if age := time.Since(t.since); age >= 30*time.Second {
			a.slotFlaps[t.slot].Store(0)
			a.slotPenaltyUntil[t.slot].Store(0)
		} else if age < 15*time.Second {
			flaps := a.slotFlaps[t.slot].Add(1)
			penalty := 3 * time.Second << min64(flaps-1, 4) // 3s..48s cap-ish
			if penalty > 60*time.Second {
				penalty = 60 * time.Second
			}
			a.slotPenaltyUntil[t.slot].Store(time.Now().Add(penalty).UnixNano())
		}

		// r15-final resume: live streams are orphaned and migrated to
		// a healthy tunnel by resumeLoop, not drained/closed. Only
		// already-closing streams drain as before.
		now := time.Now()
		for _, s := range all {
			s.tmu.Lock()
			if s.cur == t {
				s.cur = nil
			}
			s.resuming = false
			orphan := !s.closedFlag.Load() && !s.remoteClosed.Load()
			if orphan && s.orphanSince.IsZero() {
				s.orphanSince = now
			}
			s.tmu.Unlock()
			if orphan {
				select {
				case s.upWake <- struct{}{}:
				default:
				}
			} else {
				t.drainStream(s)
			}
		}
		// Migrate immediately; resumeLoop is the backstop, not the
		// primary path (its 100ms tick would add pause to every resume).
		go a.resumeOrphansNow()
	})
}

// resumeOrphansNow migrates every currently-orphaned stream once.
func (a *application) resumeOrphansNow() {
	a.smu.Lock()
	list := make([]*stream, 0, len(a.streams))
	for _, s := range a.streams {
		list = append(list, s)
	}
	a.smu.Unlock()
	for _, s := range list {
		if s.isOrphan() {
			a.migrateStream(s)
		}
	}
}

// drainStream marks a stream (already removed from t.streams) as finished.
// Its writer flushes whatever is queued - RAM and disk - and then closes the
// user's socket. A user that stops reading is dropped by the write timeout.
func (t *tunnel) drainStream(s *stream) {
	pending := s.markClosing()

	s.remoteClosed.Store(true)
	s.wake()

	if pending {
		t.app.drainedCloses.Add(1)
	}
}

// prioLock is a two-class mutex with direct hand-off. Waiting high-priority
// writers (control frames, the first bytes of a stream) go before waiting
// low-priority ones (bulk chunks); inside a class it is strictly first come,
// first served; and ownership is handed to the next waiter on Unlock, so a
// writer that keeps locking and unlocking can never barge past waiting ones.
// After 16 high grants in a row one low waiter is let through, so bulk is never
// starved.
type prioLock struct {
	mu      sync.Mutex
	held    bool
	hi      []prioWaiter
	lo      []prioWaiter
	hiBytes int64 // high-priority bytes granted since the last low grant
}

type prioWaiter struct {
	ch    chan struct{}
	bytes int64
}

// hiByteBudget: after this many high-priority bytes, one low waiter goes
// through. Frame-count fairness starved bulk upload made of small frames
// (16 control frames per 1.3 KB of upload); bytes are what queue.
const hiByteBudget = 128 * 1024

func newPrioLock() *prioLock { return &prioLock{} }

func (p *prioLock) Lock(high bool, nbytes int64) {
	p.mu.Lock()

	if !p.held {
		p.held = true

		if high {
			p.hiBytes += nbytes
		} else {
			p.hiBytes = 0
		}

		p.mu.Unlock()
		return
	}

	w := prioWaiter{ch: make(chan struct{}), bytes: nbytes}

	if high {
		p.hi = append(p.hi, w)
	} else {
		p.lo = append(p.lo, w)
	}

	p.mu.Unlock()

	<-w.ch // Unlock hands the lock over (held stays true)
}

func (p *prioLock) Unlock() {
	p.mu.Lock()

	var next chan struct{}

	switch {
	case len(p.lo) > 0 && (p.hiBytes >= hiByteBudget || len(p.hi) == 0):
		next = p.lo[0].ch
		p.lo = p.lo[1:]
		p.hiBytes = 0
	case len(p.hi) > 0:
		next = p.hi[0].ch
		p.hiBytes += p.hi[0].bytes
		p.hi = p.hi[1:]
	default:
		p.held = false
	}

	p.mu.Unlock()

	if next != nil {
		close(next)
	}
}

// write sends one frame with high priority (control frames, small frames).
func (t *tunnel) write(kind byte, id uint32, payload []byte) error {
	return t.writeP(true, kind, id, payload)
}

// writeP sends one frame. The header and payload go straight into the
// WebSocket writer, so there is no per-frame allocation or payload copy.
func (t *tunnel) writeP(high bool, kind byte, id uint32, payload []byte) error {
	if t.ws == nil {
		return errClosed
	}
	t.wl.Lock(high, int64(len(payload))+9)

	select {
	case <-t.done:
		t.wl.Unlock()
		return errClosed
	default:
	}

	err := t.writeLocked(kind, id, payload)
	t.wl.Unlock()

	if err != nil {
		t.shutdown()
		return err
	}

	t.framesOut.Add(1)
	t.txBytes.Add(int64(len(payload)) + 9)
	t.lastTx.Store(time.Now().UnixNano())
	return nil
}

// frameSpec is one frame of a writeMany batch. Payload is borrowed.
type frameSpec struct {
	kind    byte
	id      uint32
	payload []byte
}

// writeMany sends several small frames under one prioLock hold. Each
// frame stays its own WebSocket message (wire format unchanged - the
// peer decodes one frame per message); what is saved is lock churn and
// deadline syscalls when creditLoop grants many WINDOW frames at once.
func (t *tunnel) writeMany(high bool, frames []frameSpec) error {
	if len(frames) == 0 {
		return nil
	}
	if len(frames) == 1 {
		f := frames[0]
		return t.writeP(high, f.kind, f.id, f.payload)
	}

	var total int64
	for _, f := range frames {
		total += int64(len(f.payload)) + 9
	}

	t.wl.Lock(high, total)

	select {
	case <-t.done:
		t.wl.Unlock()
		return errClosed
	default:
	}

	var err error
	for _, f := range frames {
		if err = t.writeLocked(f.kind, f.id, f.payload); err != nil {
			break
		}
	}
	t.wl.Unlock()

	if err != nil {
		t.shutdown()
		return err
	}

	t.framesOut.Add(uint64(len(frames)))
	t.txBytes.Add(total)
	t.lastTx.Store(time.Now().UnixNano())
	return nil
}

func (t *tunnel) writeLocked(kind byte, id uint32, payload []byte) error {
	// Refresh the write deadline at most once a second: the timeout is
	// 10 s, so a deadline set up to 1 s ago still leaves >=9 s. Saves a
	// syscall-path call on every frame of a busy tunnel.
	now := time.Now()
	if now.UnixNano()-t.writeDeadlineAt.Load() >= int64(time.Second) {
		if err := t.ws.SetWriteDeadline(now.Add(t.app.cfg.tunnelWriteTimeout)); err != nil {
			return err
		}
		t.writeDeadlineAt.Store(now.UnixNano())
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

// openPayload is the v8 OPEN payload: transport kind + Go epoch, so a
// RESUME after a Go restart can never attach to a recycled stream id.
func (t *tunnel) openPayload(kind byte) []byte {
	payload := make([]byte, 9)
	payload[0] = kind
	binary.BigEndian.PutUint64(payload[1:9], t.app.epoch)
	return payload
}

// Pooled upload read buffers for the XHTTP stream-up pump (xhttp.go):
// one 128 KiB buffer per active upload instead of a fresh 32 KiB
// allocation, and reads large enough to fill a 128 KiB tunnel frame.
var uploadBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, streamUpReadBufSize)
		return &b
	},
}

func getUploadBuf() []byte {
	return *uploadBufPool.Get().(*[]byte)
}

func putUploadBuf(b []byte) {
	if cap(b) != streamUpReadBufSize {
		return
	}
	b = b[:streamUpReadBufSize]
	uploadBufPool.Put(&b)
}

func (t *tunnel) addStream(ws *websocket.Conn, id uint32, transport byte) *stream {
	t.mu.Lock()
	defer t.mu.Unlock()

	select {
	case <-t.done:
		return nil
	default:
	}

	if t.streams[id] != nil {
		return nil
	}

	s := &stream{
		id:        id,
		app:       t.app,
		ws:        ws,
		transport: transport,
		opened:    time.Now(),
		ready:     make(chan struct{}),
		done:      make(chan struct{}),
		notify:    make(chan struct{}, 1),
		upWake:    make(chan struct{}, 1),
		cur:       t,
	}
	s.window.Store(initialWindow)
	s.lastDeliverAt.Store(time.Now().UnixNano())

	t.streams[id] = s
	t.app.smu.Lock()
	t.app.streams[id] = s
	t.app.smu.Unlock()
	return s
}

// closeStream aborts a stream right now; queued data is discarded. Use it for
// local failures (user gone, queue exhausted, write error). Remote closes go
// through remoteClose, which flushes first. First caller wins; a closed
// stream is unregistered and can never be resumed/resurrected.
func (a *application) closeStream(s *stream, notify bool) {
	if s == nil || !s.closedFlag.CompareAndSwap(false, true) {
		return
	}
	cur := s.curTunnel()
	a.unregisterStream(s)
	s.releaseRing()
	s.abortQueue(a)
	s.stop()
	if notify && cur != nil {
		_ = cur.write(frameClose, s.id, nil)
	}
}

func (t *tunnel) closeStream(id uint32, notify bool) {
	if s := t.app.lookupStream(id); s != nil {
		t.app.closeStream(s, notify)
	}
}

// failStream closes a stream honestly after the resume window expires:
// download data already received still drains to the user, then the
// socket closes. Upload pumps see closedFlag and stop.
func (a *application) failStream(s *stream) {
	if !s.closedFlag.CompareAndSwap(false, true) {
		return
	}
	a.unregisterStream(s)
	s.releaseRing()
	s.remoteClosed.Store(true)
	s.markClosing()
	s.wake()
	select {
	case s.upWake <- struct{}{}:
	default:
	}
}

// remoteClose handles a CLOSE from the Node module. It is never echoed
// back, data that arrived before it is still delivered, and the stream
// is never resumed afterwards.
func (t *tunnel) remoteClose(id uint32) {
	s := t.app.lookupStream(id)
	if s == nil {
		t.unknownCloses.Add(1)
		return
	}
	if cur := s.curTunnel(); cur != nil && cur != t {
		t.unknownCloses.Add(1) // stale tunnel: stream already migrated
		return
	}
	if !s.closedFlag.CompareAndSwap(false, true) {
		return
	}
	t.app.unregisterStream(s)
	s.releaseRing()
	t.drainStream(s)
}

// releaseRing frees replay-ring accounting (idempotent).
func (s *stream) releaseRing() {
	s.tmu.Lock()
	if s.upRingBytes > 0 {
		s.app.replayHeld.Add(-s.upRingBytes)
		s.upRingBytes = 0
	}
	s.upRing = nil
	s.upRingHead = 0
	s.downReorder = nil
	s.downReorderBytes = 0
	s.tmu.Unlock()
}

// trimUpRingLocked drops ring chunks fully below ack. Caller holds tmu.
func (s *stream) trimUpRingLocked(ack int64) {
	if ack <= s.upAcked {
		return
	}
	s.upAcked = ack
	for s.upRingHead < len(s.upRing) {
		c := &s.upRing[s.upRingHead]
		end := c.off + int64(len(c.data))
		if end <= ack {
			s.upRingBytes -= int64(len(c.data))
			s.app.replayHeld.Add(-int64(len(c.data)))
			s.upRing[s.upRingHead] = ringChunk{}
			s.upRingHead++
		} else if c.off < ack {
			cut := ack - c.off
			c.data = c.data[cut:]
			c.off = ack
			s.upRingBytes -= cut
			s.app.replayHeld.Add(-cut)
			break
		} else {
			break
		}
	}
	if s.upRingHead > 256 && s.upRingHead*2 > len(s.upRing) {
		s.upRing = append([]ringChunk(nil), s.upRing[s.upRingHead:]...)
		s.upRingHead = 0
	}
	if s.upRingHead == len(s.upRing) {
		s.upRing = nil
		s.upRingHead = 0
	}
}

func (s *stream) trimUpRing(ack int64) {
	s.tmu.Lock()
	s.trimUpRingLocked(ack)
	s.tmu.Unlock()
	select {
	case s.upWake <- struct{}{}:
	default:
	}
}

// sendUpload appends one upload chunk to the replay ring (bounded per
// stream and globally; blocks with backpressure instead of dropping)
// and writes it on the current tunnel. While orphaned/resuming it only
// rings the chunk: replay/flushUnsent delivers it after RESUME, so a
// tunnel death no longer kills the upload. False = stream ending.
func (s *stream) sendUpload(chunk []byte) bool {
	a := s.app
	n := int64(len(chunk))
	lastProgress := time.Now()
	var lastRing int64 = -1
	for {
		if s.closedFlag.Load() {
			return false
		}
		s.tmu.Lock()
		if s.upRingBytes+n <= a.cfg.replayStreamCap &&
			a.replayHeld.Load()+n <= a.cfg.replayGlobalCap {
			data := make([]byte, n)
			copy(data, chunk)
			off := s.upNextOff
			s.upNextOff += n
			s.upRing = append(s.upRing, ringChunk{off: off, data: data})
			s.upRingBytes += n
			a.replayHeld.Add(n)
			cur, resuming := s.cur, s.resuming
			s.tmu.Unlock()

			s.upInflight.Add(n)
			s.upSent.Add(n)
			s.upAt.Store(time.Now().UnixNano())
			if cur == nil || resuming {
				return true
			}
			s.writeRingChunk(cur, off)
			return !s.closedFlag.Load()
		}
		ring := s.upRingBytes
		orphan := s.cur == nil || s.resuming
		s.tmu.Unlock()
		if ring != lastRing {
			lastRing = ring
			lastProgress = time.Now()
		} else if !orphan && time.Since(lastProgress) > a.cfg.upStallTimeout {
			a.upStalls.Add(1)
			a.event("stream %d: replay ring full, no ACK progress for %s, closing it", s.id, a.cfg.upStallTimeout)
			return false
		}
		select {
		case <-s.done:
			return false
		case <-s.upWake:
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// writeRingChunk writes one ring chunk as DATA with its offset.
func (s *stream) writeRingChunk(t *tunnel, off int64) bool {
	s.tmu.Lock()
	var data []byte
	for i := s.upRingHead; i < len(s.upRing); i++ {
		if s.upRing[i].off == off {
			data = s.upRing[i].data
			break
		}
	}
	s.tmu.Unlock()
	if data == nil {
		return true // already acked/trimmed
	}
	payload := make([]byte, 8+len(data))
	binary.BigEndian.PutUint64(payload[:8], uint64(off))
	copy(payload[8:], data)
	young := s.upSent.Load() <= youngBytes
	if err := t.writeP(young, frameData, s.id, payload); err != nil {
		return false // tunnel shutdown orphans the stream; replay resends
	}
	s.tmu.Lock()
	for i := s.upRingHead; i < len(s.upRing); i++ {
		if s.upRing[i].off == off {
			s.upRing[i].sent = true
			break
		}
	}
	s.tmu.Unlock()
	return true
}

// flushUnsent writes ring chunks never yet written (appended while
// orphaned/resuming, after the replay snapshot was taken).
func (s *stream) flushUnsent() {
	s.tmu.Lock()
	cur, resuming := s.cur, s.resuming
	var offs []int64
	for i := s.upRingHead; i < len(s.upRing); i++ {
		if !s.upRing[i].sent {
			offs = append(offs, s.upRing[i].off)
		}
	}
	s.tmu.Unlock()
	if cur == nil || resuming {
		return
	}
	for _, off := range offs {
		if !s.writeRingChunk(cur, off) {
			return
		}
	}
}

// maybeAckDown sends the cumulative download ACK (batched; tail via sweep).
func (s *stream) maybeAckDown(force bool) {
	s.tmu.Lock()
	owed := s.downExpected - s.downAckSent
	if owed <= 0 {
		s.tmu.Unlock()
		return
	}
	if !force && owed < 64*1024 {
		if s.downAckDirtyAt.IsZero() {
			s.downAckDirtyAt = time.Now()
		}
		s.tmu.Unlock()
		return
	}
	cur, expected := s.cur, s.downExpected
	s.tmu.Unlock()
	if cur == nil || cur.ws == nil {
		return
	}
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(expected))
	if err := cur.write(frameAck, s.id, b[:]); err == nil {
		s.tmu.Lock()
		if expected > s.downAckSent {
			s.downAckSent = expected
		}
		s.downAckDirtyAt = time.Time{}
		s.tmu.Unlock()
		s.app.ackFrames.Add(1)
	}
}

// migrateStream attaches an orphaned stream to the best tunnel and
// sends RESUME with our contiguous download offset.
func (a *application) migrateStream(s *stream) bool {
	t := a.pickTunnel()
	if t == nil {
		return false
	}
	s.tmu.Lock()
	if s.closedFlag.Load() || s.remoteClosed.Load() {
		s.tmu.Unlock()
		return false
	}
	if prev := s.cur; prev != nil && prev != t {
		prev.mu.Lock()
		if prev.streams[s.id] == s {
			delete(prev.streams, s.id)
		}
		prev.mu.Unlock()
	}
	s.resumeGen++
	gen := s.resumeGen
	s.resuming = true
	s.resumeSentAt = time.Now()
	s.cur = t
	// Credit reset: WINDOW frames may have died with the old tunnel.
	// Node resets its credit on RESUME receipt; replay is exempt.
	s.window.Store(initialWindow)
	s.creditPending.Store(0)
	downExpected := s.downExpected
	s.tmu.Unlock()

	payload := make([]byte, 22)
	binary.BigEndian.PutUint64(payload[0:8], a.epoch)
	binary.BigEndian.PutUint64(payload[8:16], uint64(downExpected))
	binary.BigEndian.PutUint32(payload[16:20], gen)
	payload[20] = 0
	payload[21] = s.transport
	if err := t.write(frameResume, s.id, payload); err != nil {
		s.tmu.Lock()
		if s.cur == t {
			s.cur = nil
		}
		s.resuming = false
		s.tmu.Unlock()
		return false
	}
	return true
}

// handleResumeAck completes migration: trim upload ring to Node's
// contiguous offset, replay the rest, reset upload credit accounting.
func (a *application) handleResumeAck(t *tunnel, id uint32, payload []byte) {
	epoch := binary.BigEndian.Uint64(payload[0:8])
	recvContig := int64(binary.BigEndian.Uint64(payload[8:16]))
	gen := binary.BigEndian.Uint32(payload[16:20])
	flags := payload[20]
	s := a.lookupStream(id)
	if s == nil || epoch != a.epoch || flags&resumeFlagAck == 0 {
		a.resumeFailures.Add(1)
		_ = t.write(frameClose, id, nil)
		return
	}
	s.tmu.Lock()
	if s.closedFlag.Load() || s.remoteClosed.Load() || gen != s.resumeGen {
		s.tmu.Unlock()
		_ = t.write(frameClose, id, nil)
		return
	}
	s.cur = t
	s.resuming = false
	s.orphanSince = time.Time{}
	s.trimUpRingLocked(recvContig)
	var replay []ringChunk
	for i := s.upRingHead; i < len(s.upRing); i++ {
		replay = append(replay, s.upRing[i])
	}
	s.tmu.Unlock()

	t.mu.Lock()
	t.streams[id] = s
	t.mu.Unlock()

	s.upInflight.Store(0) // credit reset; replay exempt, ring-bounded
	var replayed int64
	for _, c := range replay {
		if s.writeRingChunk(t, c.off) {
			replayed += int64(len(c.data))
		}
	}
	a.resumes.Add(1)
	a.replayBytes.Add(uint64(replayed))
	s.flushUnsent()
	if flags&resumeFlagReady != 0 {
		s.readyOnce.Do(func() {
			close(s.ready)
			a.readyHist.observe(time.Since(s.opened))
		})
	}
	s.wake()
	select {
	case s.upWake <- struct{}{}:
	default:
	}
}

// resumeLoop migrates orphans, expires the resume window, flushes tail
// ACKs and runs the download stall guard.
func (a *application) resumeLoop() {
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for now := range tick.C {
		a.smu.Lock()
		list := make([]*stream, 0, len(a.streams))
		for _, s := range a.streams {
			list = append(list, s)
		}
		a.smu.Unlock()

		for _, s := range list {
			if s.closedFlag.Load() || s.remoteClosed.Load() {
				continue
			}
			s.tmu.Lock()
			orphan := s.cur == nil
			resuming := s.resuming
			orphanSince := s.orphanSince
			resumeSentAt := s.resumeSentAt
			ackDirty := s.downAckDirtyAt
			s.tmu.Unlock()

			if orphan || resuming {
				if !orphanSince.IsZero() && now.Sub(orphanSince) > a.cfg.resumeWindow {
					a.resumeFailures.Add(1)
					a.event("stream %d: no resume within %s, closing honestly", s.id, a.cfg.resumeWindow)
					a.failStream(s)
					continue
				}
				if orphan {
					a.migrateStream(s)
				} else if now.Sub(resumeSentAt) > 5*time.Second {
					// RESUME unanswered: retry on the best tunnel.
					s.tmu.Lock()
					s.cur = nil
					s.resuming = false
					s.tmu.Unlock()
					a.migrateStream(s)
				}
			}
			if !ackDirty.IsZero() && now.Sub(ackDirty) >= 50*time.Millisecond {
				s.maybeAckDown(true)
			}
			// Stall guard: queued download, zero delivery progress.
			ram, disk := s.queuedBytes()
			if ram+disk >= a.cfg.stallBacklog &&
				now.UnixNano()-s.lastDeliverAt.Load() > a.cfg.stallTimeout.Nanoseconds() &&
				s.queueSince.Load() != 0 &&
				now.UnixNano()-s.queueSince.Load() > a.cfg.stallTimeout.Nanoseconds() {
				a.stallCuts.Add(1)
				a.event("stream %d: stall guard cut (user not reading, %d KB queued)", s.id, (ram+disk)>>10)
				a.closeStream(s, true)
			}
		}
	}
}

// enqueue never blocks on the user: a slow user must not stall the shared
// tunnel reader. v8: payload is offset u64 + bytes; duplicates are
// dropped, out-of-order chunks held in a bounded reorder buffer, only
// contiguous bytes reach the download queue.
func (t *tunnel) enqueue(id uint32, payload []byte) {
	if len(payload) <= 8 {
		return
	}
	off := int64(binary.BigEndian.Uint64(payload[:8]))
	data := payload[8:]

	s := t.app.lookupStream(id)
	if s == nil || s.curTunnel() != t {
		return // unknown or stale tunnel (already migrated): replay covers it
	}

	var deliver [][]byte
	s.tmu.Lock()
	end := off + int64(len(data))
	switch {
	case end <= s.downExpected:
		t.app.dedupBytes.Add(uint64(len(data)))
	case off > s.downExpected:
		if s.downReorder == nil {
			s.downReorder = make(map[int64][]byte)
		}
		if _, dup := s.downReorder[off]; dup {
			t.app.dedupBytes.Add(uint64(len(data)))
		} else if s.downReorderBytes+int64(len(data)) > t.app.cfg.replayStreamCap {
			s.tmu.Unlock()
			t.app.resumeFailures.Add(1)
			t.app.event("stream %d: reorder gap too large, closing honestly", id)
			t.app.closeStream(s, true)
			return
		} else {
			cp := make([]byte, len(data))
			copy(cp, data)
			s.downReorder[off] = cp
			s.downReorderBytes += int64(len(data))
		}
	default:
		curOff, cur := off, data
		for {
			if curOff < s.downExpected {
				cut := s.downExpected - curOff
				t.app.dedupBytes.Add(uint64(cut))
				cur = cur[cut:]
				curOff = s.downExpected
			}
			if len(cur) > 0 {
				deliver = append(deliver, cur)
				s.downExpected += int64(len(cur))
			}
			next, ok := s.downReorder[s.downExpected]
			if !ok {
				break
			}
			delete(s.downReorder, s.downExpected)
			s.downReorderBytes -= int64(len(next))
			curOff = s.downExpected
			cur = next
		}
	}
	s.tmu.Unlock()

	for _, chunk := range deliver {
		queued, overflow := s.push(t.app, chunk)
		if overflow {
			ram, disk := s.queuedBytes()
			t.app.overflowCloses.Add(1)
			t.app.event(
				"stream %d closed: RAM and disk queues are full (stream holds %d MB RAM, %d MB disk; disk used %d MB of %d MB)",
				id, ram>>20, disk>>20,
				t.app.spillUsed()>>20, t.app.cfg.spillMax>>20,
			)
			t.app.closeStream(s, true)
			return
		}
		if !queued {
			continue
		}
		s.recvTotal.Add(int64(len(chunk)))
		s.recvAt.Store(time.Now().UnixNano())
		s.queueSince.CompareAndSwap(0, time.Now().UnixNano())
		s.wake()
	}
	if len(deliver) > 0 {
		s.maybeAckDown(false)
	}
	// Credit is returned on delivery to the user only (userWriter /
	// downloadLoop), for every stream.
}

func (a *application) spillUsed() int64 {
	if a.spill == nil {
		return 0
	}
	return a.spill.used.Load()
}

// addCredit records bytes delivered to the user that can be granted
// back to the Node module. Grants are sent by the current tunnel's
// creditLoop in coalesced WINDOW frames; while orphaned the pending
// credit is reset by the resume exchange instead.
func (s *stream) addCredit(n int) {
	t := s.curTunnel()
	if t == nil || !t.flow || n <= 0 {
		if n > 0 {
			s.creditPending.Add(int64(n))
		}
		return
	}

	after := s.creditPending.Add(int64(n))

	// Grant immediately only while the stream is young (startup latency)
	// or a full adaptive batch is pending; otherwise the creditLoop
	// tail flush grants within 25 ms. r15: the threshold is the batch
	// itself - before, a fixed 64 KiB trigger made any larger batch
	// unreachable, and the 5 ms tail flush granted whatever was pending
	// anyway (~200 WINDOW/s/stream at high priority).
	batch := t.creditBatch.Load()
	if batch < creditThreshold {
		batch = creditThreshold
	}

	if s.recvTotal.Load() < 256*1024 || after >= batch {
		if s.creditQueued.CompareAndSwap(false, true) {
			t.cmu.Lock()
			t.cready = append(t.cready, s)
			t.cmu.Unlock()

			select {
			case t.cwake <- struct{}{}:
			default:
			}
		}
	}
}

// sampleRate updates the smoothed tunnel throughput (at most every 200 ms).
func (t *tunnel) sampleRate(now time.Time) {
	if t.rateAt.IsZero() {
		t.rateAt, t.rateBytes = now, t.rxBytes.Load()
		return
	}

	dt := now.Sub(t.rateAt)
	if dt < 200*time.Millisecond {
		return
	}

	cur := t.rxBytes.Load()
	if cur == t.rateBytes {
		// Idle: keep the last measured rate. Decaying it put credit batches
		// and windows at their floors exactly when a page load started.
		t.rateAt = now
		return
	}
	inst := float64(cur-t.rateBytes) / dt.Seconds()

	t.rate = 0.7*t.rate + 0.3*inst
	t.rateAt, t.rateBytes = now, cur
	t.creditBatch.Store(creditBatchFor(t.rate))
}

// creditBatchFor is the adaptive credit grant batch: about 40 ms of what
// the tunnel currently carries, clamped to [64 KiB, 512 KiB]. The window
// is at least 256 KiB and autotunes to ~1.5 RTT of rate, so a 40 ms
// batch (under half an RTT at 90 ms) cannot stall a download, and at
// high rate it cuts WINDOW frames ~2x versus the old 25 ms/256 KiB cap.
func creditBatchFor(rate float64) int64 {
	if rate <= 0 {
		return creditThreshold
	}

	v := int64(rate * 0.040)

	if v < creditThreshold {
		return creditThreshold
	}

	if v > 512*1024 {
		return 512 * 1024
	}

	return v
}

// uploadChunkFor is the adaptive per-frame upload chunk for a tunnel:
// small chunks interleave better and requeue faster under loss; large
// chunks amortize framing when the path is clean and fast.
func uploadChunkFor(retransPerMin float64, rttMin time.Duration) int64 {
	return uploadChunkForPath(retransPerMin, rttMin, 0, 0)
}

// uploadChunkForPath (r15): up to 128 KiB only when every signal says the
// path can absorb it - near-zero retransmits, smoothed RTT close to the
// propagation floor (no standing queue for a big frame to add to), and
// an ack rate high enough that 128 KiB serializes in ~40 ms or less.
// Anything else keeps the r14 sizes. uploadChunk() additionally caps
// this at mixedUploadChunk while interactive/young streams share the
// tunnel, so a bulk frame never queues ahead of them at 128 KiB.
func uploadChunkForPath(retransPerMin float64, rttMin, rttSmooth time.Duration, ackRate float64) int64 {
	switch {
	case retransPerMin >= 50:
		return 8 * 1024
	case retransPerMin >= 10:
		return 16 * 1024
	case retransPerMin >= 2:
		return mixedUploadChunk
	}

	// Queueing present (or RTT not yet measured): stay at the r14 cap.
	if rttMin <= 0 || rttSmooth <= 0 ||
		rttSmooth > rttMin+30*time.Millisecond && rttSmooth > rttMin*7/5 {
		return mixedUploadChunk
	}

	switch {
	case ackRate >= 3*1024*1024:
		return maxUploadChunk // 128 KiB, <= ~43 ms of ack rate
	case ackRate >= 1536*1024:
		return 64 * 1024
	default:
		return mixedUploadChunk
	}
}

// windowFor is how many bytes one stream may have in flight on a tunnel: what
// the tunnel carries during 1.25 propagation round trips plus 100 ms,
// shared by the bulk streams on it.
func windowFor(rate float64, rttMin time.Duration, bulk int) int64 {
	if bulk < 1 {
		bulk = 1
	}

	base := rttMin
	if base <= 0 {
		base = 200 * time.Millisecond // not measured yet
	}

	// A ping that queued behind bulk data looks like a long round trip;
	// trusting it would grow the windows, which queues more data, which
	// lengthens the ping... Never assume more than 800 ms of propagation.
	if base > 800*time.Millisecond {
		base = 800 * time.Millisecond
	}

	// 1.5 x the propagation RTT + 10 ms (r15; was 1.25x + 20 ms, nearly
	// the same at 90 ms): credit takes longer than the bare RTT to cycle
	// (batching, serialization, Node event loop), so with exactly one
	// RTT the measured rate stays below window/RTT and the window never
	// grows. Callers pass propRTT, so the 1.5x is headroom over
	// propagation, not a multiplier on queueing delay.
	limit := int64(rate*(1.5*base.Seconds()+0.01)) / int64(bulk)

	if limit < minWindow {
		limit = minWindow
	}

	if limit > maxWindow {
		limit = maxWindow
	}

	return limit
}

// windowLimit is the download window for one stream right now.
func (t *tunnel) windowLimit(now time.Time) int64 {
	t.mu.Lock()
	bulk := 0
	cutoff := now.Add(-time.Second).UnixNano()
	for _, s := range t.streams {
		if s.recvTotal.Load() > bulkBytes && s.recvAt.Load() > cutoff {
			bulk++
		}
	}
	t.mu.Unlock()

	return windowFor(t.rate, t.propRTT(), bulk)
}

// isBulk: a stream that is downloading a lot right now.
func (s *stream) isBulk(now time.Time) bool {
	return s.recvTotal.Load() > bulkBytes &&
		s.recvAt.Load() > now.Add(-time.Second).UnixNano()
}

// hasYoung: some stream on this tunnel is still loading (a new connection
// waiting for its first bytes).
func (t *tunnel) hasYoung(now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()

	for _, s := range t.streams {
		if now.Sub(s.opened) < youngAge &&
			s.recvTotal.Load() < youngBytes &&
			!s.remoteClosed.Load() {
			return true
		}
	}

	return false
}

// deferBulk holds back the credit of a bulk stream while a young stream is
// loading, so the pipe in front of the young stream's response drains. It never
// holds for more than maxDefer, and not again for deferGrace after that.
func (t *tunnel) deferBulk(s *stream, now time.Time) bool {
	t.cmu.Lock()
	defer t.cmu.Unlock()

	if now.Before(t.noDeferTill) {
		return false
	}

	hold := t.app.cfg.interactiveHold
	if hold <= 0 {
		return false
	}

	if t.deferSince.IsZero() {
		t.deferSince = now
	}

	if now.Sub(t.deferSince) >= hold {
		return false
	}

	t.deferred = append(t.deferred, s)
	t.app.creditDeferrals.Add(1)

	return true
}

// releaseDeferred gives the held credit back once nothing is loading any more
// or the maximum hold time is over.
func (t *tunnel) releaseDeferred(now time.Time) {
	t.cmu.Lock()
	waiting := len(t.deferred) > 0
	since := t.deferSince
	t.cmu.Unlock()

	if !waiting {
		return
	}

	timedOut := now.Sub(since) >= t.app.cfg.interactiveHold

	if !timedOut && t.hasYoung(now) {
		return
	}

	t.cmu.Lock()
	t.cready = append(t.cready, t.deferred...)
	t.deferred = nil
	t.deferSince = time.Time{}

	if timedOut {
		t.noDeferTill = now.Add(deferGrace)
	}
	t.cmu.Unlock()

	select {
	case t.cwake <- struct{}{}:
	default:
	}
}

func (t *tunnel) creditLoop() {
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()

	for {
		select {
		case <-t.done:
			return
		case <-t.cwake:
		case <-tick.C:
			t.releaseDeferred(time.Now())
			// Tail flush: a stream whose pending credit never reaches
			// the batch (download paused with a small fragment left)
			// must still be granted, or the peer sits on the last bytes
			// forever while its credit is zero. r15 pacing: established
			// streams flush at most every 25 ms (or at a full batch),
			// capping WINDOW frames at ~40/s/stream; young streams and
			// full batches still grant immediately via addCredit.
			now := time.Now()
			batch := t.creditBatch.Load()
			if batch < creditThreshold {
				batch = creditThreshold
			}
			t.mu.Lock()
			for _, s := range t.streams {
				pending := s.creditPending.Load()
				if pending <= 0 || s.remoteClosed.Load() {
					continue
				}
				if pending < batch && s.recvTotal.Load() >= 256*1024 &&
					now.UnixNano()-s.lastGrantAt.Load() < int64(25*time.Millisecond) {
					continue
				}
				if s.creditQueued.CompareAndSwap(false, true) {
					t.cmu.Lock()
					t.cready = append(t.cready, s)
					t.cmu.Unlock()
				}
			}
			t.mu.Unlock()
		}

		t.cmu.Lock()
		ready := t.cready
		t.cready = nil
		t.cmu.Unlock()

		now := time.Now()
		t.sampleRate(now)
		limit := t.windowLimit(now)
		young := t.hasYoung(now)

		// Grants are collected and written under one prioLock hold
		// (writeMany); payloads live in this slice until written.
		grants := make([]frameSpec, 0, len(ready))
		grantPayloads := make([][4]byte, 0, len(ready))

		for _, s := range ready {
			s.creditQueued.Store(false)

			if s.remoteClosed.Load() {
				continue
			}

			// Interactive traffic first: a reel video waits a moment while a
			// comment GIF is loading on the same tunnel.
			if young && s.isBulk(now) && t.deferBulk(s, now) {
				continue
			}

			n := s.creditPending.Swap(0)
			if n <= 0 {
				continue
			}

			grant := n

			// The window follows the tunnel: it grows for a sustained download
			// on a fast tunnel and shrinks (credit is withheld) when the tunnel
			// is the bottleneck, so small requests do not queue behind it.
			// r15: growth is 2x the delivered batch (capped at the limit),
			// so a stream reaches its autotuned window in about half the
			// round trips; the cap means it can never overshoot the limit.
			if w := s.window.Load(); w < limit {
				extra := min64(2*n, limit-w)
				s.window.Store(w + extra)
				grant += extra
			} else if w > limit {
				cut := min64(n, w-limit)
				s.window.Store(w - cut)
				grant -= cut
			}

			if grant <= 0 {
				continue
			}

			grantPayloads = append(grantPayloads, [4]byte{})
			b := &grantPayloads[len(grantPayloads)-1]
			binary.BigEndian.PutUint32(b[:], uint32(grant))
			grants = append(grants, frameSpec{kind: frameWindow, id: s.id, payload: b[:]})
			s.lastGrantAt.Store(now.UnixNano())
		}

		if len(grants) > 0 {
			if err := t.writeMany(true, grants); err != nil {
				return
			}
			t.app.windowFramesOut.Add(uint64(len(grants)))
		}
	}
}

func writeBatch(ws *websocket.Conn, batch [][]byte, timeout time.Duration) error {
	if err := ws.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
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
	a := t.app

	defer s.abortQueue(a) // frees RAM and disk however this ends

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
				time.Now().Add(controlWriteTimeout),
			)
			if err != nil {
				t.app.closeStream(s, true)
				s.stop()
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
				var err error

				batch, closing, alive, err = s.take(a, batch)

				if err != nil {
					log.Printf("stream %d: disk queue error: %v", s.id, err)
					a.closeStream(s, true)
					s.stop()
					return
				}

				if !alive {
					return
				}

				if len(batch) > 0 {
					size := 0
					for _, p := range batch {
						size += len(p)
					}

					if err := writeBatch(s.ws, batch, a.cfg.userWriteTimeout); err != nil {
						a.closeStream(s, true)
						s.stop()
						return
					}
					s.lastDeliverAt.Store(time.Now().UnixNano())
					s.deliveredTotal.Add(int64(size))
					if ram, disk := s.queuedBytes(); ram+disk == 0 {
						s.queueSince.Store(0)
					}

					if !s.remoteClosed.Load() {
						s.addCredit(size)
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

// rttStats summarises the last ping round trips of this tunnel.
func (t *tunnel) rttStats() (p50, p95, max, jitter time.Duration, n int) {
	t.rmu.Lock()
	count := t.rttsN
	size := len(t.rtts)

	if count > size {
		count = size
	}

	ordered := make([]int64, 0, count)

	start := 0
	if t.rttsN > size {
		start = t.rttsN % size
	}

	for i := 0; i < count; i++ {
		ordered = append(ordered, t.rtts[(start+i)%size])
	}
	t.rmu.Unlock()

	if count == 0 {
		return
	}

	var diffs int64
	for i := 1; i < count; i++ {
		d := ordered[i] - ordered[i-1]
		if d < 0 {
			d = -d
		}
		diffs += d
	}

	if count > 1 {
		jitter = time.Duration(diffs / int64(count-1))
	}

	sorted := append([]int64(nil), ordered...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })

	p50 = time.Duration(sorted[count/2])
	p95i := int(float64(count) * 0.95)
	if p95i >= count {
		p95i = count - 1
	}
	p95 = time.Duration(sorted[p95i])
	max = time.Duration(sorted[count-1])

	return p50, p95, max, jitter, count
}

// sampleTCP reads the kernel's statistics of the tunnel socket: retransmits
// show packet loss on the path, cwnd and rtt how the kernel sees it.
func (t *tunnel) sampleTCP(now time.Time) {
	st, ok := readTCPInfo(t.ws.UnderlyingConn())
	if !ok {
		return
	}

	t.tmu.Lock()
	defer t.tmu.Unlock()

	if !t.tcpPrevAt.IsZero() && st.TotalRetrans >= t.tcpPrevRetrans {
		if minutes := now.Sub(t.tcpPrevAt).Minutes(); minutes > 0 {
			inst := float64(st.TotalRetrans-t.tcpPrevRetrans) / minutes
			t.retransPerMin = 0.8*t.retransPerMin + 0.2*inst // 5 s samples: 0.5 decayed to ~0 between events
		}
	}

	t.tcp = st
	t.tcpN++
	t.tcpPrevRetrans = st.TotalRetrans
	t.tcpPrevAt = now

	t.retransRateMilli.Store(int64(t.retransPerMin * 1000))
	// ackRate is written by sampleAck in this same monitor goroutine.
	t.upChunk.Store(uploadChunkForPath(
		t.retransPerMin,
		time.Duration(t.rttMinNs.Load()),
		time.Duration(t.rttNs.Load()),
		t.ackRate,
	))
}

// uploadChunk is the current adaptive upload chunk size for this tunnel.
// r15: the path-sized chunk (up to 128 KiB) is capped back to 32 KiB
// while the tunnel carries many streams or a young/interactive one, so
// bulk frames only grow when nothing small is queueing behind them.
func (t *tunnel) uploadChunk() int64 {
	v := t.upChunk.Load()
	if v <= 0 {
		v = mixedUploadChunk
	}
	if v <= mixedUploadChunk {
		return v
	}

	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()

	if len(t.streams) > 3 {
		return mixedUploadChunk
	}
	for _, s := range t.streams {
		if now.Sub(s.opened) < youngAge && s.recvTotal.Load() < youngBytes &&
			!s.remoteClosed.Load() {
			return mixedUploadChunk
		}
	}
	return v
}

// pathDoctor marks a tunnel draining (no new streams; closed once empty)
// when its p50 ping RTT is far outside the fleet norm, so the Worker
// reconnects it onto a possibly better path. It NEVER kills a tunnel with
// live streams: the r11 version executed tunnels carrying uploads based on
// fabricated ~1 ms RTTs (see revision note). PATH_DOCTOR=0 disables it.
func (a *application) pathDoctor(now time.Time) {
	if os.Getenv("PATH_DOCTOR") == "0" {
		return
	}
	a.mu.RLock()
	list := make([]*tunnel, 0, maxTunnelSlots)
	for _, t := range a.tunnels {
		if t != nil {
			list = append(list, t)
		}
	}
	a.mu.RUnlock()

	// Close drained tunnels that have emptied.
	for _, t := range list {
		if t.draining.Load() && t.load() == 0 {
			a.event("Tunnel %d: drained, reconnecting to try another path", t.slot)
			t.shutdown()
		}
	}

	if len(list) < 4 || now.Sub(a.lastRecycle) < 10*time.Minute {
		return
	}

	var best time.Duration
	var bestFeel int64
	for _, t := range list {
		p50, _, _, _, n := t.rttStats()
		if n >= 8 && now.Sub(t.since) >= 5*time.Minute && (best == 0 || p50 < best) {
			best = p50
		}
		feel := loadFeelMs(time.Duration(t.rttNs.Load()), time.Duration(t.rttMinNs.Load()), t.queueBytes(), t.rate)
		if bestFeel == 0 || feel < bestFeel {
			bestFeel = feel
		}
	}
	if best < 15*time.Millisecond {
		return // no trustworthy baseline
	}

	// r15 thresholds kept, plus r15-final load-feel: the candidate must
	// also feel far worse than the best tunnel (queue wait + RTT
	// inflation), not merely ping slower.
	var worst *tunnel
	var worstP50 time.Duration
	var worstFeel int64
	for _, t := range list {
		p50, _, _, _, n := t.rttStats()
		feel := loadFeelMs(time.Duration(t.rttNs.Load()), time.Duration(t.rttMinNs.Load()), t.queueBytes(), t.rate)
		if n >= 8 && !t.draining.Load() &&
			now.Sub(t.since) >= 5*time.Minute &&
			doctorShouldDrain(p50.Milliseconds(), best.Milliseconds(), feel, bestFeel, false) &&
			p50 > worstP50 {
			worst, worstP50, worstFeel = t, p50, feel
		}
	}
	if worst == nil {
		return
	}
	// r14: p50 inflates under bulk load (Node event loop + queueing);
	// draining a tunnel mid-upload is a false positive. Only drain a
	// tunnel that is slow while NOT carrying recent bulk upload.
	{
		cutoff := now.Add(-10 * time.Second).UnixNano()
		worst.mu.Lock()
		busy := false
		for _, st := range worst.streams {
			// r14 upload guard, extended (r15) to bulk download: both
			// inflate p50 by queueing, neither proves a bad path.
			if st.upSent.Load() > 256*1024 && st.upAt.Load() > cutoff ||
				st.recvTotal.Load() > bulkBytes && st.recvAt.Load() > cutoff {
				busy = true
				break
			}
		}
		worst.mu.Unlock()
		if busy {
			return // bulk guard: never drain for queueing bulk itself caused
		}
	}

	a.lastRecycle = now
	a.pathRecycles.Add(1)
	worst.draining.Store(true)
	a.event(
		"Tunnel %d: p50 round trip %s vs best %s, load-feel %dms vs best %dms: draining it (no new streams, closes when empty)",
		worst.slot, worstP50.Round(time.Millisecond), best.Round(time.Millisecond), worstFeel, bestFeel,
	)
}

func (a *application) runPathDoctor() {
	for range time.Tick(10 * time.Second) {
		a.pathDoctor(time.Now())
	}
}

// sampleAck measures how fast the Worker takes our upload data (from its
// credit frames) and derives the per-stream upload window.
func (t *tunnel) sampleAck(now time.Time) {
	if t.ackAt.IsZero() {
		t.ackAt, t.ackPrev = now, t.ackBytes.Load()
		t.upLimit.Store(upInitialWindow)
		return
	}

	dt := now.Sub(t.ackAt)
	if dt < 200*time.Millisecond {
		return
	}

	cur := t.ackBytes.Load()
	t.ackRate = 0.7*t.ackRate + 0.3*float64(cur-t.ackPrev)/dt.Seconds()
	t.ackAt, t.ackPrev = now, cur

	bulk := 0
	cutoff := now.Add(-time.Second).UnixNano()

	t.mu.Lock()
	for _, s := range t.streams {
		if s.upSent.Load() > 256*1024 && s.upAt.Load() > cutoff {
			bulk++
		}
	}
	t.mu.Unlock()

	// r15: size directly from ack rate x 1.5 propagation RTT (was
	// windowFor on queue-inflated smoothed RTT plus a floor workaround).
	// If the window itself is the cap, ackRate = window/RTT and this
	// grows the limit 1.5x per sample until the path is the cap.
	// Refresh the adaptive chunk here too (200 ms cadence, same monitor
	// goroutine as sampleTCP): waiting for the 5 s TCP sample would keep
	// a fresh bulk upload at 32 KiB for seconds after the path proves
	// clean and fast.
	t.upChunk.Store(uploadChunkForPath(
		t.retransPerMin,
		time.Duration(t.rttMinNs.Load()),
		time.Duration(t.rttNs.Load()),
		t.ackRate,
	))

	if bulk == 0 || t.ackRate <= 0 {
		// Idle/app-limited: decay the gate toward the starting window
		// instead of collapsing to the floor or keeping a stale peak.
		if cur := t.upLimit.Load(); cur != upInitialWindow {
			next := cur * 3 / 4
			if cur < upInitialWindow || next < upInitialWindow {
				next = upInitialWindow
			}
			t.upLimit.Store(next)
		}
		return
	}
	prop := t.propRTT()
	if prop <= 0 {
		prop = 200 * time.Millisecond
	}
	if prop > 800*time.Millisecond {
		prop = 800 * time.Millisecond
	}
	lim := int64(t.ackRate*(1.5*prop.Seconds()+0.01)) / int64(bulk)
	if lim < upMinWindow {
		lim = upMinWindow
	}
	t.upLimit.Store(min64(lim, upMaxWindow))
}

// sampleFrameRate updates frames/s in/out (health), sampled with TCP stats.
func (t *tunnel) sampleFrameRate(now time.Time) {
	in, out := t.framesIn.Load(), t.framesOut.Load()
	if !t.fpsPrevAt.IsZero() {
		if dt := now.Sub(t.fpsPrevAt).Seconds(); dt > 0 {
			t.framesInPerSecMilli.Store(int64(float64(in-t.fpsPrevIn) / dt * 1000))
			t.framesOutPerSecMilli.Store(int64(float64(out-t.fpsPrevOut) / dt * 1000))
		}
	}
	t.fpsPrevIn, t.fpsPrevOut, t.fpsPrevAt = in, out, now
}

// tuneConnBuffers applies explicit TCP socket settings via *net.TCPConn,
// on top of tuneTCP's setsockopt tuning (NoDelay/BBR/lowat). Note:
// SetReadBuffer/SetWriteBuffer pin SO_RCVBUF/SO_SNDBUF and disable
// kernel autotuning for that socket, so sizes are set generously for
// the ~90 ms path (1 MiB tunnel ~ 93 Mbit/s of BDP headroom).
func tuneConnBuffers(c net.Conn, readBuf, writeBuf int) {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return
	}
	_ = tc.SetNoDelay(true)
	_ = tc.SetKeepAlive(true)
	_ = tc.SetKeepAlivePeriod(30 * time.Second)
	if readBuf > 0 {
		_ = tc.SetReadBuffer(readBuf)
	}
	if writeBuf > 0 {
		_ = tc.SetWriteBuffer(writeBuf)
	}
}

// monitor pings the Worker, keeps the socket warm, measures the tunnel and
// closes it when it has been silent for too long.
func (t *tunnel) monitor() {
	ticker := time.NewTicker(monitorEvery)
	defer ticker.Stop()

	// Keeps every tunnel socket out of idle. The kernel collapses cwnd to 10
	// packets after ~200 ms of silence when slow_start_after_idle is on, and a
	// phone never notices: the next page load just restarts from 14 KB in
	// flight and arrives in visible steps. Only fires when nothing else went
	// out, so a busy tunnel is untouched.
	warm := time.NewTicker(warmEvery)
	defer warm.Stop()

	lastPing, lastTCP := time.Now(), time.Now()

	// First ping right away, while the tunnel is still idle: this gives the
	// propagation round trip. Every ping carries its send time (v7) and the
	// pong echoes it, so a pong can never be attributed to the wrong ping.
	if err := t.sendPing(); err != nil {
		return
	}

	for {
		select {
		case <-t.done:
			return

		case <-warm.C:
			if time.Since(time.Unix(0, t.lastTx.Load())) >= warmEvery {
				if err := t.sendPing(); err != nil {
					return
				}
			}

		case now := <-ticker.C:
			t.sampleAck(now)
			t.releaseDeferred(now)

			if now.Sub(lastTCP) >= 5*time.Second {
				lastTCP = now
				t.sampleTCP(now)
				t.sampleFrameRate(now)
			}

			if now.Sub(lastPing) >= t.app.cfg.appPingEvery {
				lastPing = now
				if err := t.sendPing(); err != nil {
					return
				}
			}

			idle := now.Sub(time.Unix(0, t.lastRx.Load()))
			if idle > t.app.cfg.deadAfter {
				t.app.deadTunnels.Add(1)
				t.app.event(
					"Tunnel %d: nothing received for %s, closing it",
					t.slot, idle.Round(time.Second),
				)
				t.shutdown()
				return
			}
		}
	}
}

// waitUpload blocks while this stream already has as much upload data in
// flight as the tunnel should carry for it. Not reading from the phone in the
// meantime slows it down with ordinary TCP backpressure.
func (s *stream) waitUpload() bool {
	lastProgress := time.Now()
	lastInflight := s.upInflight.Load()
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()

	for {
		if s.closedFlag.Load() {
			return false
		}
		t := s.curTunnel()
		if t != nil && (!t.upFlow || s.upInflight.Load() < t.upLimit.Load()) {
			return true
		}
		// Orphaned/resuming: wait for migration; the stall clock is
		// paused (resumeLoop enforces the resume window instead).
		select {
		case <-s.upWake:
		case <-s.done:
			return false
		case <-tick.C:
		}
		if t == nil {
			lastProgress = time.Now()
			lastInflight = s.upInflight.Load()
			continue
		}
		if cur := s.upInflight.Load(); cur < lastInflight {
			lastInflight = cur
			lastProgress = time.Now()
		} else if time.Since(lastProgress) > s.app.cfg.upStallTimeout {
			s.app.upStalls.Add(1)
			s.app.event(
				"stream %d on tunnel %d: no upload credit progress for %s, closing it",
				s.id, t.slot, s.app.cfg.upStallTimeout,
			)
			return false
		}
	}
}

// sendPing sends a timestamped application ping. pingSent keeps the oldest
// unanswered send time for suspect() detection; the RTT sample itself comes
// from the echoed timestamp, never from pingSent.
func (t *tunnel) sendPing() error {
	now := time.Now().UnixNano()
	t.pingSent.CompareAndSwap(0, now)
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(now))
	return t.write(framePing, 0, b[:])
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
				time.Now().Add(controlWriteTimeout),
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

	t.lastRx.Store(time.Now().UnixNano())

	go t.pinger()
	go t.creditLoop()
	go t.monitor()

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
		t.rxBytes.Add(int64(len(data)))
		t.lastRx.Store(time.Now().UnixNano())

		switch kind {
		case frameData:
			t.enqueue(id, payload)

		case frameFlags:
			s := t.app.lookupStream(id)

			if s != nil && s.curTunnel() == t && payload[0]&flagBackpressure != 0 && !s.bp.Swap(true) {
				t.app.bpStreams.Add(1)
			}

		case frameAck:
			if s := t.app.lookupStream(id); s != nil && s.curTunnel() == t {
				s.trimUpRing(int64(binary.BigEndian.Uint64(payload)))
			}

		case frameResume:
			t.app.handleResumeAck(t, id, payload)

		case frameReady:
			s := t.app.lookupStream(id)

			if s != nil && s.curTunnel() == t {
				s.readyOnce.Do(func() {
					close(s.ready)
					t.app.readyHist.observe(time.Since(s.opened))
				})
			}

		case frameClose:
			// Never echo a remote CLOSE.
			t.remoteClose(id)

		case framePing:
			// Echo the timestamp payload so the peer measures its own ping.
			if err := t.write(framePong, 0, payload); err != nil {
				return err
			}

		case framePong:
			t.pingSent.Store(0)
			if len(payload) == 8 {
				nowNs := time.Now().UnixNano()
				rtt := nowNs - int64(binary.BigEndian.Uint64(payload))
				if rtt < 0 || rtt > int64(30*time.Second) {
					continue
				}

				if old := t.rttNs.Load(); old == 0 {
					t.rttNs.Store(rtt)
				} else {
					t.rttNs.Store((old*7 + rtt) / 8)
				}

				// Propagation estimate: the lowest recent value (a ping that
				// queued behind bulk data is slower, never faster).
				if m := t.rttMinNs.Load(); m == 0 || rtt < m {
					t.rttMinNs.Store(rtt)
					t.rttMinAt.Store(nowNs)
				} else if nowNs-t.rttMinAt.Load() > int64(2*time.Minute) {
					// Age the min toward recent samples instead of snapping
					// to whatever sample arrives after the expiry.
					t.rttMinNs.Store(m + (rtt-m)/8)
					t.rttMinAt.Store(nowNs)
				}

				t.rmu.Lock()
				t.rtts[t.rttsN%len(t.rtts)] = rtt
				t.rttsN++
				t.rmu.Unlock()
			}

		case frameWindow:
			// Upload credit: the Node module has taken n bytes.
			s := t.app.lookupStream(id)

			if s != nil && s.curTunnel() == t {
				n := int64(binary.BigEndian.Uint32(payload))
				t.ackBytes.Add(n)

				for {
					cur := s.upInflight.Load()
					next := cur - n
					if next < 0 {
						next = 0
					}
					if s.upInflight.CompareAndSwap(cur, next) {
						break
					}
				}

				select {
				case s.upWake <- struct{}{}:
				default:
				}
			}

		default:
			return errors.New("unexpected frame type")
		}
	}
}

// ------------------------------------------------------------- HTTP handlers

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

// handleTunnelPath: a WebSocket upgrade is the Worker's tunnel; a plain GET
// (a browser) is answered with /health, if ?key= is right.
func (a *application) handleTunnelPath(w http.ResponseWriter, r *http.Request) {
	if websocket.IsWebSocketUpgrade(r) {
		a.authorized(a.handleTunnel, false)(w, r)
		return
	}

	a.authorized(a.handleHealth, true)(w, r)
}

func (a *application) handleTunnel(w http.ResponseWriter, r *http.Request) {
	if !requireWS(w, r) {
		return
	}

	version := r.Header.Get("X-Tunnel-Version")
	if version != "8" {
		http.Error(
			w,
			"protocol v8: deploy the r15-final Node module and Go relay together",
			http.StatusConflict,
		)
		return
	}

	slot := 0
	{
		if v := r.Header.Get("X-Tunnel-Slot"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 || n >= maxTunnelSlots {
				http.Error(w, "bad tunnel slot", http.StatusBadRequest)
				return
			}
			slot = n
		}
	}

	ws, err := tunnelUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}

	tuneConnBuffers(ws.UnderlyingConn(), 1024*1024, 1024*1024)

	// thin=false: thin-stream mode hurts a bulk mux.
	if bbr, _ := tuneTCP(ws.UnderlyingConn(), 32*1024, false); bbr {
		a.tuneBBR.Add(1)
	} else {
		a.tuneNoBBR.Add(1)
	}

	t := &tunnel{
		app:     a,
		ws:      ws,
		slot:    slot,
		version: version,
		flow:    true,
		upFlow:  true,
		wl:      newPrioLock(),
		since:   time.Now(),
		done:    make(chan struct{}),
		streams: make(map[uint32]*stream),
		cwake:   make(chan struct{}, 1),
	}

	t.upLimit.Store(upInitialWindow)
	t.upChunk.Store(mixedUploadChunk)

	a.mu.Lock()
	old := a.tunnels[slot]
	a.tunnels[slot] = t
	a.mu.Unlock()

	if old != nil {
		a.event("Tunnel %d: replacing previous connection", slot)
		old.shutdown()
	}

	a.tunnelsAccepted.Add(1)
	a.event("Tunnel %d connected (v%s) from %s", slot, version, clientAddr(r))

	err = t.run()

	a.event(
		"Tunnel %d disconnected after %s: %v",
		slot,
		time.Since(t.since).Round(time.Second),
		err,
	)
}

func (a *application) handlePublic(w http.ResponseWriter, r *http.Request) {
	if !requireWS(w, r) {
		return
	}

	if !a.waitAnyTunnel(r.Context(), tunnelWaitTime) {
		w.Header().Set("Retry-After", "1")
		http.Error(w, "tunnel unavailable", http.StatusServiceUnavailable)
		return
	}

	ws, err := userUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}

	tuneConnBuffers(ws.UnderlyingConn(), 256*1024, 256*1024)

	if bbr, _ := tuneTCP(ws.UnderlyingConn(), 64*1024, false); bbr {
		a.tuneBBR.Add(1)
	} else {
		a.tuneNoBBR.Add(1)
	}

	ws.SetReadLimit(maxPayload)
	_ = ws.SetReadDeadline(time.Now().Add(userReadTimeout))
	ws.SetPongHandler(func(string) error {
		return ws.SetReadDeadline(time.Now().Add(userReadTimeout))
	})

	t, s, busy := a.newStream(ws, transportWS)
	if s == nil {
		if busy {
			a.busyRejects.Add(1)
		}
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
	defer a.closeStream(s, true)
	go t.userWriter(s)

	// The origin must report READY in time, but we no longer wait for it
	// before reading the user's first bytes.
	var readyTimer *time.Timer
	var armReady func()
	armReady = func() {
		readyTimer = time.AfterFunc(readyTimeout, func() {
			select {
			case <-s.ready:
			default:
				if s.isOrphan() {
					armReady() // resume window governs, not ready timeout
					return
				}
				a.readyTimeouts.Add(1)
				if cur := s.curTunnel(); cur != nil {
					cur.readyTimeouts.Add(1)
				}
				s.stop()
			}
		})
	}
	armReady()
	defer func() { readyTimer.Stop() }()

	if err := t.write(frameOpen, s.id, t.openPayload(transportWS)); err != nil {
		// Tunnel died under us: stream orphans and resumeLoop migrates
		// it, but the origin never got OPEN. Node answers RESUME with
		// CLOSE for unknown streams, which closes us honestly.
		if s.closedFlag.Load() {
			return
		}
	}

	preReady := 0
	lastRefresh := time.Now()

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

		// Pipelining: forward early bytes without waiting for READY, up to a
		// small budget; beyond it, wait for the origin.
		select {
		case <-s.ready:
		default:
			if preReady+len(data) > maxPreReadyBytes {
				select {
				case <-s.ready:
				case <-s.done:
					return
				}
			} else {
				preReady += len(data)
			}
		}

		// Split big uploads so other streams can interleave on the tunnel.
		for len(data) > 0 {
			n := len(data)
			if cur := s.curTunnel(); cur != nil {
				if chunk := cur.uploadChunk(); int64(n) > chunk {
					n = int(chunk)
				}
			} else if n > mixedUploadChunk {
				n = mixedUploadChunk
			}

			if !s.waitUpload() {
				return
			}
			// Ring + write on current tunnel; orphaned chunks replay
			// after RESUME instead of killing the stream.
			if !s.sendUpload(data[:n]) {
				return
			}
			data = data[n:]
		}
	}
}

func (a *application) summary() (tunnels, streams int, ram int64) {
	a.mu.RLock()
	defer a.mu.RUnlock()

	for _, t := range a.tunnels {
		if t == nil {
			continue
		}
		tunnels++
		streams += t.load()
	}

	return tunnels, a.totalStreams(), a.ramQueued.Load()
}

func (a *application) handleHealth(w http.ResponseWriter, r *http.Request) {
	log.Printf("health requested from %s", clientAddr(r))

	tunnels, streams, ram := a.summary()

	perTunnel := []map[string]any{}

	a.mu.RLock()
	for i, t := range a.tunnels {
		if t == nil {
			continue
		}

		p50, p95, pmax, jit, rn := t.rttStats()

		t.tmu.Lock()
		tcpMap := map[string]any{"available": t.tcpN > 0}
		if t.tcpN > 0 {
			tcpMap["rttMs"] = float64(t.tcp.RTTus) / 1e3
			tcpMap["rttvarMs"] = float64(t.tcp.RTTVarus) / 1e3
			tcpMap["cwndPackets"] = t.tcp.Cwnd
			tcpMap["unackedPackets"] = t.tcp.Unacked
			tcpMap["lostPackets"] = t.tcp.Lost
			tcpMap["retransmitsTotal"] = t.tcp.TotalRetrans
			tcpMap["retransmitsPerMin"] = t.retransPerMin
			tcpMap["rtoMs"] = float64(t.tcp.RTO) / 1e3
		}
		t.tmu.Unlock()

		perTunnel = append(perTunnel, map[string]any{
			"slot":              i,
			"ageSeconds":        int(time.Since(t.since).Seconds()),
			"streams":           t.load(),
			"flowControl":       t.flow,
			"uploadFlowControl": t.upFlow,
			"rttMs":             float64(t.rttNs.Load()) / 1e6,
			"rttMinMs":          float64(t.rttMinNs.Load()) / 1e6,
			"rttP50Ms":          float64(p50) / 1e6,
			"rttP95Ms":          float64(p95) / 1e6,
			"rttMaxMs":          float64(pmax) / 1e6,
			"jitterMs":          float64(jit) / 1e6,
			"rttSamples":        rn,
			"downloadWindowKB":  t.windowLimit(time.Now()) >> 10,
			"tcp":               tcpMap,
			"silentForMs":       time.Since(time.Unix(0, t.lastRx.Load())).Milliseconds(),
			"idleOutMs":         time.Since(time.Unix(0, t.lastTx.Load())).Milliseconds(),
			"suspect":           t.suspect(time.Now()),
			"draining":          t.draining.Load(),
			"uploadWindowKB":    t.upLimit.Load() >> 10,
			"adaptiveChunkKB":   t.uploadChunk() >> 10,
			"creditBatchKB": (func() int64 {
				if v := t.creditBatch.Load(); v > 0 {
					return v
				}
				return creditThreshold
			})() >> 10,
			"retransPerMin":   float64(t.retransRateMilli.Load()) / 1000,
			"readyTimeouts":   t.readyTimeouts.Load(),
			"framesIn":        t.framesIn.Load(),
			"framesOut":       t.framesOut.Load(),
			"framesInPerSec":  float64(t.framesInPerSecMilli.Load()) / 1000,
			"framesOutPerSec": float64(t.framesOutPerSecMilli.Load()) / 1000,
			"bytesPerFrameIn": func() int64 {
				if f := t.framesIn.Load(); f > 0 {
					return t.rxBytes.Load() / int64(f)
				}
				return 0
			}(),
			"bytesPerFrameOut": func() int64 {
				if f := t.framesOut.Load(); f > 0 {
					return t.txBytes.Load() / int64(f)
				}
				return 0
			}(),
			"queueBytes": t.queueBytes(),
			"loadFeelMs": loadFeelMs(time.Duration(t.rttNs.Load()), time.Duration(t.rttMinNs.Load()), t.queueBytes(), t.rate),
			"flapPenaltyMs": func() int64 {
				if until := a.slotPenaltyUntil[i].Load(); until > time.Now().UnixNano() {
					return (until - time.Now().UnixNano()) / int64(time.Millisecond)
				}
				return 0
			}(),
			"chunkSizeBytes": t.uploadChunk(),
			"unknownCloses":  t.unknownCloses.Load(),
		})
	}
	a.mu.RUnlock()

	spill := map[string]any{"enabled": a.spill != nil}
	if a.spill != nil {
		spill["dir"] = a.spill.dir
		spill["usedMB"] = a.spill.used.Load() >> 20
		spill["peakMB"] = a.spill.peak.Load() >> 20
		spill["maxMB"] = a.spill.max >> 20
		spill["streamsThatSpilled"] = a.spill.streams.Load()
		spill["totalSpilledMB"] = a.spill.totalSpilled.Load() >> 20
		spill["errors"] = a.spill.errors.Load()
	}

	result := map[string]any{
		"version":            "2r15",
		"publicWSPath":       a.cfg.publicWSPath,
		"publicXHTTPPath":    a.cfg.publicXHTTPPath,
		"xhttpSessions":      a.xhttpSessionCount(),
		"xhttpStreamsOpened": a.xhttpOpened.Load(),
		"xhttpUploadPosts":   a.xhttpPosts.Load(),
		"xhttpUploadBytes":   a.xhttpPostBytes.Load(),
		"xhttpPostBytesPerPost": func() int64 {
			if p := a.xhttpPosts.Load(); p > 0 {
				return a.xhttpPostBytes.Load() / int64(p)
			}
			return 0
		}(),
		"tunnel":              map[bool]string{true: "connected", false: "disconnected"}[tunnels > 0],
		"tunnelsConnected":    tunnels,
		"tunnels":             perTunnel,
		"streams":             streams,
		"maxStreams":          maxStreams,
		"ramQueuedMB":         ram >> 20,
		"ramCapMB":            a.cfg.totalRAM >> 20,
		"streamRamCapMB":      a.cfg.streamRAM >> 20,
		"diskQueue":           spill,
		"uptimeSeconds":       int(time.Since(a.started).Seconds()),
		"tunnelsAccepted":     a.tunnelsAccepted.Load(),
		"streamsOpened":       a.streamsOpened.Load(),
		"backpressureStreams": a.bpStreams.Load(),
		"busyRejects":         a.busyRejects.Load(),
		"readyTimeouts":       a.readyTimeouts.Load(),
		"overflowCloses":      a.overflowCloses.Load(),
		"userTimeouts":        a.userTimeouts.Load(),
		"drainedCloses":       a.drainedCloses.Load(),
		"windowFramesOut":     a.windowFramesOut.Load(),
		"uploadStalls":        a.upStalls.Load(),
		"deadTunnelsClosed":   a.deadTunnels.Load(),
		"workerKicks":         a.kicks.Load(),
		"creditDeferrals":     a.creditDeferrals.Load(),
		"pathRecycles":        a.pathRecycles.Load(),
		"protocolVersion":     8,
		"resumes":             a.resumes.Load(),
		"replayBytes":         a.replayBytes.Load(),
		"resumeFailures":      a.resumeFailures.Load(),
		"stallCuts":           a.stallCuts.Load(),
		"ackFrames":           a.ackFrames.Load(),
		"dedupBytes":          a.dedupBytes.Load(),
		"replayHeldBytes":     a.replayHeld.Load(),
		"orphanStreams": func() int {
			a.smu.Lock()
			defer a.smu.Unlock()
			n := 0
			for _, st := range a.streams {
				if st.isOrphan() {
					n++
				}
			}
			return n
		}(),
		"socketTuning": map[string]any{
			"bbrApplied":         a.tuneBBR.Load(),
			"bbrNotApplied":      a.tuneNoBBR.Load(),
			"congestionControl":  sysctlValue(ccPath),
			"slowStartAfterIdle": sysctlValue(ssaiPath),
			"note":               "congestionControl 'bbr' = full fix; otherwise the warm trickle keeps cwnd from collapsing",
		},
		"domestic": map[string]any{
			"note":               "kernel TCP statistics of phone connections when they closed",
			"socketsSampled":     a.userSampled.Load(),
			"socketsWithRetrans": a.userWithRetrans.Load(),
			"retransmitsTotal":   a.userRetransTotal.Load(),
			"rttHistogram":       a.userRTT.snapshot(),
		},
		"recentEvents": a.events.snapshot(),
		"readyTime":    a.readyHist.snapshot(),
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(result)
}

func (a *application) handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc(tunnelPath, a.handleTunnelPath)

	wsPath, xhttpPath := a.cfg.publicWSPath, a.cfg.publicXHTTPPath

	switch {
	case xhttpPath != "" && xhttpPath == wsPath:
		// Same base path for both transports: dispatch by request shape
		// (a WebSocket upgrade on the exact path is WS, everything else
		// under it is XHTTP packet-up).
		mux.HandleFunc(wsPath, a.handlePublicOrXHTTP)
		mux.HandleFunc(wsPath+"/", a.handleXHTTP)
	case xhttpPath != "":
		mux.HandleFunc(wsPath, a.handlePublic)
		mux.HandleFunc(xhttpPath, a.handleXHTTP)
		mux.HandleFunc(xhttpPath+"/", a.handleXHTTP)
	default:
		mux.HandleFunc(wsPath, a.handlePublic)
	}
	mux.HandleFunc("/__tunnel/health", a.authorized(a.handleHealth, true))
	mux.HandleFunc("/health", a.authorized(a.handleHealth, true))

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" && r.Method == http.MethodGet {
			_, _ = w.Write([]byte("ok\n"))
			return
		}
		http.NotFound(w, r)
	})

	// h2c so an XHTTP client that negotiates HTTP/2 gets the enlarged windows
	// from http2_tuning.go; an HTTP/1.1 client is passed straight through.
	return h2c.NewHandler(mux, http2Tune())
}

// runKicker wakes the Worker when no tunnel is connected: it calls the
// Worker's /start (which reconnects every tunnel at once) instead of waiting
// for the Worker's own reconnect timer or its cron. Repeats with backoff.
func (a *application) runKicker(url string) {
	client := &http.Client{Timeout: 10 * time.Second}

	var zeroSince, lastKick time.Time
	backoff := 5 * time.Second

	for range time.Tick(time.Second) {
		if tunnels, _, _ := a.summary(); tunnels > 0 {
			zeroSince = time.Time{}
			backoff = 5 * time.Second
			continue
		}

		now := time.Now()

		if zeroSince.IsZero() {
			zeroSince = now
			continue
		}

		// Give the Worker's own reconnect a moment first.
		if now.Sub(zeroSince) < 3*time.Second || now.Sub(lastKick) < backoff {
			continue
		}

		lastKick = now
		a.kicks.Add(1)

		req, err := http.NewRequest(http.MethodPost, url, nil)
		if err != nil {
			a.event("WORKER_START_URL is not valid: %v", err)
			return
		}

		req.Header.Set("Authorization", "Bearer "+a.secret)

		resp, err := client.Do(req)
		if err != nil {
			a.event("No tunnel: waking the Worker failed: %v", err)
		} else {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			a.event("No tunnel: woke the Worker (/start answered HTTP %d)", resp.StatusCode)
		}

		if backoff < time.Minute {
			backoff *= 2
		}
	}
}

// logStats prints a one-line summary every minute, so the console shows what
// the relay is doing without opening /health.
func (a *application) logStats() {
	ticker := time.NewTicker(statsLogEvery)
	defer ticker.Stop()

	for range ticker.C {
		tunnels, streams, ram := a.summary()
		if tunnels == 0 && streams == 0 {
			continue
		}

		log.Printf(
			"stats: tunnels=%d streams=%d ramMB=%d diskMB=%d opened=%d busy=%d readyTimeouts=%d overflow=%d userTimeouts=%d",
			tunnels, streams, ram>>20, a.spillUsed()>>20,
			a.streamsOpened.Load(), a.busyRejects.Load(),
			a.readyTimeouts.Load(), a.overflowCloses.Load(),
			a.userTimeouts.Load(),
		)
	}
}

// ------------------------------------------------------------------- startup

func envInt(name string, def int64) int64 {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return def
	}

	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		log.Printf("ignoring bad %s=%q", name, v)
		return def
	}

	return n
}

func memAvailable() int64 {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}

	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "MemAvailable:") {
			f := strings.Fields(line)
			if len(f) >= 2 {
				kb, _ := strconv.ParseInt(f[1], 10, 64)
				return kb * 1024
			}
		}
	}

	return 0
}

// loadConfig derives the queue limits from the machine and the environment:
//
//	RAM_QUEUE_MB   RAM for queued downloads, all streams (default: 25% of free RAM, 64-768)
//	SPILL_MAX_MB   disk for queued downloads (default 4096, 0 = off)
//	SPILL_DIR      where relay-spill/ is created (default: the system temp dir)
func loadConfig() {
	total := int64(128 << 20)
	if avail := memAvailable(); avail > 0 {
		total = avail / 4
		if total < 64<<20 {
			total = 64 << 20
		}
		if total > 768<<20 {
			total = 768 << 20
		}
	}

	if mb := envInt("RAM_QUEUE_MB", 0); mb > 0 {
		total = mb << 20
	}

	if ms := envInt("RESUME_WINDOW_MS", 0); ms > 0 {
		cfg.resumeWindow = time.Duration(ms) * time.Millisecond
	}
	if ms := envInt("STALL_TIMEOUT_MS", 0); ms > 0 {
		cfg.stallTimeout = time.Duration(ms) * time.Millisecond
	}
	if kb := envInt("REPLAY_STREAM_KB", 0); kb > 0 {
		cfg.replayStreamCap = kb << 10
	}
	if kb := envInt("REPLAY_GLOBAL_KB", 0); kb > 0 {
		cfg.replayGlobalCap = kb << 10
	}
	cfg.workerStartURL = strings.TrimSpace(os.Getenv("WORKER_START_URL"))
	cfg.interactiveHold = time.Duration(envInt("INTERACTIVE_HOLD_MS", 0)) * time.Millisecond

	// Public paths (see xhttp.go). PUBLIC_XHTTP_PATH="" (set but empty)
	// disables the XHTTP endpoint entirely.
	if v, ok := os.LookupEnv("PUBLIC_WS_PATH"); ok {
		if v = normalizePublicPath(v); v != "" {
			cfg.publicWSPath = v
		} else {
			log.Printf("ignoring bad PUBLIC_WS_PATH=%q", os.Getenv("PUBLIC_WS_PATH"))
		}
	}

	if v, ok := os.LookupEnv("PUBLIC_XHTTP_PATH"); ok {
		cfg.publicXHTTPPath = normalizePublicPath(v) // may be "" = disabled
	}

	if kb := envInt("MAX_BATCH_KB", 0); kb > 0 {
		cfg.batchBytes = kb << 10
	}

	cfg.totalRAM = total
	cfg.spillMax = envInt("SPILL_MAX_MB", 4096) << 20

	base := os.Getenv("SPILL_DIR")
	if base == "" {
		base = os.TempDir()
	}
	cfg.spillDir = filepath.Join(base, "relay-spill")

	if cfg.spillMax > 0 {
		cfg.streamRAM = min64(4<<20, total/4) // delivery-credit keeps queues ~1 window; 16 MB only hid bloat
	} else {
		// No disk queue: RAM is the only buffer, so let one stream use half.
		cfg.streamRAM = min64(total/2, 512<<20)
	}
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

	loadConfig()
	sysctlTune()

	app := newApplication(secret)

	if cfg.spillMax > 0 && app.spill == nil {
		// The disk queue could not be created: RAM is the only buffer now.
		app.cfg.streamRAM = min64(app.cfg.totalRAM/2, 512<<20)
		log.Printf("disk queue unavailable; one stream may now queue up to %d MB in RAM", app.cfg.streamRAM>>20)
	}

	go app.logStats()
	go app.runPathDoctor()

	if app.cfg.workerStartURL != "" {
		go app.runKicker(app.cfg.workerStartURL)
	}

	// Remove the disk queue on a clean stop.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sig
		if app.spill != nil {
			_ = os.RemoveAll(app.spill.dir)
		}
		os.Exit(0)
	}()

	server := &http.Server{
		Addr:              ":" + port,
		Handler:           app.handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       5 * time.Minute, // h1.1 POST pooling via front proxy
		// XHTTP clients carry up to a few KB of padding in Referer/query
		// headers; 64 KB leaves generous headroom over the 16 KB default
		// while staying bounded.
		MaxHeaderBytes: 64 * 1024,
		// Tune every accepted connection once (BBR/NODELAY/lowat) and keep
		// the raw conn reachable from handlers, so XHTTP streams get the
		// same socket treatment and TCP sampling as WS streams. Tunnel
		// and WS-upgrade handlers re-tune with their own parameters after
		// this; the setsockopt calls are idempotent.
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			// User/XHTTP sockets; tunnel sockets are re-tuned larger
			// in handleTunnel after upgrade.
			tuneConnBuffers(c, 256*1024, 256*1024)
			tuneTCP(c, 32*1024, false)
			return context.WithValue(ctx, connCtxKey{}, c)
		},
	}

	diskInfo := "off"
	if app.spill != nil {
		diskInfo = fmt.Sprintf("%d MB in %s", cfg.spillMax>>20, cfg.spillDir)
	}

	log.Printf(
		"relay r15-final (protocol v8) on %s; public WS path %s; public XHTTP path %q; tunnel path %s; max streams %d; queue RAM %d MB (%d MB per stream), disk queue %s",
		server.Addr,
		cfg.publicWSPath,
		cfg.publicXHTTPPath,
		tunnelPath,
		maxStreams,
		cfg.totalRAM>>20,
		cfg.streamRAM>>20,
		diskInfo,
	)

	log.Fatal(server.ListenAndServe())
}
