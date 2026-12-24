package tee

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/tokhive/tee/internal/canonical"
	"github.com/tokhive/tee/jobs"
	"github.com/tokhive/tee/proof"
)

// The Hub↔TEE interface is a single RPC: POST /v1/execute carrying a canonical
// ExecuteRequest, answered by an SSE stream with four kinds of frame in a fixed
// order:
//
//  1. 响应开始 — event: start, one frame carrying the upstream status code and
//     the allowlisted response headers (see ForwardResponseHeaders), emitted
//     before any chunk. This is what lets the Hub decide how to handle the
//     stream before its first byte: a 200 with text/event-stream is relayed
//     as a stream, a 401 or 429 is surfaced as the error it is.
//  2. 响应片段 — data: frames carrying the raw response body, unchanged. The
//     receipt's stream hash commits to exactly these bytes.
//  3. 失败原因 — event: failure, emitted only when the exchange did not finish
//     whole, immediately before the receipt that attests it. It carries the
//     class and the stage (see Failure), which is the one thing the receipt
//     cannot say: the receipt proves a stream was cut, not who cut it.
//  4. 执行结束 — event: receipt, the signed proof of the exchange. The receipt
//     binds all three parts: the status (StatusCode), the forwarded headers
//     (ResponseHeadersHash), and the body (StreamHash).
//
// Everything else — pricing, quota, scheduling — lives on the Hub side of
// this seam.
const (
	// ExecuteContentType is the request content type of the single RPC.
	ExecuteContentType = "application/cbor"

	// EventStart names the first frame of a response: the upstream status code
	// plus the response headers the Hub is allowed to see, as JSON.
	EventStart = "start"

	// EventFailure names the frame that says why an exchange did not complete:
	// a Failure as JSON, sent before the receipt it belongs to. It is absent
	// when the exchange finished whole, so silence means complete.
	//
	// Deliberately not part of the signed receipt. A receipt field is frozen
	// the day a signature covers it, and this vocabulary is still being
	// learned; nothing settles on it either. The frame rides the same attested
	// connection as the receipt, so it is as attributable as anything else the
	// TEE says — it is just not portable evidence.
	EventFailure = "failure"

	// EventReceipt names the final SSE frame, whose data is the base64 of a
	// canonical SignedReceipt.
	EventReceipt = "receipt"

	// EventError names the frame a refusal produces. A refusal has no receipt,
	// so a caller that treats "no receipt frame" and "error frame" as the same
	// case loses the reason; they are deliberately distinct.
	EventError = "error"

	// EpochRetiredHeader marks one of the two 503s a TEE sends on purpose (the
	// other carries BusyHeader): the request arrived over a connection whose
	// attested epoch a rotation has already replaced. It exists so a client can
	// tell that refusal from any other 503 and retry it — safely, because the
	// listener answers it before the service allocates a sequence number, spends
	// a credential, or reaches a provider, and before a single byte reaches an
	// onChunk callback. Both halves of the interface meet it: the Hub's client
	// for /v1/execute, and every agent fetching /v1/credential-key.
	EpochRetiredHeader = "X-TokenHive-Epoch-Retired"

	// BusyHeader marks the 503 a TEE sends when its request memory is taken (see
	// BodyBudget and ErrBusy). It is a header of its own because the answer to it
	// differs from the one to EpochRetiredHeader: a new connection reaches the
	// same full TEE, so the caller has to wait rather than reconnect. The same
	// job may be sent again, for the reason ErrBusy gives.
	BusyHeader = "X-TokenHive-Busy"

	// MaxExecuteBody bounds the canonical-CBOR ExecuteRequest the TEE will
	// read. The shipped policy permits a 50 MiB request body; this outer cap
	// leaves room for the canonical JobSpec, headers and credential envelope
	// without permitting an unbounded allocation before policy validation.
	MaxExecuteBody = 52 << 20

	// executeReadTimeout bounds how long the TEE spends reading that body, so
	// a peer that opens the stream and dribbles bytes cannot pin a connection.
	// It is deliberately local to /v1/execute: /v1/session hijacks its socket
	// into a WebSocket whose read deadline must stay clear for the session's
	// whole life. For a body at MaxExecuteBody it asks for about 10 Mbit/s from
	// the Hub.
	executeReadTimeout = 45 * time.Second

	// executeWriteTimeout bounds how long one frame of the answer may wait for
	// the caller to take it; see eventWriter. The Hub reads no faster than its
	// buyer does, so this is also how long a buyer may stop reading once every
	// buffer in between is full. It is long enough for a network to come back,
	// and short beside the 14 minutes an exchange may run in production.
	executeWriteTimeout = 2 * time.Minute
)

// ErrEpochRetired is the refusal above as an error value, so a client can act
// on it without re-reading a status and a header — and so neither half of the
// interface has to recognise it by parsing a message. It is exported because
// both halves meet it: the Hub's client for /v1/execute, and every agent
// fetching its inbox key. Retrying it is safe by construction rather than by
// judgement, which is the entire reason the marker exists: an unmarked 503
// could have been answered after the job had already executed.
var ErrEpochRetired = errors.New("tee retired the attestation epoch this connection belongs to")

// startFrame is the JSON payload of an EventStart frame. Headers are a map so
// the encoding matches Go's http.Header shape; values keep the order the
// upstream sent them in. JSON escapes newlines, so the whole frame fits one
// SSE data line.
type startFrame struct {
	Status  uint32              `json:"status"`
	Headers map[string][]string `json:"headers,omitempty"`
}

// ExecuteRequest is the body of POST /v1/execute: a canonical JobSpec plus the
// raw request bytes the TEE will send to the provider.
//
// The wire type lives beside the service that consumes it rather than beside
// the Hub that produces it, so that the client and the server are written
// against one definition and cannot drift apart.
type ExecuteRequest struct {
	Spec jobs.Spec `cbor:"1,keyasint"`
	Body []byte    `cbor:"2,keyasint"`
}

// EncodeCanonical returns the deterministic CBOR encoding of the request.
func (r ExecuteRequest) EncodeCanonical() ([]byte, error) { return canonical.Marshal(r) }

// DecodeExecuteRequest parses a canonical-CBOR ExecuteRequest.
//
// The returned Body may alias data: the caller must not modify data while the
// request is in use.
//
// The general way to check that an encoding is canonical is to decode it and
// re-encode it (canonical.Unmarshal), which for this structure means copying
// the request body out and then copying it back — two more copies of a payload
// that may be 50 MiB, made before policy has decided whether the job runs at
// all. The body is the one field where that buys nothing: it is an opaque byte
// string, and a byte string has exactly one canonical encoding, a shortest-form
// length followed by the bytes. So the spec is checked by re-encoding, as
// before, and the body is checked by reading its header and taken in place.
//
// The fast path only recognises the canonical layout. Anything else is handed
// to canonical.Unmarshal, which owns the verdict, so the two can differ in
// cost but never in what they accept.
func DecodeExecuteRequest(data []byte) (ExecuteRequest, error) {
	if r, ok := decodeExecuteRequestInPlace(data); ok {
		return r, nil
	}
	var r ExecuteRequest
	if err := canonical.Unmarshal(data, &r); err != nil {
		return ExecuteRequest{}, err
	}
	return r, nil
}

// decodeExecuteRequestInPlace decodes the canonical layout of an
// ExecuteRequest — a two-entry map, key 1 the spec, key 2 the body — without
// copying the body. ok is false for anything it does not recognise as exactly
// that layout; it never reports an error of its own.
func decodeExecuteRequestInPlace(data []byte) (ExecuteRequest, bool) {
	const (
		mapOfTwo = 0xa2
		keySpec  = 0x01
		keyBody  = 0x02
		null     = 0xf6
	)
	if len(data) < 2 || data[0] != mapOfTwo || data[1] != keySpec {
		return ExecuteRequest{}, false
	}
	var r ExecuteRequest
	rest, err := canonical.UnmarshalFirst(data[2:], &r.Spec)
	if err != nil || len(rest) < 2 || rest[0] != keyBody {
		return ExecuteRequest{}, false
	}
	rest = rest[1:]
	if len(rest) == 1 && rest[0] == null {
		// A nil body encodes as null, and decodes back to nil.
		return r, true
	}
	body, ok := canonicalByteString(rest)
	if !ok {
		return ExecuteRequest{}, false
	}
	r.Body = body
	return r, true
}

// canonicalByteString returns the contents of data when data is exactly one
// definite-length CBOR byte string whose length is in shortest form, which is
// the only encoding of a byte string the canonical encoder produces.
func canonicalByteString(data []byte) ([]byte, bool) {
	const majorBytes = 2
	if len(data) == 0 || data[0]>>5 != majorBytes {
		return nil, false
	}
	var (
		info   = data[0] & 0x1f
		length uint64
		header = 1
	)
	switch {
	case info < 24:
		length = uint64(info)
	case info == 24:
		if len(data) < 2 {
			return nil, false
		}
		length, header = uint64(data[1]), 2
		if length < 24 {
			return nil, false
		}
	case info == 25:
		if len(data) < 3 {
			return nil, false
		}
		length, header = uint64(binary.BigEndian.Uint16(data[1:])), 3
		if length <= 0xff {
			return nil, false
		}
	case info == 26:
		if len(data) < 5 {
			return nil, false
		}
		length, header = uint64(binary.BigEndian.Uint32(data[1:])), 5
		if length <= 0xffff {
			return nil, false
		}
	case info == 27:
		if len(data) < 9 {
			return nil, false
		}
		length, header = binary.BigEndian.Uint64(data[1:]), 9
		if length <= 0xffffffff {
			return nil, false
		}
	default:
		// Indefinite length, or a reserved value: never canonical.
		return nil, false
	}
	if uint64(len(data)-header) != length {
		return nil, false
	}
	return data[header:], true
}

// Job converts the request into the execution input the Service takes.
func (r ExecuteRequest) Job() Job { return Job{Spec: r.Spec, Body: r.Body} }

// ServeExecute is the server half of the single RPC. It wraps the real
// Service: nothing here re-implements the TEE, it only adapts the execution
// result onto the wire.
//
// A refusal is reported as an EventError frame, so the caller learns why
// without a credential ever being touched.
//
// It also owns the request's instrumentation record: it opens one, hands it to
// the layers that mark stages, and reports it when the request is over — on
// every path, including the refusals below, because a Hub that cannot deliver a
// body in time is one of the conditions the record exists to make visible.
//
// The report runs inside the handler, on the request's own goroutine, so
// whatever the sink costs is paid before this response's stream closes. That is
// deliberate: the alternative is a goroutine per request, which buys a little
// latency at the cost of the ordering that makes a record trustworthy, and the
// cost is measured and reported (the summary's own sink stage) precisely so that
// "the instrumentation made this slow" stays a number rather than a suspicion.
func ServeExecute(svc *Service, w http.ResponseWriter, r *http.Request) {
	tm := svc.newTimings()
	stopStall := svc.watchStall(tm)
	defer stopStall()
	var (
		outcome   = TimingFailed
		timingErr error
	)
	defer func() { svc.reportTiming(tm.Close(outcome, timingErr)) }()

	// Bound the request three times before reading a byte: a read deadline so a
	// peer that dribbles the body cannot pin the connection, a size limit so a
	// declared length cannot allocate unbounded memory, and the process-wide
	// budget so that many bodies within that limit cannot either. The read of one
	// extra byte past the cap is what distinguishes "exactly at the cap" from
	// "over it" without trusting Content-Length.
	//
	// The deadline is set first and stays on for every refusal below: the body is
	// still arriving, and net/http drains up to 256 KiB of it after this handler
	// returns so the connection can be reused. Without the deadline that drain
	// would be unbounded, and a peer that dribbles its body could pin the
	// connection.
	tm.Mark(StageRead)
	control := http.NewResponseController(w)
	_ = control.SetReadDeadline(time.Now().Add(executeReadTimeout))
	tooLarge := func() {
		timingErr = fmt.Errorf("request body exceeds the %d byte cap", MaxExecuteBody)
		http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
	}
	// Before the budget: a request that can never be served must not be told to
	// come back later.
	if r.ContentLength > MaxExecuteBody {
		tooLarge()
		return
	}
	reservation, ok := svc.reserveBody(r.ContentLength)
	if !ok {
		timingErr = ErrBusy
		w.Header().Set(BusyHeader, "1")
		http.Error(w, ErrBusy.Error(), http.StatusServiceUnavailable)
		return
	}
	// The body is held until the exchange is over: the job aliases it, and the
	// receipt states its length.
	defer reservation.release()
	raw, err := readBounded(r.Body, r.ContentLength, MaxExecuteBody)
	if err != nil {
		timingErr = err
		http.Error(w, "read body", http.StatusBadRequest)
		return
	}
	if len(raw) > MaxExecuteBody {
		tooLarge()
		return
	}
	reservation.shrink(int64(len(raw)))
	// The body is in hand and at EOF, so nothing is left for net/http to drain
	// and the bound has done its work. It must not outlive the read: the
	// deadline belongs to the same socket the streamed answer rides on, and
	// net/http keeps a background read armed on that socket for the life of the
	// request. Left set, it expires under a long execution, that background read
	// fails, and the server cancels the request context — cutting every job that
	// outlives the window mid-stream, however healthy it is. Bounding the body
	// read must not bound the answer.
	_ = control.SetReadDeadline(time.Time{})
	req, err := DecodeExecuteRequest(raw)
	if err != nil {
		timingErr = err
		http.Error(w, "decode request: "+err.Error(), http.StatusBadRequest)
		return
	}
	// The record can only name the job once the spec is in hand, which is why a
	// stall reported before this point carries no job ID.
	tm.Identify(req.Spec.JobID, req.Spec.Provider, req.Spec.Host, req.Spec.Method, req.Spec.Stream)

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	out := &eventWriter{w: w, control: control, timeout: svc.writeTimeout}

	onChunk := func(chunk []byte) error {
		return out.send(func(w io.Writer) { writeChunkFrame(w, chunk) })
	}
	if tm != nil {
		// Time the egress only when there is a record to put it in. The two
		// clock readings are cheap, but they are paid per chunk of every
		// response, and an uninstrumented TEE should not pay them for a number
		// nobody asked for — the same rule every other mark follows.
		send := onChunk
		onChunk = func(chunk []byte) error {
			at := time.Now()
			err := send(chunk)
			tm.AddEgress(time.Since(at))
			return err
		}
	}
	onStart := func(resp Response) {
		// A failure here is not lost: the writer keeps it, and the first chunk
		// reports it to the exchange.
		_ = out.send(func(w io.Writer) { writeStartFrame(w, resp) })
	}

	res, err := svc.Execute(WithTimings(r.Context(), tm), req.Job(), onChunk, onStart)
	if err != nil {
		timingErr = err
		writeEvent(out, EventError, err.Error())
		return
	}
	tm.Mark(StageEmit)
	// Before the receipt, because the Hub settles against the receipt: a Hub
	// that has verified one should already hold the TEE's account of why the
	// exchange did not finish. Nothing here is fatal to the stream — a receipt
	// is the evidence whether or not a diagnostic rode ahead of it.
	if res.Failure != nil {
		writeFailureFrame(out, *res.Failure)
	}
	enc, err := res.Receipt.EncodeCanonical()
	if err != nil {
		timingErr = err
		writeEvent(out, EventError, "encode receipt: "+err.Error())
		return
	}
	writeEvent(out, EventReceipt, base64.StdEncoding.EncodeToString(enc))
	// The record's outcome is the receipt's own completion state, read off the
	// proof rather than decided again: a log line and the signed evidence of
	// the same request cannot then disagree about whether it finished whole.
	outcome = res.Receipt.Receipt.Completion
}

// readBounded reads body up to limit+1 bytes, so the caller can tell "exactly
// at the cap" from "over it".
//
// declared is the request's Content-Length, or negative when there is none. It
// is used only to size the buffer, never to decide how much to read: a body
// that announces its length is read into one allocation of that size instead of
// a buffer that doubles its way up, which for a 50 MiB body is the difference
// between one allocation and a dozen discarded ones. The hint is clamped to the
// cap, so a peer that lies about its length can reserve no more than a peer
// that simply sent that much.
func readBounded(body io.Reader, declared int64, limit int) ([]byte, error) {
	limited := io.LimitReader(body, int64(limit)+1)
	if declared <= 0 {
		return io.ReadAll(limited)
	}
	// ReadFrom wants bytes.MinRead free before every read, the one that finds EOF
	// included. Without that much to spare the buffer would double there, and the
	// request would hold twice the memory its body is counted as (BodyBudget).
	buf := bytes.NewBuffer(make([]byte, 0, min(declared, int64(limit)+1)+bytes.MinRead))
	if _, err := buf.ReadFrom(limited); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// writeStartFrame emits the response-start frame: the upstream status and the
// allowlisted headers, as JSON on a single data line. It is always written
// before the first chunk frame, so a caller can commit its own response
// status before relaying a single body byte.
func writeStartFrame(w io.Writer, resp Response) {
	frame := startFrame{Status: resp.StatusCode, Headers: resp.Headers}
	enc, err := json.Marshal(frame)
	if err != nil {
		// Header names and values are strings; json.Marshal cannot fail on
		// them. A defensive fallback keeps a corrupt header from killing the
		// whole stream.
		enc = []byte(`{"status":` + fmt.Sprint(resp.StatusCode) + `}`)
	}
	fmt.Fprintf(w, "event: %s\ndata: %s\n\n", EventStart, enc)
}

// writeChunkFrame emits one response chunk as an SSE data event.
//
// The framing has to round-trip bytes exactly, because the receipt's stream
// hash covers the chunks the TEE wrote and the Hub checks it against the ones
// it read. Two details make that work:
//
//   - A chunk is written as one `data:` line per line it contains, since SSE
//     joins multi-line data with \n and a raw newline inside a chunk would
//     otherwise close the frame early and split one chunk into two.
//   - The conventional single space after `data:` is always emitted, and the
//     reader strips exactly one, so a chunk that itself begins with spaces
//     survives. Only leading whitespace is conventional; trailing whitespace is
//     payload and must not be trimmed, which is why this does not use a
//     general trim.
//
// A chunk is never skipped, including an empty one: StreamingHasher counts
// empty writes, so a dropped heartbeat would change both the chunk count and
// the hash, and every receipt for that job would fail to verify.
//
// The frame is assembled in a pooled buffer and written once. A chunk of an
// upstream event stream is mostly short lines, and formatting each of them
// separately made the per-chunk cost proportional to its line count.
func writeChunkFrame(w io.Writer, chunk []byte) {
	buf := chunkFramePool.Get().(*bytes.Buffer)
	buf.Reset()
	for {
		buf.WriteString("data: ")
		i := bytes.IndexByte(chunk, '\n')
		if i < 0 {
			buf.Write(chunk)
			break
		}
		buf.Write(chunk[:i+1])
		chunk = chunk[i+1:]
	}
	buf.WriteString("\n\n")
	_, _ = w.Write(buf.Bytes())
	if buf.Cap() <= maxPooledChunkFrame {
		chunkFramePool.Put(buf)
	}
}

// maxPooledChunkFrame keeps an unusually large frame from pinning its buffer in
// the pool for the life of the process.
const maxPooledChunkFrame = 128 << 10

var chunkFramePool = sync.Pool{New: func() any { return new(bytes.Buffer) }}

// writeFailureFrame emits the failure-diagnosis frame: the class, the stage it
// happened in, and whether a new connection was being established, as JSON on a
// single data line.
//
// json.Marshal cannot fail on these fields — they are a string and a bool — so
// the fallback exists only to keep a corrupt frame from taking the receipt
// down with it. A Hub that cannot read the frame treats the exchange as
// unclassified, which is exactly the state it was in before the frame existed.
func writeFailureFrame(out *eventWriter, failure Failure) {
	enc, err := json.Marshal(failure)
	if err != nil {
		enc = []byte(`{"class":"other"}`)
	}
	writeEvent(out, EventFailure, string(enc))
}

// writeEvent emits one SSE frame. Entries are flushed individually because the
// whole point of the stream is that the caller sees chunks as they arrive —
// a buffered stream would make TTFT unmeasurable and defeat the format.
func writeEvent(out *eventWriter, event, data string) {
	_ = out.send(func(w io.Writer) { fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, data) })
}

// eventWriter puts the frames of one answer on the wire, each under a deadline
// of its own.
//
// A caller that stops reading without closing its connection fills the socket's
// buffers, and the next write then blocks for as long as the connection lives:
// neither the exchange's timeout nor a cancelled context reaches a goroutine
// inside a write. The exchange would never end, and with it neither would its
// share of the BodyBudget. The deadline is per frame, so it bounds how long the
// caller may take nothing at all and not how long an answer may run.
//
// net/http clears the deadline after the response, so it does not reach the next
// request on the connection.
type eventWriter struct {
	w       io.Writer
	control *http.ResponseController
	timeout time.Duration
	err     error
}

// send writes one frame and flushes it. After a failure nothing more is written:
// the caller has lost its place in the stream, and every later frame would only
// wait out the deadline again.
func (e *eventWriter) send(frame func(io.Writer)) error {
	if e.err != nil {
		return e.err
	}
	// A writer that has no deadline or cannot flush is a test's recorder.
	_ = e.control.SetWriteDeadline(time.Now().Add(e.timeout))
	frame(e)
	if e.err == nil {
		if err := e.control.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
			e.err = fmt.Errorf("write to the caller: %w", err)
		}
	}
	return e.err
}

// Write is what a frame is written through. It keeps the first error, which the
// frame functions have no use for.
func (e *eventWriter) Write(p []byte) (int, error) {
	n, err := e.w.Write(p)
	if err != nil && e.err == nil {
		e.err = fmt.Errorf("write to the caller: %w", err)
	}
	return n, err
}

// DecodeReceiptFrame parses the data line of an EventReceipt frame.
func DecodeReceiptFrame(data string) (proof.SignedReceipt, error) {
	raw, err := base64.StdEncoding.DecodeString(data)
	if err != nil {
		return proof.SignedReceipt{}, fmt.Errorf("decode receipt frame: %w", err)
	}
	var signed proof.SignedReceipt
	if err := canonical.Unmarshal(raw, &signed); err != nil {
		return proof.SignedReceipt{}, fmt.Errorf("parse receipt: %w", err)
	}
	return signed, nil
}
