package appgw

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Tests in this file pin the streaming envelope mode (see
// stream.go): the frame round trip, the refusal of tampered,
// reordered and truncated streams, the mode agreement between
// the declaration header and the body form, and the gateway's
// frame-at-a-time forwarding at the business boundary. All run
// in-process (the direct test form): no SGX hardware is involved
// in any of them.

var streamTestKey = []byte("0123456789abcdef0123456789abcdef")

// sealRequestStream seals chunks as a request stream's frames
// and returns the wire form.
func sealRequestStream(t *testing.T, key []byte, seq uint64, method, target string, chunks ...[]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	sw, err := SealRequestStream(&buf, key, seq, method, target)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range chunks {
		if _, err := sw.Write(c); err != nil {
			t.Fatal(err)
		}
	}
	if err := sw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// sliceStreamFrames splits a stream's wire form into its frames
// (header and ciphertext together), preamble excluded.
func sliceStreamFrames(t *testing.T, wire []byte) [][]byte {
	t.Helper()
	if len(wire) < streamPreambleSize {
		t.Fatalf("wire form of %d bytes has no preamble", len(wire))
	}
	rest := wire[streamPreambleSize:]
	var frames [][]byte
	for len(rest) > 0 {
		if len(rest) < streamFrameHeaderSize {
			t.Fatalf("trailing %d bytes are not a frame", len(rest))
		}
		n := streamFrameHeaderSize + int(binary.BigEndian.Uint32(rest[1:streamFrameHeaderSize]))
		if n > len(rest) {
			t.Fatalf("frame length %d exceeds the remaining %d bytes", n, len(rest))
		}
		frames = append(frames, rest[:n])
		rest = rest[n:]
	}
	return frames
}

func TestStreamRoundTrip(t *testing.T) {
	chunks := [][]byte{
		[]byte(`{"body":"first"}`),
		[]byte(` and second `),
		{}, // an empty write seals no frame
		[]byte(`third"}`),
	}
	wire := sealRequestStream(t, streamTestKey, 7, http.MethodPost, "/notes", chunks...)
	seq, sr, err := OpenRequestStream(bytes.NewReader(wire), streamTestKey, http.MethodPost, "/notes")
	if err != nil {
		t.Fatal(err)
	}
	if seq != 7 {
		t.Fatalf("stream sequence = %d, want 7", seq)
	}
	got, err := io.ReadAll(sr)
	if err != nil {
		t.Fatal(err)
	}
	want := []byte(`{"body":"first"} and second third"}`)
	if !bytes.Equal(got, want) {
		t.Fatalf("stream plaintext = %q, want %q", got, want)
	}
	// After the final frame the reader is at a clean end.
	if _, _, err := sr.ReadFrame(); err != io.EOF {
		t.Fatalf("ReadFrame after the final frame = %v, want io.EOF", err)
	}
}

func TestStreamSealerReaderRoundTrip(t *testing.T) {
	src := io.MultiReader(
		strings.NewReader("alpha-"),
		strings.NewReader("beta-"),
		strings.NewReader("gamma"),
	)
	r, err := SealRequestStreamReader(src, streamTestKey, 3, http.MethodGet, "/items?x=1")
	if err != nil {
		t.Fatal(err)
	}
	wire, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	seq, sr, err := OpenRequestStream(bytes.NewReader(wire), streamTestKey, http.MethodGet, "/items?x=1")
	if err != nil {
		t.Fatal(err)
	}
	if seq != 3 {
		t.Fatalf("stream sequence = %d, want 3", seq)
	}
	got, err := io.ReadAll(sr)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "alpha-beta-gamma" {
		t.Fatalf("stream plaintext = %q", got)
	}

	// The response direction round-trips through its own pair.
	rr, err := SealResponseStreamReader(strings.NewReader("answer"), streamTestKey, 3)
	if err != nil {
		t.Fatal(err)
	}
	rwire, err := io.ReadAll(rr)
	if err != nil {
		t.Fatal(err)
	}
	rseq, rsr, err := OpenResponseStream(bytes.NewReader(rwire), streamTestKey)
	if err != nil {
		t.Fatal(err)
	}
	if rseq != 3 {
		t.Fatalf("response stream sequence = %d, want 3", rseq)
	}
	rgot, err := io.ReadAll(rsr)
	if err != nil {
		t.Fatal(err)
	}
	if string(rgot) != "answer" {
		t.Fatalf("response stream plaintext = %q", rgot)
	}
}

func TestStreamTamperedFrameRejected(t *testing.T) {
	wire := sealRequestStream(t, streamTestKey, 1, http.MethodPost, "/notes",
		[]byte("first-frame"), []byte("second-frame"))
	frames := sliceStreamFrames(t, wire)
	// Frames: 0 = "first-frame", 1 = "second-frame", 2 = final.
	if len(frames) != 3 {
		t.Fatalf("sealed %d frames, want 3", len(frames))
	}
	// Flip one ciphertext byte of the second frame.
	tampered := bytes.Clone(wire)
	off := streamPreambleSize + len(frames[0]) + streamFrameHeaderSize + 2
	tampered[off] ^= 0xff

	_, sr, err := OpenRequestStream(bytes.NewReader(tampered), streamTestKey, http.MethodPost, "/notes")
	if err != nil {
		t.Fatal(err)
	}
	plain, _, err := sr.ReadFrame()
	if err != nil {
		t.Fatalf("first frame must verify: %v", err)
	}
	if string(plain) != "first-frame" {
		t.Fatalf("first frame plaintext = %q", plain)
	}
	if _, _, err := sr.ReadFrame(); err == nil {
		t.Fatal("tampered second frame verified")
	}
}

func TestStreamReorderedFramesRejected(t *testing.T) {
	wire := sealRequestStream(t, streamTestKey, 1, http.MethodPost, "/notes",
		[]byte("first-frame"), []byte("second-frame"))
	frames := sliceStreamFrames(t, wire)
	var reordered bytes.Buffer
	reordered.Write(wire[:streamPreambleSize])
	reordered.Write(frames[1])
	reordered.Write(frames[0])
	reordered.Write(frames[2])

	_, sr, err := OpenRequestStream(&reordered, streamTestKey, http.MethodPost, "/notes")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := sr.ReadFrame(); err == nil {
		t.Fatal("reordered stream verified its first frame")
	}
}

func TestStreamMissingFinalFrameRejected(t *testing.T) {
	// A stream of two data frames and no final frame.
	var buf bytes.Buffer
	sw, err := SealRequestStream(&buf, streamTestKey, 1, http.MethodPost, "/notes")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sw.Write([]byte("only-frame")); err != nil {
		t.Fatal(err)
	}
	wire := buf.Bytes() // deliberately never Closed

	_, sr, err := OpenRequestStream(bytes.NewReader(wire), streamTestKey, http.MethodPost, "/notes")
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(sr)
	if string(got) != "only-frame" {
		t.Fatalf("verified plaintext before the break = %q", got)
	}
	if !errors.Is(err, ErrStreamTruncated) {
		t.Fatalf("unterminated stream read error = %v, want ErrStreamTruncated", err)
	}

	// The same stream cut in the middle of the frame is refused
	// the same way, with no plaintext at all.
	_, sr2, err := OpenRequestStream(bytes.NewReader(wire[:len(wire)-3]), streamTestKey, http.MethodPost, "/notes")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(sr2); !errors.Is(err, ErrStreamTruncated) {
		t.Fatalf("mid-frame cut read error = %v, want ErrStreamTruncated", err)
	}
}

func TestStreamBindingRejected(t *testing.T) {
	wire := sealRequestStream(t, streamTestKey, 5, http.MethodPost, "/notes", []byte("payload"))

	// Sealed for another target.
	_, sr, err := OpenRequestStream(bytes.NewReader(wire), streamTestKey, http.MethodPost, "/other")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := sr.ReadFrame(); err == nil {
		t.Fatal("stream verified for a target it was not sealed for")
	}

	// Sealed for another method.
	_, sr, err = OpenRequestStream(bytes.NewReader(wire), streamTestKey, http.MethodGet, "/notes")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := sr.ReadFrame(); err == nil {
		t.Fatal("stream verified for a method it was not sealed for")
	}

	// The preamble's sequence rewritten: every frame is bound
	// to the original sequence, so the first frame fails.
	rewritten := bytes.Clone(wire)
	rewritten[streamPreambleSize-1] ^= 0x01
	_, sr, err = OpenRequestStream(bytes.NewReader(rewritten), streamTestKey, http.MethodPost, "/notes")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := sr.ReadFrame(); err == nil {
		t.Fatal("stream verified under a rewritten sequence")
	}

	// A request stream does not open as a response stream: the
	// preamble reads the same way, but the first frame is bound
	// to the request direction and fails under the response one.
	_, sr, err = OpenResponseStream(bytes.NewReader(wire), streamTestKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := sr.ReadFrame(); err == nil {
		t.Fatal("request stream verified as a response stream")
	}

	// A different key opens nothing.
	otherKey := []byte("abcdef0123456789abcdef0123456789")
	_, sr, err = OpenRequestStream(bytes.NewReader(wire), otherKey, http.MethodPost, "/notes")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := sr.ReadFrame(); err == nil {
		t.Fatal("stream verified under the wrong key")
	}
}

// recordingTransport stands at the business boundary: it reads
// the forwarded request body as the plugin transport would hand
// it to the business logic, records exactly what arrived and
// the error the read ended with, and answers a fixed response
// when the body read cleanly.
type recordingTransport struct {
	mu     sync.Mutex
	called int
	body   []byte
	err    error
	status int
	resp   []byte
}

func (t *recordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	b, err := io.ReadAll(req.Body)
	t.mu.Lock()
	t.called++
	t.body = b
	t.err = err
	t.mu.Unlock()
	if err != nil {
		return nil, err
	}
	status := t.status
	if status == 0 {
		status = http.StatusOK
	}
	return &http.Response{
		StatusCode:    status,
		Status:        http.StatusText(status),
		Header:        make(http.Header),
		Body:          io.NopCloser(bytes.NewReader(t.resp)),
		ContentLength: int64(len(t.resp)),
		Request:       req,
	}, nil
}

func (t *recordingTransport) snapshot() (int, []byte, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.called, t.body, t.err
}

// streamGateway builds a gateway over the given transport with
// one live session and returns the test server and the session.
func streamGateway(t *testing.T, transport http.RoundTripper) (*httptest.Server, *Session) {
	t.Helper()
	db := &stubDB{sessions: map[string][]any{}}
	store := &SessionStore{DB: db, TTL: time.Hour}
	sess, err := store.Create(context.Background(), "user-1", "google", streamTestKey)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(nil, store, transport)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, sess
}

func postStream(t *testing.T, url, sessionID string, wire []byte, declare bool) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(wire))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Session-Id", sessionID)
	if declare {
		req.Header.Set(StreamHeader, streamHeaderValue)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestForwardStreamRoundTrip(t *testing.T) {
	biz := http.NewServeMux()
	biz.HandleFunc("/notes", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-User-Id") != "user-1" {
			http.Error(w, "no user", http.StatusUnauthorized)
			return
		}
		if r.Header.Get(StreamHeader) != "" {
			http.Error(w, "stream declaration leaked to the business logic", http.StatusBadRequest)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read failed", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("echo:"))
		_, _ = w.Write(body)
	})
	ts, sess := streamGateway(t, businessTransport(biz))

	payload := []byte(`{"body":"streamed note"}`)
	r, err := SealRequestStreamReader(bytes.NewReader(payload), streamTestKey, 1, http.MethodPost, "/notes")
	if err != nil {
		t.Fatal(err)
	}
	wire, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	resp := postStream(t, ts.URL+"/notes", sess.ID, wire, true)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("gateway status = %d, body = %s", resp.StatusCode, raw)
	}
	if resp.Header.Get(StreamHeader) != streamHeaderValue {
		t.Fatalf("response carries no stream declaration, headers = %v", resp.Header)
	}
	status, plain, err := openStreamResponseForTest(t, streamTestKey, 1, resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusCreated {
		t.Fatalf("streamed response status = %d, want %d", status, http.StatusCreated)
	}
	if string(plain) != "echo:"+string(payload) {
		t.Fatalf("streamed response body = %q", plain)
	}
}

// openStreamResponseForTest opens a gateway response stream
// with the appgw-level reader (the appclient wrapper over the
// same code is exercised in the appclient package's tests).
func openStreamResponseForTest(t *testing.T, key []byte, wantSeq uint64, body io.Reader) (int, []byte, error) {
	t.Helper()
	seq, sr, err := OpenResponseStream(body, key)
	if err != nil {
		return 0, nil, err
	}
	if seq != wantSeq {
		return 0, nil, errors.New("response sequence mismatch")
	}
	first, _, err := sr.ReadFrame()
	if err != nil {
		return 0, nil, err
	}
	if len(first) < 2 {
		return 0, nil, errors.New("response stream frame carries no status code")
	}
	status := int(binary.BigEndian.Uint16(first[:2]))
	rest, err := io.ReadAll(sr)
	if err != nil {
		return 0, nil, err
	}
	return status, append(first[2:], rest...), nil
}

func TestForwardStreamTamperedSecondFrameRefused(t *testing.T) {
	transport := &recordingTransport{status: http.StatusOK, resp: []byte("ok")}
	ts, sess := streamGateway(t, transport)

	wire := sealRequestStream(t, streamTestKey, 1, http.MethodPost, "/notes",
		[]byte("first-frame"), []byte("second-frame"))
	frames := sliceStreamFrames(t, wire)
	tampered := bytes.Clone(wire)
	off := streamPreambleSize + len(frames[0]) + streamFrameHeaderSize + 2
	tampered[off] ^= 0xff

	resp := postStream(t, ts.URL+"/notes", sess.ID, tampered, true)
	defer resp.Body.Close()
	_, _ = io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("gateway status = %d, want 502 for a stream broken at the business hop", resp.StatusCode)
	}
	called, body, rerr := transport.snapshot()
	if called != 1 {
		t.Fatalf("business transport called %d times, want 1", called)
	}
	if string(body) != "first-frame" {
		t.Fatalf("business boundary received %q, want exactly the verified first frame", body)
	}
	if rerr == nil {
		t.Fatal("business boundary read ended cleanly on a tampered stream")
	}
}

func TestForwardStreamMissingFinalFrameRefused(t *testing.T) {
	transport := &recordingTransport{status: http.StatusOK, resp: []byte("ok")}
	ts, sess := streamGateway(t, transport)

	var buf bytes.Buffer
	sw, err := SealRequestStream(&buf, streamTestKey, 1, http.MethodPost, "/notes")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sw.Write([]byte("only-frame")); err != nil {
		t.Fatal(err)
	}
	// The client goes away without the final frame: the wire
	// form just stops.
	resp := postStream(t, ts.URL+"/notes", sess.ID, buf.Bytes(), true)
	defer resp.Body.Close()
	_, _ = io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("gateway status = %d, want 502 for a stream broken at the business hop", resp.StatusCode)
	}
	_, body, rerr := transport.snapshot()
	if string(body) != "only-frame" {
		t.Fatalf("business boundary received %q, want exactly the verified frame", body)
	}
	if !errors.Is(rerr, ErrStreamTruncated) {
		t.Fatalf("business boundary read error = %v, want ErrStreamTruncated", rerr)
	}
}

func TestForwardStreamModeMismatchRefused(t *testing.T) {
	var calls atomic.Int64
	biz := http.NewServeMux()
	biz.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusOK)
	})
	ts, sess := streamGateway(t, businessTransport(biz))

	// A message envelope under a stream declaration: refused,
	// business never called.
	env, err := SealRequest(streamTestKey, 1, http.MethodPost, "/notes", []byte(`{"body":"x"}`))
	if err != nil {
		t.Fatal(err)
	}
	msgBody, _ := EncodeEnvelope(env)
	resp := postStream(t, ts.URL+"/notes", sess.ID, msgBody, true)
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("message body under a stream declaration: status = %d (%s), want 400", resp.StatusCode, raw)
	}

	// A stream body with no declaration is judged as a message
	// envelope and refused the same way.
	wire := sealRequestStream(t, streamTestKey, 1, http.MethodPost, "/notes", []byte("payload"))
	resp = postStream(t, ts.URL+"/notes", sess.ID, wire, false)
	raw, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("stream body without a declaration: status = %d (%s), want 400", resp.StatusCode, raw)
	}

	// A declaration with a value other than "1" is malformed.
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/notes", bytes.NewReader(wire))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Session-Id", sess.ID)
	req.Header.Set(StreamHeader, "yes")
	resp2, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusBadRequest {
		t.Fatalf("malformed stream declaration: status = %d, want 400", resp2.StatusCode)
	}

	if calls.Load() != 0 {
		t.Fatalf("business logic called %d times across refused requests, want 0", calls.Load())
	}
}

func TestForwardStreamReplayRejected(t *testing.T) {
	biz := http.NewServeMux()
	var calls atomic.Int64
	biz.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	ts, sess := streamGateway(t, businessTransport(biz))

	wire := sealRequestStream(t, streamTestKey, 9, http.MethodPost, "/notes", []byte("payload"))
	resp := postStream(t, ts.URL+"/notes", sess.ID, wire, true)
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first stream: status = %d, want 200", resp.StatusCode)
	}
	resp = postStream(t, ts.URL+"/notes", sess.ID, wire, true)
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("replayed stream: status = %d, want 409", resp.StatusCode)
	}
	if calls.Load() != 1 {
		t.Fatalf("business logic called %d times, want 1", calls.Load())
	}
}
