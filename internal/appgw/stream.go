package appgw

import (
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Streaming envelope mode.
//
// The session envelope has two modes on the same outer HTTP
// hop. The default is the message mode: one request carries one
// whole Envelope (see Envelope), sealed and opened as a single
// AES-GCM operation. The streaming mode is opt-in per request:
// the outer, unencrypted HTTP header X-Envelope-Stream carries
// the value "1" on the request, and the gateway answers with the
// same header on the response. The header only selects the
// parsing mode — it is read before the body, is not itself
// authenticated, and needs no authentication: every frame below
// is authenticated under the session key, so a request whose
// header was flipped in transit simply fails verification under
// whichever mode the header selects. A request without the
// header is a message-mode request, byte for byte as before.
//
// A stream body, in either direction, is:
//
//	preamble := seq uint64, big-endian (8 bytes)
//	frame*
//
// The preamble carries the request sequence the stream belongs
// to (for a response, the sequence of the request it answers),
// in the clear, exactly like the message envelope's Seq field:
// it is authenticated by every frame, whose nonce and
// additional data are bound to it, so a rewritten preamble makes
// every frame fail.
//
// A frame is a plaintext header followed by one AES-256-GCM
// ciphertext under the session key:
//
//	header     := flags byte || ciphertext length uint32, big-endian (5 bytes)
//	flags      := bit 0 (0x01) set on the final frame; all other bits zero
//	ciphertext := GCM seal of one plaintext chunk, tag included
//
// There is exactly one encryption layer: the encryption unit is
// the frame, not the whole body. The header is framing only, in
// the clear like a TLS record header; it is also fed to GCM as
// part of the additional data, so a rewritten length or final
// flag fails the frame's tag. The nonce of frame i is derived,
// never transmitted: HMAC-SHA256 over the session key of a
// domain separator, the direction byte, the stream sequence and
// i, truncated to the GCM nonce size. The additional data is the
// base additional data of the corresponding message-mode
// operation (requestAD for requests, sequenceAD for responses),
// extended with the direction byte, i and the frame header.
// Frames are therefore bound to their stream, their direction,
// their position and their finality: a tampered, reordered,
// duplicated or cross-stream frame does not open, and a stream
// whose final frame never arrives is incomplete and refused as
// a whole — a reader reports the plaintext of the frames that
// verified, then an error, never a clean end of stream.
//
// The gateway verifies a request frame before the frame's
// plaintext is forwarded, so unverified bytes never reach the
// business logic; a frame that fails verification breaks the
// stream at that point, exactly like a client disconnecting
// mid-request in the plugin hop.
const StreamHeader = "X-Envelope-Stream"

// streamHeaderValue is the only value of StreamHeader that
// declares a stream. Any other value is a malformed declaration
// and refused; an absent header selects the message mode.
const streamHeaderValue = "1"

// streamDirection separates the two directions of a stream in
// nonce derivation and additional data: request frames and
// response frames of the same request sequence never share a
// nonce or an authentication context.
type streamDirection byte

const (
	streamRequest  streamDirection = 0x01
	streamResponse streamDirection = 0x02
)

// streamPreambleSize is the length of the stream preamble: the
// stream's sequence number as a big-endian uint64.
const streamPreambleSize = 8

// streamFrameHeaderSize is the length of a frame header: one
// flags byte and a big-endian uint32 ciphertext length.
const streamFrameHeaderSize = 5

// streamFinalFlag is the frame header flag marking the last
// frame of a stream.
const streamFinalFlag = 0x01

// maxStreamFrameCiphertext bounds one frame's ciphertext,
// header length field included in the bound's judgement: a
// length outside [tag size, this bound] is refused before any
// allocation, so a hostile length prefix cannot force a large
// read. The plaintext of a frame is at most this minus the GCM
// tag size.
const maxStreamFrameCiphertext = 1 << 20

// streamChunkSize is the plaintext chunk a pull-style stream
// producer seals per frame: one read of the source becomes one
// frame, so a producer that writes in pieces streams in the
// same pieces.
const streamChunkSize = 32 << 10

// ErrStreamTruncated reports a stream that ended — cleanly at
// the transport level or mid-frame — before its final frame
// arrived. It is an error, never io.EOF: a truncated stream is
// refused as a whole, not read as a shorter complete stream.
var ErrStreamTruncated = errors.New("appgw: envelope stream ended before its final frame")

// streamNonce derives the GCM nonce of frame index in the
// stream with the given direction and sequence.
func streamNonce(key []byte, dir streamDirection, seq, index uint64) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("ratls-envelope-stream-nonce-v1"))
	_, _ = mac.Write([]byte{byte(dir)})
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], seq)
	_, _ = mac.Write(b[:])
	binary.BigEndian.PutUint64(b[:], index)
	_, _ = mac.Write(b[:])
	return mac.Sum(nil)[:12]
}

// streamFrameAD is the GCM additional data of one frame: the
// stream's base additional data, the direction, the frame index
// and the frame's own header bytes.
func streamFrameAD(baseAD []byte, dir streamDirection, index uint64, header []byte) []byte {
	ad := make([]byte, 0, len(baseAD)+1+8+len(header))
	ad = append(ad, baseAD...)
	ad = append(ad, byte(dir))
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], index)
	ad = append(ad, b[:]...)
	ad = append(ad, header...)
	return ad
}

// sealStreamFrame seals one frame and returns its wire form,
// header followed by ciphertext.
func sealStreamFrame(gcm cipher.AEAD, key []byte, dir streamDirection, seq uint64, baseAD []byte, index uint64, plaintext []byte, final bool) ([]byte, error) {
	ctLen := len(plaintext) + gcm.Overhead()
	if ctLen > maxStreamFrameCiphertext {
		return nil, fmt.Errorf("appgw: stream frame of %d plaintext bytes exceeds the frame bound", len(plaintext))
	}
	header := make([]byte, streamFrameHeaderSize)
	if final {
		header[0] = streamFinalFlag
	}
	binary.BigEndian.PutUint32(header[1:], uint32(ctLen))
	ad := streamFrameAD(baseAD, dir, index, header)
	ct := gcm.Seal(nil, streamNonce(key, dir, seq, index), plaintext, ad)
	return append(header, ct...), nil
}

// openStreamFrame opens one frame in wire form and returns its
// plaintext and final flag.
func openStreamFrame(gcm cipher.AEAD, key []byte, dir streamDirection, seq uint64, baseAD []byte, index uint64, frame []byte) ([]byte, bool, error) {
	if len(frame) < streamFrameHeaderSize+gcm.Overhead() {
		return nil, false, fmt.Errorf("appgw: stream frame of %d bytes is too short", len(frame))
	}
	header := frame[:streamFrameHeaderSize]
	if header[0]&^streamFinalFlag != 0 {
		return nil, false, fmt.Errorf("appgw: stream frame carries unknown flags %#x", header[0])
	}
	ctLen := int(binary.BigEndian.Uint32(header[1:]))
	if ctLen != len(frame)-streamFrameHeaderSize {
		return nil, false, fmt.Errorf("appgw: stream frame length field %d does not match the frame's %d bytes", ctLen, len(frame)-streamFrameHeaderSize)
	}
	ad := streamFrameAD(baseAD, dir, index, header)
	plain, err := gcm.Open(nil, streamNonce(key, dir, seq, index), frame[streamFrameHeaderSize:], ad)
	if err != nil {
		return nil, false, fmt.Errorf("appgw: stream frame %d does not verify: %w", index, err)
	}
	return plain, header[0]&streamFinalFlag != 0, nil
}

// StreamWriter seals a stream into an io.Writer, preamble first.
// Each Write is sealed as one frame (a Write larger than the
// frame bound is split into several frames); Close writes the
// final frame, an empty one unless a Write is still pending —
// Writes never pend, so the final frame is always empty, the
// same end-of-stream shape the plugin hop uses. A Write of zero
// bytes writes no frame.
type StreamWriter struct {
	w      io.Writer
	gcm    cipher.AEAD
	key    []byte
	dir    streamDirection
	seq    uint64
	baseAD []byte
	index  uint64
	closed bool
}

func newStreamWriter(w io.Writer, key []byte, dir streamDirection, seq uint64, baseAD []byte) (*StreamWriter, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	var pre [streamPreambleSize]byte
	binary.BigEndian.PutUint64(pre[:], seq)
	if _, err := w.Write(pre[:]); err != nil {
		return nil, err
	}
	return &StreamWriter{w: w, gcm: gcm, key: key, dir: dir, seq: seq, baseAD: baseAD}, nil
}

// SealRequestStream starts a request stream into w: the frames
// are bound to the request's sequence, method and target exactly
// as SealRequest binds a message envelope.
func SealRequestStream(w io.Writer, key []byte, seq uint64, method, target string) (*StreamWriter, error) {
	return newStreamWriter(w, key, streamRequest, seq, requestAD(seq, method, target))
}

// SealResponseStream starts a response stream into w, under the
// sequence of the request it answers, as SealResponse does.
func SealResponseStream(w io.Writer, key []byte, seq uint64) (*StreamWriter, error) {
	return newStreamWriter(w, key, streamResponse, seq, sequenceAD(seq))
}

// Write seals p as one or more non-final frames.
func (s *StreamWriter) Write(p []byte) (int, error) {
	if s.closed {
		return 0, errors.New("appgw: write on a closed envelope stream")
	}
	total := len(p)
	for len(p) > 0 {
		chunk := p
		if max := maxStreamFrameCiphertext - s.gcm.Overhead(); len(chunk) > max {
			chunk = chunk[:max]
		}
		if err := s.frame(chunk, false); err != nil {
			return total - len(p), err
		}
		p = p[len(chunk):]
	}
	return total, nil
}

// Close writes the stream's final frame. It is idempotent:
// closing an already closed stream is not an error.
func (s *StreamWriter) Close() error {
	if s.closed {
		return nil
	}
	s.closed = true
	return s.frame(nil, true)
}

func (s *StreamWriter) frame(plaintext []byte, final bool) error {
	wire, err := sealStreamFrame(s.gcm, s.key, s.dir, s.seq, s.baseAD, s.index, plaintext, final)
	if err != nil {
		return err
	}
	if _, err := s.w.Write(wire); err != nil {
		return err
	}
	s.index++
	return nil
}

// StreamReader opens a stream from an io.Reader. ReadFrame
// returns one frame's verified plaintext at a time; Read serves
// the concatenation of the frames' plaintext as an ordinary
// byte stream. In both, plaintext is released only after its
// frame verified, and the end of the stream is reported only
// once the final frame has been seen: an underlying end of
// stream before that is ErrStreamTruncated.
type StreamReader struct {
	r      io.Reader
	gcm    cipher.AEAD
	key    []byte
	dir    streamDirection
	seq    uint64
	baseAD []byte
	index  uint64
	cur    []byte // verified plaintext of the current frame, not yet served
	final  bool   // the final frame has been read
	err    error  // sticky terminal error
}

func newStreamReader(r io.Reader, key []byte, dir streamDirection, baseAD func(seq uint64) []byte) (uint64, *StreamReader, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return 0, nil, err
	}
	var pre [streamPreambleSize]byte
	if _, err := io.ReadFull(r, pre[:]); err != nil {
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return 0, nil, ErrStreamTruncated
		}
		return 0, nil, err
	}
	seq := binary.BigEndian.Uint64(pre[:])
	return seq, &StreamReader{r: r, gcm: gcm, key: key, dir: dir, seq: seq, baseAD: baseAD(seq)}, nil
}

// OpenRequestStream reads a request stream's preamble from r and
// returns its sequence and a reader over its frames. The frames
// are required to be bound to the given method and target, as
// OpenRequest requires of a message envelope.
func OpenRequestStream(r io.Reader, key []byte, method, target string) (uint64, *StreamReader, error) {
	return newStreamReader(r, key, streamRequest, func(seq uint64) []byte {
		return requestAD(seq, method, target)
	})
}

// OpenResponseStream reads a response stream's preamble from r
// and returns the sequence of the request it answers and a
// reader over its frames.
func OpenResponseStream(r io.Reader, key []byte) (uint64, *StreamReader, error) {
	return newStreamReader(r, key, streamResponse, sequenceAD)
}

// ReadFrame reads and verifies the next frame and returns its
// plaintext and whether it is the stream's final frame. After
// the final frame, ReadFrame reports io.EOF.
func (s *StreamReader) ReadFrame() ([]byte, bool, error) {
	if s.err != nil {
		return nil, false, s.err
	}
	if s.final {
		return nil, false, io.EOF
	}
	plain, final, err := s.nextFrame()
	if err != nil {
		s.err = err
		return nil, false, err
	}
	return plain, final, nil
}

func (s *StreamReader) nextFrame() ([]byte, bool, error) {
	header := make([]byte, streamFrameHeaderSize)
	if _, err := io.ReadFull(s.r, header); err != nil {
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return nil, false, ErrStreamTruncated
		}
		return nil, false, err
	}
	if header[0]&^streamFinalFlag != 0 {
		return nil, false, fmt.Errorf("appgw: stream frame carries unknown flags %#x", header[0])
	}
	ctLen := int(binary.BigEndian.Uint32(header[1:]))
	if ctLen < s.gcm.Overhead() || ctLen > maxStreamFrameCiphertext {
		return nil, false, fmt.Errorf("appgw: stream frame length %d is outside the frame bound", ctLen)
	}
	frame := make([]byte, streamFrameHeaderSize+ctLen)
	copy(frame, header)
	if _, err := io.ReadFull(s.r, frame[streamFrameHeaderSize:]); err != nil {
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return nil, false, ErrStreamTruncated
		}
		return nil, false, err
	}
	plain, final, err := openStreamFrame(s.gcm, s.key, s.dir, s.seq, s.baseAD, s.index, frame)
	if err != nil {
		return nil, false, err
	}
	s.index++
	s.final = final
	return plain, final, nil
}

// Read serves the stream's plaintext as a byte stream. It
// returns io.EOF only after the final frame's plaintext has
// been served in full; a stream that ends early reports
// ErrStreamTruncated (or the frame's verification error) once
// the verified plaintext before it has been served.
func (s *StreamReader) Read(p []byte) (int, error) {
	for len(s.cur) == 0 {
		if s.err != nil {
			return 0, s.err
		}
		if s.final {
			return 0, io.EOF
		}
		plain, _, err := s.ReadFrame()
		if err != nil {
			return 0, err
		}
		s.cur = plain
	}
	n := copy(p, s.cur)
	s.cur = s.cur[n:]
	return n, nil
}

// streamSealer is the pull form of a StreamWriter: an io.Reader
// that emits a stream's wire form while reading plaintext from a
// source reader. One read of the source becomes one frame, so
// the frame boundaries follow the producer's own writes; the
// final frame follows the source's end of stream. A source
// error ends the wire form without a final frame, so the
// receiving side refuses the stream as truncated.
type streamSealer struct {
	src     io.Reader
	gcm     cipher.AEAD
	key     []byte
	dir     streamDirection
	seq     uint64
	baseAD  []byte
	index   uint64
	out     []byte // wire bytes produced but not yet served
	started bool
	done    bool // the final frame has been produced
	srcErr  error
	buf     []byte
}

func newStreamSealer(src io.Reader, key []byte, dir streamDirection, seq uint64, baseAD []byte) (io.Reader, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	return &streamSealer{src: src, gcm: gcm, key: key, dir: dir, seq: seq, baseAD: baseAD, buf: make([]byte, streamChunkSize)}, nil
}

// SealRequestStreamReader returns a reader emitting the wire
// form of a request stream whose plaintext is read from src,
// bound to the request's sequence, method and target.
func SealRequestStreamReader(src io.Reader, key []byte, seq uint64, method, target string) (io.Reader, error) {
	return newStreamSealer(src, key, streamRequest, seq, requestAD(seq, method, target))
}

// SealResponseStreamReader returns a reader emitting the wire
// form of a response stream whose plaintext is read from src,
// under the sequence of the request it answers.
func SealResponseStreamReader(src io.Reader, key []byte, seq uint64) (io.Reader, error) {
	return newStreamSealer(src, key, streamResponse, seq, sequenceAD(seq))
}

func (s *streamSealer) Read(p []byte) (int, error) {
	for len(s.out) == 0 {
		if s.done {
			if s.srcErr != nil {
				return 0, s.srcErr
			}
			return 0, io.EOF
		}
		if err := s.produce(); err != nil {
			return 0, err
		}
	}
	n := copy(p, s.out)
	s.out = s.out[n:]
	return n, nil
}

// produce emits the next piece of the wire form into out: the
// preamble first, then one frame per source read, then the
// final frame at the source's end.
func (s *streamSealer) produce() error {
	if !s.started {
		s.started = true
		var pre [streamPreambleSize]byte
		binary.BigEndian.PutUint64(pre[:], s.seq)
		s.out = pre[:]
		return nil
	}
	n, err := s.src.Read(s.buf)
	if n > 0 {
		wire, serr := sealStreamFrame(s.gcm, s.key, s.dir, s.seq, s.baseAD, s.index, s.buf[:n], false)
		if serr != nil {
			return serr
		}
		s.index++
		s.out = wire
		if err != nil && err != io.EOF {
			s.srcErr = err
			s.done = true
		}
		return nil
	}
	if err == nil {
		// A source read of (0, nil): produce nothing and let
		// Read call produce again.
		return nil
	}
	s.done = true
	if err != io.EOF {
		s.srcErr = err
		return nil
	}
	wire, serr := sealStreamFrame(s.gcm, s.key, s.dir, s.seq, s.baseAD, s.index, nil, true)
	if serr != nil {
		return serr
	}
	s.index++
	s.out = wire
	return nil
}
