package clock

import (
	"io"
	"log"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// This file is the single chokepoint for the process log's
// timestamps. Every log line the process writes through the
// standard logger is stamped here, in UTC with millisecond
// precision, from the coordinated clock once one is registered
// and from the system clock before that (the uncorrected segment
// of the log; the first successful synchronisation logs the
// correction that ends it, see Clock.Sync).
//
// The writer buffers partial writes and stamps each completed
// line, so a multi-line message carries one timestamp per line
// and no line can reach the output without one.

var logSource atomic.Pointer[Clock]

// SetLogClock registers the process's coordinated clock as the
// source of log timestamps. It is called when the clock is
// constructed at startup; before any clock exists the writer
// falls back to the system clock.
func SetLogClock(c *Clock) {
	logSource.Store(c)
}

func logNow() time.Time {
	if c := logSource.Load(); c != nil {
		return c.Now()
	}
	return time.Now()
}

type lineWriter struct {
	mu  sync.Mutex
	buf []byte
	out io.Writer
}

func (w *lineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf = append(w.buf, p...)
	for {
		i := indexByte(w.buf, '\n')
		if i < 0 {
			break
		}
		line := w.buf[:i+1]
		w.buf = w.buf[i+1:]
		stamp := logNow().UTC().Format("2006/01/02 15:04:05.000 ")
		if _, err := io.WriteString(w.out, stamp+string(line)); err != nil {
			return len(p), err
		}
	}
	return len(p), nil
}

func indexByte(b []byte, c byte) int {
	for i := range b {
		if b[i] == c {
			return i
		}
	}
	return -1
}

var stdLineWriter = &lineWriter{out: os.Stderr}

// LogWriter returns the shared timestamping writer. Package
// loggers built with log.New use it so their lines carry the same
// coordinated timestamps as the default logger's.
func LogWriter() io.Writer {
	return stdLineWriter
}

func init() {
	log.SetFlags(0)
	log.SetOutput(stdLineWriter)
}
