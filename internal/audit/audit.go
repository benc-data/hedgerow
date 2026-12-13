// Package audit writes one JSON line per statement that decrypted anything.
// Events have no field that can hold a protected value.
package audit

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Event is one audit record. It holds names and counts only.
type Event struct {
	Time        time.Time `json:"time"`
	Proto       string    `json:"proto"`
	Caller      string    `json:"caller"`
	User        string    `json:"user"`
	ClientAddr  string    `json:"client_addr"`
	Database    string    `json:"database"`
	Namespaces  []string  `json:"namespaces"`
	Fields      []string  `json:"fields"`
	Decrypted   int       `json:"values_decrypted"`
	CanaryHits  int       `json:"canary_hits"`
	Blocked     bool      `json:"blocked,omitempty"`
	Fingerprint string    `json:"statement_fingerprint"`
}

// Writer appends events to a file. A nil *Writer discards events.
type Writer struct {
	mu  sync.Mutex
	w   io.Writer
	enc *json.Encoder
	c   io.Closer
}

// Open opens path for appending with mode 0600. "-" writes to stderr and an
// empty path disables auditing.
func Open(path string) (*Writer, error) {
	switch path {
	case "":
		return nil, nil
	case "-":
		return New(os.Stderr), nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, fmt.Errorf("audit dir: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("audit log: %w", err)
	}
	w := New(f)
	w.c = f
	return w, nil
}

// New writes events to w.
func New(w io.Writer) *Writer { return &Writer{w: w, enc: json.NewEncoder(w)} }

// Write appends one event.
func (w *Writer) Write(ev Event) error {
	if w == nil {
		return nil
	}
	if ev.Time.IsZero() {
		ev.Time = time.Now().UTC()
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.enc.Encode(ev)
}

// Close closes the underlying file.
func (w *Writer) Close() error {
	if w == nil || w.c == nil {
		return nil
	}
	return w.c.Close()
}
