// Package alert delivers security alerts without blocking the query path.
// Events carry names and identifiers only, never values.
package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/benc-data/hedgerow/internal/brand"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"
)

// Kinds of alerts.
const (
	KindCanary    = "canary_read"
	KindRateLimit = "decrypt_rate_limit"
	KindTamper    = "tampered_ciphertext"
)

// Event is one alert.
type Event struct {
	Kind        string    `json:"kind"`
	Time        time.Time `json:"time"`
	Proto       string    `json:"proto"`
	Caller      string    `json:"caller"`
	User        string    `json:"user"`
	ClientAddr  string    `json:"client_addr"`
	Namespace   string    `json:"namespace"`
	Field       string    `json:"field"`
	Fingerprint string    `json:"statement_fingerprint"`
	Action      string    `json:"action"`
}

// Text renders the Slack message line.
func (e Event) Text() string {
	return fmt.Sprintf("%s %s: caller=%s user=%s client=%s field=%s.%s statement=%s action=%s at %s",
		brand.Name, e.Kind, e.Caller, e.User, e.ClientAddr, e.Namespace, e.Field, e.Fingerprint, e.Action, e.Time.Format(time.RFC3339Nano))
}

// Sink receives alerts.
type Sink interface {
	Send(ctx context.Context, ev Event) error
}

// Webhook posts Slack-compatible JSON: {"text": "...", "event": {...}}.
type Webhook struct {
	URL    string
	Client *http.Client
}

// defaultClient does not follow redirects: a redirect could carry the
// request, and a token in its URL path or query, to another host.
var defaultClient = &http.Client{
	Timeout:       5 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// Send implements Sink.
func (w *Webhook) Send(ctx context.Context, ev Event) error {
	body, err := json.Marshal(struct {
		Text  string `json:"text"`
		Event Event  `json:"event"`
	}{ev.Text(), ev})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	c := w.Client
	if c == nil {
		c = defaultClient
	}
	resp, err := c.Do(req)
	if err != nil {
		// url.Error repeats the URL, which often carries a token.
		var ue *url.Error
		if errors.As(err, &ue) {
			return fmt.Errorf("webhook request failed: %w", ue.Err)
		}
		return errors.New("webhook request failed")
	}
	// Drain a bounded amount so the connection can be reused.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook status %d", resp.StatusCode)
	}
	return nil
}

// Dispatcher queues events on a buffered channel and sends them in the
// background with retries. It also logs every event.
type Dispatcher struct {
	ch      chan Event
	sinks   []Sink
	log     *slog.Logger
	dropped atomic.Int64
	retries []time.Duration
	wg      sync.WaitGroup
	once    sync.Once
}

// NewDispatcher starts the background sender.
func NewDispatcher(log *slog.Logger, sinks ...Sink) *Dispatcher {
	d := &Dispatcher{
		ch:      make(chan Event, 1024),
		sinks:   sinks,
		log:     log,
		retries: []time.Duration{100 * time.Millisecond, 500 * time.Millisecond, 2 * time.Second},
	}
	d.wg.Add(1)
	go d.run()
	return d
}

// Emit queues ev without blocking. A full queue drops the event and counts it.
func (d *Dispatcher) Emit(ev Event) {
	if d == nil {
		return
	}
	if ev.Time.IsZero() {
		ev.Time = time.Now().UTC()
	}
	d.log.Warn("alert", "kind", ev.Kind, "caller", ev.Caller, "user", ev.User, "client", ev.ClientAddr,
		"namespace", ev.Namespace, "field", ev.Field, "fingerprint", ev.Fingerprint, "action", ev.Action)
	select {
	case d.ch <- ev:
	default:
		d.dropped.Add(1)
		d.log.Error("alert queue full; alert dropped", "kind", ev.Kind)
	}
}

// Dropped returns how many alerts were dropped.
func (d *Dispatcher) Dropped() int64 { return d.dropped.Load() }

func (d *Dispatcher) run() {
	defer d.wg.Done()
	for ev := range d.ch {
		for _, s := range d.sinks {
			d.deliver(s, ev)
		}
	}
}

func (d *Dispatcher) deliver(s Sink, ev Event) {
	for attempt := 0; ; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := s.Send(ctx, ev)
		cancel()
		if err == nil {
			return
		}
		if attempt >= len(d.retries) {
			d.log.Error("alert delivery failed", "kind", ev.Kind, "err", err)
			return
		}
		time.Sleep(d.retries[attempt])
	}
}

// Close flushes queued events and stops the sender.
func (d *Dispatcher) Close() {
	if d == nil {
		return
	}
	d.once.Do(func() { close(d.ch) })
	d.wg.Wait()
}
