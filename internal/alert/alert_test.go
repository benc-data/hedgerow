package alert

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestWebhookDeliveryWithRetry(t *testing.T) {
	var calls atomic.Int32
	got := make(chan map[string]any, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		b, _ := io.ReadAll(r.Body)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		got <- m
	}))
	defer srv.Close()

	d := NewDispatcher(slog.New(slog.NewJSONHandler(io.Discard, nil)), &Webhook{URL: srv.URL})
	d.retries = []time.Duration{10 * time.Millisecond}
	start := time.Now()
	d.Emit(Event{Kind: KindCanary, Caller: "app_rw", Namespace: "public.users", Field: "email", Fingerprint: "abc", Action: "alert"})
	select {
	case m := <-got:
		text, _ := m["text"].(string)
		if !strings.Contains(text, "canary_read") || !strings.Contains(text, "public.users.email") {
			t.Fatalf("text = %q", text)
		}
		if _, ok := m["event"].(map[string]any); !ok {
			t.Fatal("missing structured event")
		}
		if time.Since(start) > time.Second {
			t.Fatal("alert took more than one second")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no delivery")
	}
	d.Close()
}

func TestEmitNeverBlocks(t *testing.T) {
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-block }))
	defer srv.Close()
	defer close(block)
	d := NewDispatcher(slog.New(slog.NewJSONHandler(io.Discard, nil)), &Webhook{URL: srv.URL, Client: &http.Client{Timeout: 50 * time.Millisecond}})
	d.retries = nil
	start := time.Now()
	for i := 0; i < 5000; i++ {
		d.Emit(Event{Kind: KindCanary})
	}
	if time.Since(start) > time.Second {
		t.Fatal("Emit blocked")
	}
	if d.Dropped() == 0 {
		t.Fatal("expected drops when the queue is full")
	}
}

// Phase 2 finding: delivery errors quoted the webhook URL, which often
// carries a secret token, into the proxy log.
func TestWebhookErrorOmitsURL(t *testing.T) {
	w := &Webhook{URL: "http://127.0.0.1:1/hook?token=s3cr3t-token"}
	err := w.Send(context.Background(), Event{Kind: "canary_read"})
	if err == nil {
		t.Fatal("expected an error")
	}
	if strings.Contains(err.Error(), "s3cr3t-token") || strings.Contains(err.Error(), "127.0.0.1:1/hook") {
		t.Fatalf("URL in error: %v", err)
	}
}

// TestWebhookDoesNotFollowRedirects: a redirect could carry the request (and
// a token in the URL) to another host.
func TestWebhookDoesNotFollowRedirects(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere.Add(1) }))
	defer other.Close()
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/steal", http.StatusTemporaryRedirect)
	}))
	defer hook.Close()
	err := (&Webhook{URL: hook.URL + "/hook?token=s3cr3t-token"}).Send(context.Background(), Event{Kind: "canary_read"})
	if err == nil || !strings.Contains(err.Error(), "307") {
		t.Fatalf("redirect should fail with its status, got %v", err)
	}
	if elsewhere.Load() != 0 {
		t.Fatal("webhook followed the redirect to another host")
	}
}
