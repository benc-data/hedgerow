// Command alert-sink is a tiny webhook receiver for the Hedgerow demo. It
// prints every POST body it receives and serves the most recent ones at
// GET /events. It is not a production alert sink.
package main

import (
	"encoding/json"
	"flag"
	"io"
	"log"
	"net/http"
	"sync"
	"time"
)

type received struct {
	At   time.Time       `json:"received_at"`
	Body json.RawMessage `json:"body"`
}

func main() {
	// Demo receiver: it logs whole alert bodies, so it listens on loopback
	// unless told otherwise.
	addr := flag.String("listen", "127.0.0.1:8080", "listen address")
	flag.Parse()

	var mu sync.Mutex
	var events []received

	mux := http.NewServeMux()
	mux.HandleFunc("POST /hook", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			http.Error(w, "read error", http.StatusBadRequest)
			return
		}
		if !json.Valid(body) {
			body, _ = json.Marshal(string(body))
		}
		ev := received{At: time.Now().UTC(), Body: body}
		mu.Lock()
		events = append(events, ev)
		if len(events) > 200 {
			events = events[len(events)-200:]
		}
		mu.Unlock()
		log.Printf("alert received: %s", body)
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /events", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		out := append([]received(nil), events...)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	})
	mux.HandleFunc("DELETE /events", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		events = nil
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })

	srv := &http.Server{Addr: *addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Printf("alert-sink listening on %s", *addr)
	log.Fatal(srv.ListenAndServe())
}
