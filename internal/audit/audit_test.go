package audit

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestWriterAppendsJSONLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a", "audit.jsonl")
	w, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = w.Write(Event{Proto: "postgres", Caller: "app_rw", Fields: []string{"public.users.email"}, Decrypted: 3})
		}()
	}
	wg.Wait()
	_ = w.Close()
	st, _ := os.Stat(path)
	if st.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v", st.Mode().Perm())
	}
	f, _ := os.Open(path)
	defer f.Close()
	sc := bufio.NewScanner(f)
	n := 0
	for sc.Scan() {
		var ev Event
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			t.Fatalf("line %d: %v", n, err)
		}
		if ev.Time.IsZero() || ev.Decrypted != 3 {
			t.Fatalf("bad event %+v", ev)
		}
		n++
	}
	if n != 50 {
		t.Fatalf("lines = %d", n)
	}
}

func TestNilWriter(t *testing.T) {
	w, err := Open("")
	if err != nil || w != nil {
		t.Fatal("empty path should disable")
	}
	if err := w.Write(Event{}); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
}
