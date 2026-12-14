// Command mongobench is the MongoDB half of demo/bench.sh: each client
// repeatedly inserts a customer and finds it again by email, and the tool
// prints transactions per second and p50/p95 latency of each pair.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"sort"
	"sync"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

func main() {
	uri := flag.String("uri", "", "MongoDB URI (direct or through the proxy)")
	db := flag.String("db", "app", "database")
	coll := flag.String("coll", "customers", "collection")
	clients := flag.Int("clients", 16, "concurrent clients")
	dur := flag.Duration("duration", 60*time.Second, "how long to run")
	label := flag.String("label", "", "label printed with the result")
	flag.Parse()
	if *uri == "" {
		fmt.Fprintln(os.Stderr, "mongobench: -uri is required")
		os.Exit(2)
	}
	c, err := mongo.Connect(options.Client().ApplyURI(*uri).SetMaxPoolSize(uint64(*clients)))
	if err != nil {
		fmt.Fprintln(os.Stderr, "mongobench:", err)
		os.Exit(1)
	}
	defer func() { _ = c.Disconnect(context.Background()) }()
	col := c.Database(*db).Collection(*coll)

	end := time.Now().Add(*dur)
	var mu sync.Mutex
	var lat []time.Duration
	errs := 0
	var firstErr error
	var wg sync.WaitGroup
	start := time.Now()
	for w := 0; w < *clients; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var local []time.Duration
			localErrs := 0
			b := make([]byte, 8)
			for time.Now().Before(end) {
				_, _ = rand.Read(b)
				email := "bench-" + hex.EncodeToString(b) + "@bench.example.com"
				t0 := time.Now()
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				_, err := col.InsertOne(ctx, bson.D{{Key: "email", Value: email}, {Key: "full_name", Value: "Bench User"}})
				if err == nil {
					err = col.FindOne(ctx, bson.D{{Key: "email", Value: email}}).Err()
				}
				cancel()
				if err != nil {
					localErrs++
					mu.Lock()
					if firstErr == nil {
						firstErr = err
					}
					mu.Unlock()
					continue
				}
				local = append(local, time.Since(t0))
			}
			mu.Lock()
			lat = append(lat, local...)
			errs += localErrs
			mu.Unlock()
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)
	if firstErr != nil {
		fmt.Fprintln(os.Stderr, "mongobench: first error:", firstErr)
	}
	sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
	pct := func(p float64) float64 {
		if len(lat) == 0 {
			return 0
		}
		return float64(lat[int(p*float64(len(lat)-1))].Microseconds()) / 1000
	}
	fmt.Printf("%s tps=%.0f p50_ms=%.2f p95_ms=%.2f transactions=%d errors=%d\n",
		*label, float64(len(lat))/elapsed.Seconds(), pct(0.50), pct(0.95), len(lat), errs)
}
