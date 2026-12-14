package main

import "testing"

func TestLoopbackAddr(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1:6432": true, "localhost:6432": true, "[::1]:6432": true,
		":6432": false, "0.0.0.0:6432": false, "10.0.0.5:6432": false, "db:5432": false,
	} {
		if got := loopbackAddr(addr); got != want {
			t.Errorf("%s: got %v", addr, got)
		}
	}
}

func TestUpstreamHost(t *testing.T) {
	for u, want := range map[string]string{
		"db:5432":                              "db:5432",
		"mongodb://user:p@ss@127.0.0.1:27017/": "127.0.0.1:27017",
		"mongodb://mongo:27017/?replicaSet=rs": "mongo:27017",
		"mongodb://a:27017,b:27017/":           "a:27017",
	} {
		if got := upstreamHost(u); got != want {
			t.Errorf("%s: got %q, want %q", u, got, want)
		}
	}
}
