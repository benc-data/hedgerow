SHELL := /bin/bash
GO ?= go
BIN := bin
export CGO_ENABLED := 1

.PHONY: build test lint keygen demo integration fuzz leaktest bench clean compose-up compose-down

build:
	$(GO) build -o $(BIN)/hedgerow-proxy ./cmd/hedgerow-proxy
	$(GO) build -o $(BIN)/hedgerow ./cmd/hedgerow
	$(GO) build -o $(BIN)/alert-sink ./cmd/alert-sink

test:
	$(GO) test -race -count=1 ./internal/... ./cmd/...

lint:
	golangci-lint run ./...

# Writes a local root key outside version control (secrets/ is git-ignored).
keygen: build
	@mkdir -p secrets
	@if [ -f secrets/root.key ]; then echo "secrets/root.key already exists; not overwriting"; \
	else $(BIN)/hedgerow keygen --provider local --out secrets/root.key; fi

integration:
	$(GO) test -tags integration -count=1 -timeout 20m ./test/integration/...

FUZZTIME ?= 60s
fuzz:
	$(GO) test ./internal/crypto -run '^$$' -fuzz FuzzParseEnvelope -fuzztime $(FUZZTIME)
	$(GO) test ./internal/mongo -run '^$$' -fuzz FuzzParseOpMsg -fuzztime $(FUZZTIME)
	$(GO) test ./internal/mongo -run '^$$' -fuzz FuzzLegacyQuery -fuzztime $(FUZZTIME)
	$(GO) test ./internal/pg -run '^$$' -fuzz FuzzAnalyze -fuzztime $(FUZZTIME)
	$(GO) test ./internal/pg -run '^$$' -fuzz FuzzPGWire -fuzztime $(FUZZTIME)

leaktest:
	$(GO) test -tags integration -count=1 -timeout 20m -run TestLeak ./test/integration/...

demo:
	./demo/demo.sh

bench:
	./demo/bench.sh

compose-up:
	docker compose -f deploy/docker-compose.yml up -d --build

compose-down:
	docker compose -f deploy/docker-compose.yml down -v

clean:
	rm -rf $(BIN)
