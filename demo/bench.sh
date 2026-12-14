#!/usr/bin/env bash
# Benchmarks from SPEC.md: insert a user, then select it by email, with
# 16 clients for 60 seconds, directly and through the proxy.
#
# Default: runs against the Docker demo stack; pgbench and mongobench run
# inside the Docker network. Direct runs use the original schema (before
# `prepare`), so lookups use the original email index in both cases.
# Your own servers: set PG_DIRECT, PG_PROXY (libpq URLs), MONGO_DIRECT and
# MONGO_PROXY (mongodb URIs). The PostgreSQL target needs the demo `users`
# table and MongoDB the `app.customers` collection, both prepared by
# `hedgerow prepare`, and the proxy's caller must have no decrypt limit.
#
# DURATION (default 60) and CLIENTS (default 16) are seconds and clients.
set -euo pipefail
cd "$(dirname "$0")/.."
DURATION=${DURATION:-60}
CLIENTS=${CLIENTS:-16}
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

cat >"$TMP/bench.sql" <<'EOF'
\set n random(1, 1000000000000)
INSERT INTO users (email, full_name) VALUES ('bench-:client_id-:n@bench.example.com', 'Bench User');
SELECT full_name FROM users WHERE email = 'bench-:client_id-:n@bench.example.com';
EOF

# percentiles reads pgbench per-transaction logs (latency in µs, column 3).
percentiles() { cat "$@" | awk '{print $3}' | sort -n | awk '{a[NR]=$1} END {printf "p50_ms=%.2f p95_ms=%.2f", a[int(NR*0.50)]/1000, a[int(NR*0.95)]/1000}'; }

results=()
if [ -n "${PG_DIRECT:-}" ]; then
  for target in direct proxy; do
    url=$PG_DIRECT; [ $target = proxy ] && url=$PG_PROXY
    mkdir -p "$TMP/$target"
    out=$(pgbench -n -M simple -c "$CLIENTS" -j 4 -T "$DURATION" -f "$TMP/bench.sql" --log --log-prefix="$TMP/$target/log" "$url" 2>&1)
    tps=$(grep -o 'tps = [0-9.]*' <<<"$out" | head -1 | awk '{print $3}')
    results+=("postgres-$target tps=${tps%.*} $(percentiles "$TMP/$target"/log*)")
    echo "${results[-1]}"
  done
  for target in direct proxy; do
    uri=$MONGO_DIRECT; [ $target = proxy ] && uri=$MONGO_PROXY
    results+=("$(go run ./tools/mongobench -uri "$uri" -clients "$CLIENTS" -duration "${DURATION}s" -label "mongo-$target")")
    echo "${results[-1]}"
  done
  exit 0
fi

if docker compose version >/dev/null 2>&1; then DC="docker compose"; else DC="docker-compose"; fi
dc() { $DC -f deploy/docker-compose.yml "$@"; }
export HEDGEROW_POLICY_FILE=./hedgerow.bench.yaml
trap 'rm -rf "$TMP"; [ "${KEEP:-0}" = 1 ] || dc --profile proxy --profile tools down -v >/dev/null 2>&1' EXIT
echo "starting the stack (bench policy: no decrypt limit)"
dc --profile proxy --profile tools down -v >/dev/null 2>&1 || true
dc build -q
dc up -d --wait postgres mongo alert-sink
dc run --rm -T cli keygen --provider local --out /secrets/root.key >/dev/null
dc cp "$TMP/bench.sql" postgres:/tmp/bench.sql >/dev/null

pg_run() { # target url
  local out tps
  out=$(dc exec -T postgres sh -c "rm -rf /tmp/pgl && mkdir /tmp/pgl && pgbench -n -M simple -c $CLIENTS -j 4 -T $DURATION -f /tmp/bench.sql --log --log-prefix=/tmp/pgl/log '$2' 2>&1")
  tps=$(grep -o 'tps = [0-9.]*' <<<"$out" | head -1 | awk '{print $3}')
  dc exec -T postgres sh -c 'cat /tmp/pgl/log*' >"$TMP/$1.log"
  echo "postgres-$1 tps=${tps%.*} $(percentiles "$TMP/$1.log") $(grep -o 'number of failed transactions: [0-9]*' <<<"$out" | sed 's/number of failed transactions: /failed=/')"
}
mongo_run() { # target uri
  dc run --rm -T --entrypoint mongobench cli -uri "$2" -clients "$CLIENTS" -duration "${DURATION}s" -label "mongo-$1"
}

# Direct runs first, on the original schema (email has its unique index).
pg_run direct "postgresql://app_rw:app_rw@postgres:5432/app"
mongo_run direct "mongodb://app_rw:app_rw@mongo:27017/app?authSource=app&directConnection=true"
# Then prepare (moves uniqueness to the blind index) and run through the proxy.
dc run --rm -T cli prepare >/dev/null
dc --profile proxy up -d --wait proxy
pg_run proxy "postgresql://app_rw:app_rw@proxy:6432/app"
mongo_run proxy "mongodb://app_rw:app_rw@proxy:27018/app?authSource=app&directConnection=true"
