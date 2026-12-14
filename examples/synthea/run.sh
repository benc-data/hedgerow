#!/usr/bin/env bash
# Real-world test: Synthea's 1,171 synthetic patients (and 400k clinical rows)
# behind Hedgerow. Needs Docker. KEEP=1 leaves the stack running to explore:
#   front desk through Hedgerow  http://127.0.0.1:8100
#   front desk on plaintext copy http://127.0.0.1:8101
#   pgweb as the analyst         http://127.0.0.1:8081
set -euo pipefail
cd "$(dirname "$0")"

DATA_URL=https://synthetichealth.github.io/synthea-sample-data/downloads/synthea_sample_data_csv_apr2020.zip
if docker compose version >/dev/null 2>&1; then DC="docker compose"; else DC="docker-compose"; fi
dc() { $DC "$@"; }
tools() { dc run --rm -T tools "$@"; }
cli() { dc run --rm -T cli "$@"; }

FAILED=0
step() { printf '\n== %s ==\n' "$*"; }
pass() { printf '  PASS %s\n' "$*"; }
fail() { printf '  FAIL %s\n' "$*"; FAILED=1; }
show() { sed 's/^/    /'; }
cleanup() { [ "${KEEP:-0}" = 1 ] || dc --profile proxy --profile tools down -v --remove-orphans >/dev/null 2>&1 || true; }
trap cleanup EXIT

step "0. Download Synthea data, build images, reset the stack"
mkdir -p .data results
if [ ! -f .data/csv/patients.csv ]; then
  curl -fsSL -o .data/synthea.zip "$DATA_URL"
  unzip -qo .data/synthea.zip -d .data
fi
dc --profile proxy --profile tools down -v --remove-orphans >/dev/null 2>&1 || true
dc --profile proxy --profile tools build -q
docker image prune -f >/dev/null   # rebuilds leave untagged layers behind; don't let them pile up
rm -f results/*.md results/*.json

step "1. Load the data into PostgreSQL as an existing system would hold it (plaintext)"
dc up -d --wait postgres
tools python load.py /data/csv 'postgresql://postgres:postgres@postgres:5432/{db}' | show
cli keygen --provider local --out /secrets/root.key | show

step "2. Migrate the clinic database: scan, prepare, backfill, verify"
cli scan --sample 1000 --out /var/lib/hedgerow/hedgerow.draft.yaml --force --pg-upstream postgres:5432 | show
dc run --rm -T --entrypoint cat cli /var/lib/hedgerow/hedgerow.draft.yaml | sed -n '/tables:/,$p' | show
cli prepare | show
dc --profile proxy up -d --wait proxy
t0=$(date +%s)
cli backfill --batch 500 | tail -n 12 | show
echo "    backfill took $(( $(date +%s) - t0 ))s"
VERIFY=$(cli verify --sample 1171)
show <<<"$VERIFY"
if grep -q ' OK' <<<"$VERIFY" && ! grep -q FAILED <<<"$VERIFY"; then pass "verify"; else fail "verify"; fi

leakcheck() {  # leakcheck LABEL FILE: no protected source value may appear in FILE (under .data/)
  # GNU grep (in the tools image) matches thousands of fixed strings at once; BSD grep is far slower.
  local n
  n=$(tools grep -F -c -f /data/patterns.txt "/data/$2" || true)
  if [ "$n" = 0 ]; then pass "$1: none of $(wc -l < .data/patterns.txt | tr -d ' ') protected values present"
  else fail "$1: $n lines contain protected values"; tools sh -c "grep -F -o -f /data/patterns.txt '/data/$2' | sort | uniq -c | sort -rn | head -5" | show; fi
}

step "3. The database at rest holds no protected value"
tools python patterns.py /data/csv/patients.csv > .data/patterns.txt
tools python patterns.py /data/csv/patients.csv --all 2>/dev/null > .data/patterns-all.txt
dc exec -T postgres pg_dump -U postgres --data-only -t patients clinic > .data/clinic-patients.sql
n=$(tools grep -F -c -f /data/patterns-all.txt /data/clinic-patients.sql || true)
if [ "$n" = 0 ]; then pass "patients table: none of $(wc -l < .data/patterns-all.txt | tr -d ' ') protected values present (strict, nothing skipped)"
else fail "patients table: $n rows contain protected values"; fi
dc exec -T postgres pg_dump -U postgres --data-only clinic > .data/clinic.sql
dc exec -T postgres pg_dump -U postgres --data-only ref > .data/ref.sql
leakcheck "pg_dump clinic ($(du -h .data/clinic.sql | cut -f1 | tr -d ' '))" clinic.sql
if tools grep -F -q -f /data/patterns.txt /data/ref.sql; then pass "control: the plaintext ref dump does contain them"; else fail "control: ref dump"; fi

step "4. Warehouse queries as the analyst: direct (plaintext ref) vs through Hedgerow (clinic)"
if tools python warehouse.py | show; then pass "warehouse suite"; else fail "warehouse suite"; fi

step "5. Front-desk UI and pgweb"
dc --profile proxy up -d --wait ui ui-direct pgweb
if tools python uitest.py | show; then pass "UI suite"; else fail "UI suite"; fi

step "6. Logs and audit trail hold no protected value"
dc logs --no-color proxy > .data/proxy.log 2>&1
dc logs --no-color ui pgweb > .data/apps.log 2>&1
dc exec -T proxy cat /var/lib/hedgerow/audit.jsonl > .data/audit.jsonl
leakcheck "proxy log ($(wc -l < .data/proxy.log | tr -d ' ') lines)" proxy.log
leakcheck "audit log ($(wc -l < .data/audit.jsonl | tr -d ' ') entries)" audit.jsonl
grep -c '"level":"WARN"\|level=WARN' .data/proxy.log | sed 's/^/    proxy warnings: /' || true
n=$(tools grep -F -c -f /data/patterns.txt /data/apps.log || true)
echo "    note: the app and pgweb logs (not Hedgerow's) contain protected values on $n lines, e.g. search URLs"

echo
if [ "$FAILED" = 0 ]; then echo "All real-world checks passed. Results: examples/synthea/results/"; else echo "Some checks failed."; exit 1; fi
