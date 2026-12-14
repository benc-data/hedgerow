#!/usr/bin/env bash
# Hedgerow end-to-end demo. Needs only Docker (with the compose plugin).
# Runs the seven steps from SPEC.md and checks each outcome; exits non-zero
# if any check fails. KEEP=1 leaves the stack running afterwards.
set -euo pipefail
cd "$(dirname "$0")/.."

if docker compose version >/dev/null 2>&1; then DC="docker compose"; else DC="docker-compose"; fi
export DC
dc() { $DC -f deploy/docker-compose.yml "$@"; }
cli() { dc run --rm -T cli "$@"; }

bold=$'\e[1m'; green=$'\e[32m'; red=$'\e[31m'; dim=$'\e[2m'; reset=$'\e[0m'
[ -t 1 ] || { bold=; green=; red=; dim=; reset=; }
step() { printf '\n%s== %s ==%s\n' "$bold" "$*" "$reset"; }
FAILED=0
pass() { printf '%s  PASS%s %s\n' "$green" "$reset" "$*"; }
fail() { printf '%s  FAIL%s %s\n' "$red" "$reset" "$*"; FAILED=1; }
check() { local what=$1; shift; if "$@"; then pass "$what"; else fail "$what"; fi; }
# only_ciphertext DATA PATTERNS...: DATA contains envelopes and none of the
# grep patterns. DATA stays in this shell: a dump passed as one argument to a
# new process exceeds Linux's 128 KB per-argument limit.
only_ciphertext() { local data=$1; shift; ! grep -q "$@" <<<"$data" && grep -q 'enc:v1:' <<<"$data"; }
# none_of DATA PATTERNS...: DATA is non-empty and matches none of the patterns.
none_of() { local data=$1; shift; [ -n "$data" ] && ! grep -q "$@" <<<"$data"; }
show() { sed "s/^/    ${dim}/; s/\$/${reset}/" ; }

cleanup() {
  if [ "${KEEP:-0}" != 1 ]; then dc --profile proxy --profile tools down -v --remove-orphans >/dev/null 2>&1 || true; fi
}
trap cleanup EXIT

wait_http() { for _ in $(seq 1 90); do curl -fsS "$1" >/dev/null 2>&1 && return 0; sleep 1; done; echo "timeout waiting for $1"; return 1; }
psql_q() { dc exec -T postgres psql -X -At -v ON_ERROR_STOP=1 "$@"; }
mongosh_q() { dc exec -T mongo mongosh --quiet "$@"; }
now_ms() { perl -MTime::HiRes=time -e 'printf "%d\n", time * 1000'; }
export -f dc psql_q mongosh_q

PROBE_EMAIL=ada.hopper10@example.com   # seeded user 10
PROXY_PG="postgresql://%s:%s@proxy:6432/app"
PROXY_MONGO="mongodb://%s:%s@proxy:27018/app?authSource=app&directConnection=true"

# ---------------------------------------------------------------------------
# A Docker config left behind by Docker Desktop names a credential helper
# ("credsStore": "desktop") that other Docker setups such as Colima don't have,
# and every image pull then fails with "error listing credentials".
cfg="${DOCKER_CONFIG:-$HOME/.docker}/config.json"
helper=$(sed -n 's/.*"credsStore"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$cfg" 2>/dev/null | head -n 1)
if [ -n "$helper" ] && ! command -v "docker-credential-$helper" >/dev/null 2>&1; then
  echo "Your Docker config ($cfg) uses the credential helper \"$helper\", but docker-credential-$helper is not installed," >&2
  echo "so Docker cannot pull images. Remove the \"credsStore\" line from that file (or install the helper), then run make demo again." >&2
  exit 1
fi

step "0. Build images and reset the stack"
dc --profile proxy --profile tools down -v --remove-orphans >/dev/null 2>&1 || true
dc build -q
# The stack bind-mounts deploy/ files. Some Docker setups (Colima, remote hosts)
# only share part of the file system, which leaves the mounts empty.
if ! dc run --rm -T --entrypoint cat cli /etc/hedgerow/hedgerow.yaml 2>/dev/null | grep -q '^version:'; then
  echo "Docker cannot see $(pwd)/deploy: bind mounts come up empty." >&2
  echo "Clone the repository somewhere your Docker VM shares (Colima shares only your home directory by default)." >&2
  exit 1
fi

# ---------------------------------------------------------------------------
step "1. Start PostgreSQL, MongoDB, the alert sink and the app (direct); seed 1,000 users"
dc up -d --wait postgres mongo alert-sink app
wait_http http://127.0.0.1:8000/healthz
dc exec -T app python seed.py 1000 | show
cli keygen --provider local --out /secrets/root.key | show
check "app finds $PROBE_EMAIL directly" bash -c "curl -fsS 'http://127.0.0.1:8000/users/search?email=$PROBE_EMAIL' | grep -q '\"full_name\":\"Ada Hopper\"'"

# ---------------------------------------------------------------------------
step "2. scan, prepare, backfill and verify while a load script creates and reads users"
cli scan --sample 500 --out /var/lib/hedgerow/hedgerow.draft.yaml --force --pg-upstream postgres:5432 --mongo-upstream mongo:27017 | show
dc run --rm -T --entrypoint sed cli -n '1,30p' /var/lib/hedgerow/hedgerow.draft.yaml | show
check "draft policy contains no seeded value" bash -c "! dc run --rm -T --entrypoint cat cli /var/lib/hedgerow/hedgerow.draft.yaml | grep -q '@example.com'"
cli prepare | show
dc --profile proxy up -d --wait proxy
echo "    load script: creating and reading users through the proxy while backfill runs"
dc exec -T -d -e LOAD_DATABASE_URL="postgresql+psycopg://app_rw:app_rw@proxy:6432/app" \
  -e LOAD_MONGO_URL="mongodb://app_rw:app_rw@proxy:27018/app?authSource=app&directConnection=true" app python load.py
sleep 2
cli backfill --batch 200 | show
dc exec -T app touch /tmp/stop-load
for _ in $(seq 1 20); do dc exec -T app test -f /tmp/load-result && break; sleep 0.5; done
LOAD=$(dc exec -T app cat /tmp/load-result)
echo "    load script: $LOAD"
check "load script ran without errors during backfill" bash -c "grep -q 'errors=0' <<<\"\$0\" && ! grep -q 'created=0 ' <<<\"\$0\"" "$LOAD"
VERIFY=$(cli verify --sample 200)
show <<<"$VERIFY"
check "verify passes on both databases" bash -c "! grep -q FAILED <<<\"\$0\" && [ \$(grep -c ' OK' <<<\"\$0\") -ge 2 ]" "$VERIFY"

# ---------------------------------------------------------------------------
step "3. Repoint the app at the proxy (only DATABASE_URL and MONGO_URL change)"
export APP_DATABASE_URL="postgresql+psycopg://app_rw:app_rw@proxy:6432/app"
export APP_MONGO_URL="mongodb://app_rw:app_rw@proxy:27018/app?authSource=app&directConnection=true"
dc up -d --wait app
wait_http http://127.0.0.1:8000/healthz
OUT=$(curl -fsS "http://127.0.0.1:8000/users/search?email=ADA.Hopper10@Example.com")
show <<<"$OUT"
check "lookup by email works through the proxy (PostgreSQL + MongoDB)" bash -c "grep -q '\"email\":\"$PROBE_EMAIL\"' <<<\"\$0\" && grep -q '\"street\":\"10 Hedgerow Lane\"' <<<\"\$0\"" "$OUT"
NEW=$(curl -fsS -X POST http://127.0.0.1:8000/users -H 'content-type: application/json' \
  -d '{"email":"new.person@example.org","full_name":"New Person","ssn":"222-33-4444","street":"1 Proxy Way","city":"Springfield"}')
check "a user created through the proxy can be found by email" bash -c "curl -fsS 'http://127.0.0.1:8000/users/search?email=new.person@example.org' | grep -q 'New Person'"

# ---------------------------------------------------------------------------
step "4. pg_dump and mongodump show only ciphertext"
DUMP=$(dc exec -T postgres pg_dump -U postgres --data-only -t users app)
grep -m2 -E '^[0-9]+\s' <<<"$DUMP" | cut -c1-150 | show
check "pg_dump has no plaintext email, name or SSN" only_ciphertext "$DUMP" -e "$PROBE_EMAIL" -e 'Ada Hopper' -e 'new.person@example.org' -e '222-33-4444'
MDUMP=$(dc exec -T mongo sh -c 'rm -rf /tmp/dump && mongodump --quiet -u root -p root --authenticationDatabase admin -d app -c customers -o /tmp/dump && bsondump --quiet /tmp/dump/app/customers.bson')
head -1 <<<"$MDUMP" | cut -c1-220 | show
check "mongodump has no plaintext email or street" only_ciphertext "$MDUMP" -e "$PROBE_EMAIL" -e 'Hedgerow Lane' -e '1 Proxy Way'

# ---------------------------------------------------------------------------
step "5. Plant canaries and read one through the app"
cli decoy plant --table public.users --count 3 | show
cli decoy plant --collection app.customers --count 3 | show
CANARY_ID=$(cli decoy list --table public.users | awk 'NR==2 {print $1}')
curl -fsS -X DELETE http://127.0.0.1:8080/events >/dev/null
T0=$(now_ms)
curl -fsS "http://127.0.0.1:8000/users/$CANARY_ID" | show
ARRIVED=""
for _ in $(seq 1 50); do
  EV=$(curl -fsS http://127.0.0.1:8080/events)
  if grep -q canary_read <<<"$EV"; then ARRIVED=$(now_ms); break; fi
  sleep 0.05
done
if [ -n "$ARRIVED" ]; then
  MS=$(( ARRIVED - T0 ))
  cut -c1-600 <<<"$EV" | show
  check "canary alert reached the sink in ${MS} ms (< 1000 ms)" test "$MS" -lt 1000
  check "alert payload carries no protected value" bash -c "! grep -q '@canary.example.org' <<<\"\$0\"" "$EV"
else
  fail "no canary alert arrived"
fi

# ---------------------------------------------------------------------------
step "6. The analytics user sees masked values; bulk decryption by app_rw is blocked"
AN=$(psql_q "$(printf "$PROXY_PG" analytics analytics)" -c "SELECT id, email, ssn, full_name FROM users ORDER BY id LIMIT 3")
show <<<"$AN"
check "analytics sees masked email/name and ciphertext SSN" bash -c "grep -q '\*\*\*@example.com|enc:v1:' <<<\"\$0\" && ! grep -q '$PROBE_EMAIL' <<<\"\$0\"" "$AN"
AM=$(mongosh_q "$(printf "$PROXY_MONGO" analytics analytics)" --eval 'db.customers.find({}, {_id: 0, email: 1, address: 1}).limit(2).forEach(d => print(JSON.stringify(d)))')
show <<<"$AM"
check "analytics sees masked MongoDB email and ciphertext street" bash -c "grep -q '\\*\\*\\*@example.com' <<<\"\$0\" && grep -q 'enc:v1:' <<<\"\$0\"" "$AM"
BULK=$(psql_q "$(printf "$PROXY_PG" app_rw app_rw)" -c "SELECT email, ssn, full_name FROM users" 2>&1 || true)
grep -i -m1 -E 'error|limit' <<<"$BULK" | show || true
check "bulk decryption is blocked (SQLSTATE 53400)" bash -c "grep -q 'decrypt limit exceeded' <<<\"\$0\"" "$BULK"
sleep 0.5
check "the sink received a decrypt_rate_limit alert" bash -c "curl -fsS http://127.0.0.1:8080/events | grep -q decrypt_rate_limit"

# ---------------------------------------------------------------------------
step "7. The audit log records names and counts, never values"
AUDIT=$(dc exec -T proxy cat /var/lib/hedgerow/audit.jsonl)
tail -n 2 <<<"$AUDIT" | cut -c1-250 | show
check "audit log has $(wc -l <<<"$AUDIT" | tr -d ' ') entries and no protected value" none_of "$AUDIT" -e '@example.com' -e '@example.org' -e 'Hedgerow Lane' -e 'Ada Hopper' -e '222-33-4444'

# ---------------------------------------------------------------------------
step "8. Roll back and show plaintext restored"
dc stop app proxy >/dev/null 2>&1
cli rollback | show
PLAIN=$(psql_q -U postgres app -c "SELECT email, ssn, full_name FROM users WHERE id = 10")
show <<<"$PLAIN"
check "PostgreSQL plaintext restored" bash -c "grep -q '^$PROBE_EMAIL|' <<<\"\$0\"" "$PLAIN"
check "PostgreSQL unique constraint restored" bash -c "[ \"\$(psql_q -U postgres app -c \"SELECT count(*) FROM pg_constraint WHERE conname = 'users_email_key'\")\" = 1 ]"
MPLAIN=$(mongosh_q -u root -p root --authenticationDatabase admin app --eval 'print(JSON.stringify(db.customers.findOne({_id: 10}, {_id: 0, email: 1, address: 1})))')
show <<<"$MPLAIN"
check "MongoDB plaintext restored" bash -c "grep -q '\"email\":\"$PROBE_EMAIL\"' <<<\"\$0\" && grep -q '10 Hedgerow Lane' <<<\"\$0\"" "$MPLAIN"
check "canaries removed by rollback" bash -c "[ \"\$(psql_q -U postgres app -c \"SELECT count(*) FROM users WHERE email LIKE '%@canary.example.org'\")\" = 0 ]"

echo
if [ "$FAILED" = 0 ]; then printf '%sAll demo checks passed.%s\n' "$green$bold" "$reset"; else printf '%sSome demo checks failed.%s\n' "$red$bold" "$reset"; fi
exit "$FAILED"
