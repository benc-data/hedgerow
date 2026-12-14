"""Drive the front-desk UI and pgweb the way people would, and check what they see.

UI_PROXY is the app on the protected `clinic` database through Hedgerow; UI_DIRECT
is the same app on the plaintext `ref` copy, for comparison and timing.
Writes /results/ui.json and /results/ui.md. Exit 1 on any failure.
"""
import json
import os
import random
import re
import statistics
import sys
import time

import httpx
import psycopg

UI_PROXY = os.environ.get("UI_PROXY", "http://ui:8000")
UI_DIRECT = os.environ.get("UI_DIRECT", "http://ui-direct:8000")
PGWEB = os.environ.get("PGWEB", "http://pgweb:8081")
REF = os.environ.get("REF_DSN", "postgresql://analyst:analyst@postgres:5432/ref")
CLINIC_ADMIN = os.environ.get("CLINIC_ADMIN_DSN", "postgresql://postgres:postgres@postgres:5432/clinic")
OUT = os.environ.get("RESULTS", "/results")
REPS = int(os.environ.get("REPS", "10"))

checks, timings = [], {}


def check(name, ok, detail=""):
    checks.append(dict(name=name, ok=bool(ok), detail=detail))
    print(f"  {'PASS' if ok else 'FAIL'} {name}{' — ' + detail if detail else ''}")


def get(c, url, **kw):
    t0 = time.perf_counter()
    r = c.get(url, **kw)
    return r, (time.perf_counter() - t0) * 1000


def stored(pid):
    with psycopg.connect(CLINIC_ADMIN) as conn:
        return conn.execute("SELECT ssn, first, last, address, drivers FROM patients WHERE id = %s",
                            (pid,)).fetchone()


def ui_tests():
    with psycopg.connect(REF) as conn:
        sample = conn.execute("""
            SELECT p.id, p.ssn, p.drivers, p.first, p.last, p.address,
                   (SELECT count(*) FROM conditions c WHERE c.patient = p.id AND c.stop IS NULL)
            FROM patients p WHERE p.drivers IS NOT NULL ORDER BY md5(p.id::text) LIMIT 5""").fetchall()
    px, dx = httpx.Client(base_url=UI_PROXY, timeout=30), httpx.Client(base_url=UI_DIRECT, timeout=30)

    # Pages a receptionist uses, timed on both backends.
    pid, ssn, dl, first, last, address, nconds = sample[0]
    pages = {
        "home (recently seen)": "/",
        "search by SSN": f"/search?q={ssn}",
        "search by driver's licence": f"/search?q={dl}",
        "search by last name": f"/search?q={last}",
        "patient chart": f"/patients/{pid}",
    }
    for label, url in pages.items():
        for target, c in (("direct", dx), ("proxy", px)):
            ms = []
            for _ in range(REPS + 1):
                r, t = get(c, url)
                ms.append(t)
            timings[(label, target)] = statistics.median(ms[1:])
            if r.status_code != 200:
                check(f"{label} ({target})", False, f"HTTP {r.status_code}: {re.sub(r'<[^>]+>', ' ', r.text)[:300]}")

    for pid, ssn, dl, first, last, address, nconds in sample:
        r = px.get(f"/search?q={ssn}")
        check(f"SSN search finds {pid}", r.status_code == 200 and str(pid) in r.text and first in r.text)
        r = px.get(f"/search?q={ssn.replace('-', '')}")
        check("SSN search without dashes", str(pid) in r.text)
        r = px.get(f"/search?q={dl}")
        check("driver's licence search", str(pid) in r.text)
        r = px.get(f"/search?q={last.lower()}")
        check("last-name search is case-insensitive through the proxy", str(pid) in r.text)
        r = px.get(f"/patients/{pid}")
        ok = all(v in r.text for v in (first, last, ssn, address)) and f"Active conditions ({nconds})" in r.text
        check("chart shows plaintext identity and the same clinical data as direct", ok)

    pid0, prefix = sample[0][0], sample[0][4][:3]
    r = dx.get("/search", params={"q": prefix, "prefix": "true"})
    check("prefix search works directly", r.status_code == 200 and str(pid0) in r.text)
    r = px.get("/search", params={"q": prefix, "prefix": "true"})
    msg = re.search(r'Search failed: ([^<]+)', r.text)
    check("prefix search is refused through the proxy with a clear error", r.status_code == 400 and msg,
          msg.group(1).strip() if msg else r.text[:200])
    check("app keeps working after the refusal", px.get("/healthz").status_code == 200)

    # Register a patient, then fix their address.
    new_ssn = f"9{random.randint(10, 99)}-{random.randint(10, 99)}-{random.randint(1000, 9999)}"
    form = dict(first="Ivy", last="Testpatient", ssn=new_ssn, birthdate="1990-02-03", gender="F",
                address="12 Hawthorn Close", city="Boston", zip="02108", drivers="S12345678")
    r = px.post("/register", data=form, follow_redirects=False)
    check("register a patient", r.status_code == 303, f"HTTP {r.status_code}")
    new_id = r.headers.get("location", "/").rsplit("/", 1)[-1]
    r = px.get(f"/search?q={new_ssn}")
    check("new patient found by SSN", new_id in r.text)
    row = stored(new_id)
    check("new patient's identifiers are ciphertext in the database",
          row and all(v.startswith("enc:v1:") for v in row), "ssn, first, last, address, drivers")
    r = px.post("/register", data=form | {"first": "Dup"}, follow_redirects=False)
    check("duplicate SSN is rejected by the unique constraint", r.status_code == 400 and "23505" in r.text)
    r = px.post(f"/patients/{new_id}/address", data=dict(address="7 Blackthorn Row", city="Salem", zip="01970"),
                follow_redirects=True)
    check("address update shows on the chart", "7 Blackthorn Row" in r.text)
    check("updated address is ciphertext in the database", stored(new_id)[3].startswith("enc:v1:"))


def pgweb_tests():
    c = httpx.Client(base_url=PGWEB, timeout=30)
    for _ in range(30):
        try:
            if c.get("/api/info").status_code == 200:
                break
        except httpx.HTTPError:
            pass
        time.sleep(1)
    r = c.get("/api/objects")
    check("pgweb lists tables through the proxy", r.status_code == 200 and "patients" in r.text,
          f"HTTP {r.status_code}")
    r = c.get("/api/tables/public.patients")
    check("pgweb shows the patients table structure", r.status_code == 200, f"HTTP {r.status_code}")
    r = c.get("/api/tables/public.patients/rows", params={"limit": 25})
    body = r.json() if r.status_code == 200 else {}
    cols, rows = body.get("columns", []), body.get("rows", [])
    if rows:
        ci = {n: cols.index(n) for n in ("ssn", "first", "last", "address") if n in cols}
        ok = all(str(row[ci["ssn"]]).startswith("enc:v1:") and re.match(r"^(\w\. ?)+$", str(row[ci["first"]]))
                 and row[ci["address"]] == "[redacted]" for row in rows)
        check("pgweb table browser shows the analyst masked names, ciphertext SSNs, redacted addresses", ok,
              f"{len(rows)} rows")
    else:
        check("pgweb table browser loads patients", False, f"HTTP {r.status_code}: {r.text[:300]}")
    r = c.get("/api/tables/public.patients/rows", params={"limit": 25, "sort_column": "last", "sort_order": "ASC"})
    check("pgweb sort by a protected column is refused, not run on ciphertext", r.status_code != 200 or
          "error" in r.text.lower(), f"HTTP {r.status_code}: {r.text[:160]}")
    r = c.get("/api/tables/public.encounters/rows", params={"limit": 25, "sort_column": "start", "sort_order": "DESC"})
    check("pgweb browses and sorts an unprotected table", r.status_code == 200 and len(r.json().get("rows", [])) == 25,
          f"HTTP {r.status_code}")
    q = "SELECT county, count(*) FROM patients GROUP BY 1 ORDER BY 2 DESC"
    r = c.post("/api/query", data={"query": q})
    check("pgweb SQL editor runs an analytic query", r.status_code == 200 and len(r.json().get("rows", [])) > 5,
          f"HTTP {r.status_code}")
    r = c.post("/api/query", data={"query": "SELECT last, count(*) FROM patients GROUP BY 1"})
    check("pgweb SQL editor shows the refusal for GROUP BY a protected column", r.status_code != 200,
          r.text[:200])
    r = c.get("/api/tables/public.patients/info")
    check("pgweb table info (size, row estimate)", r.status_code == 200, f"HTTP {r.status_code}")


def main():
    print("Front-desk UI:")
    ui_tests()
    print("pgweb (off-the-shelf database UI) as the analyst:")
    pgweb_tests()
    os.makedirs(OUT, exist_ok=True)
    pages = sorted({k[0] for k in timings}, key=list(dict.fromkeys(k[0] for k in timings)).index)
    with open(f"{OUT}/ui.json", "w") as f:
        json.dump(dict(checks=checks, timings={f"{a}|{b}": v for (a, b), v in timings.items()}), f, indent=1)
    with open(f"{OUT}/ui.md", "w") as f:
        f.write(f"| Page | Direct (ms, median of {REPS}) | Through Hedgerow (ms) |\n|---|---:|---:|\n")
        for pg in pages:
            f.write(f"| {pg} | {timings[(pg, 'direct')]:.1f} | {timings[(pg, 'proxy')]:.1f} |\n")
        f.write("\n| Check | Result | Detail |\n|---|---|---|\n")
        for ch in checks:
            f.write(f"| {ch['name']} | {'✅' if ch['ok'] else '❌'} | {ch['detail']} |\n")
    failed = sum(not c["ok"] for c in checks)
    print(f"{len(checks) - failed}/{len(checks)} UI checks passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
