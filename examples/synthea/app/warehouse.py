"""Warehouse-style queries as the `analyst` role: directly against the plaintext
`ref` copy and through Hedgerow against the protected `clinic` copy.

Each query has an expectation:
  same     results identical through the proxy (protected columns not involved)
  masked   rows identical, protected columns masked or ciphertext for the analyst
  refused  the proxy refuses (it can't run this on encrypted data) and the
           session stays usable; it must never return plaintext
Also runs DuckDB's postgres extension through the proxy, as a BI/ELT tool would.
Writes /results/warehouse.json and /results/warehouse.md. Exit 1 on any failure.
"""
import datetime
import decimal
import json
import os
import statistics
import sys
import time
import re
import uuid

import psycopg

DIRECT = os.environ.get("REF_DSN", "postgresql://analyst:analyst@postgres:5432/ref")
PROXY = os.environ.get("PROXY_DSN", "postgresql://analyst:analyst@proxy:6432/clinic")
RUNS = int(os.environ.get("RUNS", "5"))
OUT = os.environ.get("RESULTS", "/results")

# Analyst view of protected columns (see hedgerow.yaml).
INITIALS = re.compile(r"^(\w\. ?)+$")
PROTECTED = {"ssn": "ciphertext", "drivers": "ciphertext", "passport": "ciphertext",
             "first": "initials", "last": "initials", "maiden": "redact", "address": "redact"}

QUERIES = [
    # --- plain analytics; some join the protected table without touching protected columns
    ("demographics", "same", """
        SELECT gender, race, ethnicity, count(*) FROM patients GROUP BY 1, 2, 3 ORDER BY 4 DESC, 1, 2, 3"""),
    ("age_bands", "same", """
        SELECT width_bucket(date_part('year', age(DATE '2020-04-01', birthdate)), 0, 100, 10) AS band,
               gender, count(*)
        FROM patients WHERE deathdate IS NULL GROUP BY 1, 2 ORDER BY 1, 2"""),
    ("top_conditions", "same", """
        SELECT c.description, count(DISTINCT c.patient) AS patients,
               round(100.0 * count(DISTINCT c.patient) / (SELECT count(*) FROM patients), 1) AS pct
        FROM conditions c GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 15"""),
    ("encounters_by_class_year", "same", """
        SELECT date_part('year', start)::int AS yr, encounterclass, count(*),
               round(sum(total_claim_cost), 2), round(avg(total_claim_cost), 2)
        FROM encounters WHERE start >= '2010-01-01' GROUP BY 1, 2 ORDER BY 1, 2"""),
    ("monthly_cost_windows", "same", """
        WITH m AS (SELECT date_trunc('month', start) AS month, sum(total_claim_cost) AS cost
                   FROM encounters WHERE start >= '2018-01-01' GROUP BY 1)
        SELECT month, round(cost, 2), round(sum(cost) OVER (ORDER BY month), 2) AS running,
               round(avg(cost) OVER (ORDER BY month ROWS 2 PRECEDING), 2) AS rolling3
        FROM m ORDER BY month"""),
    ("readmissions_30d", "same", """
        WITH ip AS (SELECT patient, start, stop,
                           lead(start) OVER (PARTITION BY patient ORDER BY start) AS next_start
                    FROM encounters WHERE encounterclass = 'inpatient')
        SELECT count(*) AS discharges,
               count(*) FILTER (WHERE next_start <= stop + interval '30 days') AS readmit_30d
        FROM ip"""),
    ("diabetes_hba1c_bands", "same", """
        WITH dm AS (SELECT DISTINCT patient FROM conditions WHERE description ILIKE '%diabetes%'),
             a1c AS (SELECT DISTINCT ON (o.patient) o.patient, o.value::numeric AS hba1c
                     FROM observations o JOIN dm USING (patient)
                     WHERE o.code = '4548-4' ORDER BY o.patient, o.date DESC)
        SELECT CASE WHEN hba1c < 7 THEN '<7' WHEN hba1c < 9 THEN '7-9' ELSE '>=9' END AS band, count(*)
        FROM a1c GROUP BY 1 ORDER BY 1"""),
    ("med_spend_by_payer", "same", """
        SELECT py.name, count(*), round(sum(m.totalcost), 2) AS spend
        FROM medications m JOIN payers py ON py.id = m.payer GROUP BY 1 ORDER BY 3 DESC, 1"""),
    ("provider_utilization", "same", """
        SELECT pr.speciality, count(DISTINCT pr.id) AS providers, count(e.id) AS encounters,
               round(avg(e.total_claim_cost), 2)
        FROM providers pr LEFT JOIN encounters e ON e.provider = pr.id
        GROUP BY 1 ORDER BY 3 DESC, 1 LIMIT 15"""),
    ("county_chronic_rates", "same", """
        SELECT p.county, count(DISTINCT p.id) AS patients,
               count(DISTINCT c.patient) FILTER (WHERE c.description = 'Hypertension') AS hypertension,
               count(DISTINCT c.patient) FILTER (WHERE c.description = 'Prediabetes') AS prediabetes
        FROM patients p LEFT JOIN conditions c ON c.patient = p.id GROUP BY 1 ORDER BY 1"""),
    ("bmi_percentiles", "same", """
        SELECT percentile_cont(ARRAY[0.1, 0.5, 0.9]) WITHIN GROUP (ORDER BY value::numeric)
        FROM observations WHERE code = '39156-5'"""),
    ("top_cost_patients", "same", """
        SELECT p.id, p.gender, p.county, round(sum(e.total_claim_cost), 2) AS total
        FROM patients p JOIN encounters e ON e.patient = p.id
        GROUP BY p.id ORDER BY total DESC, p.id LIMIT 20"""),
    ("temp_mart_unprotected", "same", [
        """CREATE TEMP TABLE mart_visits AS
           SELECT patient, date_part('year', start)::int AS yr, count(*) AS visits, sum(total_claim_cost) AS cost
           FROM encounters GROUP BY 1, 2""",
        "SELECT yr, count(*), sum(visits), round(sum(cost), 2) FROM mart_visits GROUP BY 1 ORDER BY 1",
        "DROP TABLE mart_visits"]),

    # --- protected columns returned to the analyst
    ("diabetic_cohort_list", "masked", """
        SELECT p.id, p.first, p.last, p.ssn, p.county FROM patients p
        WHERE p.id IN (SELECT patient FROM conditions WHERE description ILIKE '%diabetes%') ORDER BY p.id"""),
    ("select_star_sample", "masked", "SELECT * FROM patients ORDER BY id LIMIT 50"),
    ("lookup_by_ssn_literal", "masked", "SELECT id, first, last, county FROM patients WHERE ssn = '{ssn}'"),
    ("lookup_by_ssn_param", "masked", ("SELECT id, first, last, county FROM patients WHERE ssn = %s", ["{ssn}"])),
    ("lookup_by_last_name_any_case", "masked",
     ("SELECT id, first, last FROM patients WHERE last = %s ORDER BY id", ["{last_upper}"])),
    ("ssn_in_list", "masked", "SELECT id, last FROM patients WHERE ssn IN ('{ssn}', '{ssn2}') ORDER BY id"),

    # --- operations that need plaintext inside the database
    ("count_distinct_last", "refused", "SELECT count(DISTINCT last) FROM patients"),
    ("group_by_family_name", "refused", "SELECT last, count(*) FROM patients GROUP BY last ORDER BY 2 DESC LIMIT 10"),
    ("order_by_name", "refused", "SELECT id, first, last FROM patients ORDER BY last, first LIMIT 20"),
    ("last_name_prefix", "refused", "SELECT id FROM patients WHERE last LIKE 'Sm%'"),
    ("lower_last", "refused", "SELECT count(*) FROM patients WHERE lower(last) = 'smith'"),
    ("ssn_area_number", "refused", "SELECT count(*) FROM patients WHERE substr(ssn, 1, 3) = '999'"),
    ("self_join_on_last", "refused",
     "SELECT count(*) FROM patients a JOIN patients b ON a.last = b.last AND a.id <> b.id"),
    ("ctas_protected_mart", "refused", "CREATE TEMP TABLE mart_patients AS SELECT id, first, last, county FROM patients"),
    ("copy_out", "refused", "COPY patients TO STDOUT"),
]


def norm(v):
    if isinstance(v, (decimal.Decimal, float)):
        return round(float(v), 6)
    if isinstance(v, (datetime.date, datetime.datetime, uuid.UUID)):
        return str(v)
    if isinstance(v, list):
        return [norm(x) for x in v]
    return v


def mask(kind, v):
    if v is None:
        return None
    if kind == "redact":
        return "[redacted]"
    if kind == "initials":
        return " ".join(p[0].upper() + "." for p in v.split()) or "[redacted]"
    raise ValueError(kind)


def execute(conn, q, params):
    """Run one query (or a list run in order) and return (columns, rows) of the last."""
    stmts = q if isinstance(q, list) else [q]
    cols, rows = [], []
    with conn.cursor() as cur:
        for s in stmts:
            if s.lstrip().upper().startswith("COPY"):
                with cur.copy(s) as cp:
                    rows = [bytes(b) for b in cp]
                cols = ["copy"]
                continue
            cur.execute(s, params or None)
            if cur.description:
                cols = [d.name for d in cur.description]
                rows = [tuple(norm(v) for v in r) for r in cur.fetchall()]
    return cols, rows


def timed(dsn, q, params):
    """Warm up once, then the median of RUNS runs, each on its own autocommit connection."""
    times, out, err = [], None, None
    for i in range(RUNS + 1):
        with psycopg.connect(dsn, autocommit=True) as conn:
            t0 = time.perf_counter()
            try:
                out = execute(conn, q, params)
            except psycopg.Error as e:
                err = e
                # The session must stay usable after a refusal.
                conn.execute("SELECT 1").fetchone()
            if i:
                times.append((time.perf_counter() - t0) * 1000)
        if err is not None:
            break
    return out, err, statistics.median(times) if times else None


def fill(q, sub):
    if isinstance(q, tuple):
        return q[0], [p.format(**sub) for p in q[1]]
    if isinstance(q, list):
        return q, None
    return q.format(**sub), None


def check(name, expect, ref, prx, err):
    if expect == "refused":
        if err is None:
            return False, "proxy ran it: " + leak_note(prx)
        return True, f"refused ({err.sqlstate}): {err.diag.message_primary}"
    if err is not None:
        return False, f"error {err.sqlstate}: {err.diag.message_primary}"
    rcols, rrows = ref
    pcols, prows = prx
    if rcols != pcols or len(rrows) != len(prows):
        return False, f"shape differs: {len(rrows)} vs {len(prows)} rows"
    if expect == "same":
        return (rrows == prows), f"{len(prows)} rows identical" if rrows == prows else "values differ"
    for r, p in zip(rrows, prows):
        for c, rv, pv in zip(pcols, r, p):
            kind = PROTECTED.get(c)
            if kind is None:
                ok = rv == pv
            elif rv is None:
                ok = pv is None
            elif kind == "ciphertext":
                ok = isinstance(pv, str) and pv.startswith("enc:v1:")
            else:
                ok = pv == mask(kind, rv)
            if not ok:
                return False, f"column {c}: expected {kind}"
    return True, f"{len(prows)} rows; protected columns masked/ciphertext"


def leak_note(prx):
    return "returned " + (f"{len(prx[1])} rows" if prx else "nothing")


def duckdb_scenario(sub):
    """A BI/ELT tool: DuckDB attaches PostgreSQL and scans it with COPY ... (FORMAT binary)."""
    import duckdb
    results = []
    libpq = {"direct": "host=postgres port=5432 dbname=ref user=analyst password=analyst",
             "proxy": "host=proxy port=6432 dbname=clinic user=analyst password=analyst"}
    queries = [
        ("duckdb: encounters by class (unprotected table)",
         "SELECT encounterclass, count(*) AS n, round(sum(total_claim_cost), 2) AS cost FROM pg.public.encounters GROUP BY 1 ORDER BY 1"),
        ("duckdb: patients by gender (protected table, plain column)",
         "SELECT gender, count(*) AS n FROM pg.public.patients GROUP BY 1 ORDER BY 1"),
        ("duckdb: patient names (protected columns)",
         "SELECT id::VARCHAR AS id, first, last FROM pg.public.patients ORDER BY id LIMIT 5"),
        ("duckdb: postgres_query pass-through",
         "SELECT * FROM postgres_query('pg', 'SELECT encounterclass, count(*) AS n FROM encounters GROUP BY 1 ORDER BY 1')"),
    ]
    out = {}
    for target, dsn in libpq.items():
        con = duckdb.connect()
        con.execute("INSTALL postgres; LOAD postgres;")
        try:
            con.execute(f"ATTACH '{dsn}' AS pg (TYPE postgres, READ_ONLY)")
        except Exception as e:  # noqa: BLE001
            for name, _ in queries:
                out[(name, target)] = (None, f"attach failed: {str(e).splitlines()[0][:160]}", None)
            continue
        for name, q in queries:
            try:
                t0 = time.perf_counter()
                rows = con.execute(q).fetchall()
                out[(name, target)] = (rows, None, (time.perf_counter() - t0) * 1000)
            except Exception as e:  # noqa: BLE001
                out[(name, target)] = (None, str(e).splitlines()[0][:200], None)
            con.execute("SELECT 1")  # DuckDB still usable
    for name, _ in queries:
        rrows, rerr, rms = out[(name, "direct")]
        prows, perr, pms = out[(name, "proxy")]
        if perr:
            plain, note = False, f"proxy: {perr}"
        else:
            # Names must come back as initials or ciphertext, never plaintext.
            plain = "names" in name and any(
                v is not None and not (v.startswith("enc:v1:") or INITIALS.match(v) or v == "[redacted]")
                for row in prows for v in row[1:])
            note = "identical to direct" if prows == rrows else "masked/ciphertext where protected"
            if plain:
                note = "PLAINTEXT RETURNED"
        results.append(dict(name=name, expect="observe", ok=not plain, note=note, direct_ms=rms, proxy_ms=pms))
    return results


def main():
    with psycopg.connect(DIRECT) as conn:
        ssn, last = conn.execute("SELECT ssn, last FROM patients ORDER BY id LIMIT 1").fetchone()
        ssn2 = conn.execute("SELECT ssn FROM patients ORDER BY id OFFSET 7 LIMIT 1").fetchone()[0]
    sub = {"ssn": ssn, "ssn2": ssn2, "last_upper": f"  {last.upper()} "}
    results, failed = [], 0
    for name, expect, q in QUERIES:
        sql, params = fill(q, sub)
        ref, rerr, rms = timed(DIRECT, sql, params)
        if rerr is not None:
            raise SystemExit(f"{name} failed directly: {rerr}")
        if name == "lookup_by_last_name_any_case":   # the plaintext database has no normalization
            ref, _, _ = timed(DIRECT, "SELECT id, first, last FROM patients WHERE last = %s ORDER BY id", [last])
        prx, perr, pms = timed(PROXY, sql, params)
        ok, note = check(name, expect, ref, prx, perr)
        failed += not ok
        results.append(dict(name=name, expect=expect, ok=ok, note=note, direct_ms=rms,
                            proxy_ms=pms if perr is None else None))
        print(f"  {'PASS' if ok else 'FAIL'} {name:<30} {note}")
    for r in duckdb_scenario(sub):
        results.append(r)
        failed += not r["ok"]
        print(f"  {'PASS' if r['ok'] else 'FAIL'} {r['name']:<30} {r['note']}")

    os.makedirs(OUT, exist_ok=True)
    with open(f"{OUT}/warehouse.json", "w") as f:
        json.dump(results, f, indent=1)
    with open(f"{OUT}/warehouse.md", "w") as f:
        f.write("| Query | Expected | Result | Direct (ms) | Proxy (ms) | Notes |\n|---|---|---|---:|---:|---|\n")
        for r in results:
            d = f"{r['direct_ms']:.1f}" if r["direct_ms"] else "–"
            p = f"{r['proxy_ms']:.1f}" if r["proxy_ms"] else "–"
            f.write(f"| {r['name']} | {r['expect']} | {'✅' if r['ok'] else '❌'} | {d} | {p} | {r['note']} |\n")
    print(f"{len(results) - failed}/{len(results)} warehouse checks passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
