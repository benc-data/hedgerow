"""Load the Synthea CSV files into the `clinic` and `ref` databases.

Runs as the database owner, directly against PostgreSQL (before Hedgerow is in
front), the way an existing system would already hold this data.
Usage: python load.py <csv dir> <admin DSN template with {db}>
"""
import csv
import io
import sys
import time

import psycopg

# Parents before children (foreign keys).
TABLES = ["organizations", "providers", "payers", "patients", "encounters", "conditions",
          "medications", "observations", "procedures", "allergies", "immunizations"]


def dedupe_ssn(f):
    """The sample reuses one SSN for two people. Keep the first; blank the
    second, as an intake clean-up would, so patients.ssn can stay UNIQUE."""
    rows = list(csv.reader(f))
    i, seen = rows[0].index("SSN"), set()
    for r in rows[1:]:
        if r[i] in seen:
            print("  patients: duplicate SSN blanked for one patient")
            r[i] = ""
        seen.add(r[i])
    out = io.StringIO()
    csv.writer(out, lineterminator="\n").writerows(rows)
    out.seek(0)
    return out


def load(dsn: str, csv_dir: str) -> None:
    with psycopg.connect(dsn) as conn:
        for t in TABLES:
            with open(f"{csv_dir}/{t}.csv", encoding="utf-8") as raw:
                f = dedupe_ssn(raw) if t == "patients" else raw
                cols = [c.strip().lower() for c in f.readline().split(",")]
                t0 = time.perf_counter()
                with conn.cursor() as cur:
                    with cur.copy(f"COPY {t} ({', '.join(cols)}) FROM STDIN WITH (FORMAT csv)") as cp:
                        while chunk := f.read(1 << 20):
                            cp.write(chunk)
                    n = cur.execute(f"SELECT count(*) FROM {t}").fetchone()[0]
                print(f"  {t:<14} {n:>8,} rows  {time.perf_counter() - t0:6.2f}s")
        conn.execute("ANALYZE")


if __name__ == "__main__":
    csv_dir, template = sys.argv[1], sys.argv[2]
    for db in ("clinic", "ref"):
        print(f"{db}:")
        load(template.format(db=db), csv_dir)
