"""Print every protected value from the source patients.csv, one per line, for
`grep -F -f` leak checks. With --all, nothing is skipped except short values.

Skipped: values shorter than 5 characters (they match by coincidence), and
values that also occur in tables the policy leaves unencrypted. Synthea draws
provider and patient names from one generator, so "Spencer878" can be both a
patient's surname and part of a provider's (plaintext) name."""
import csv
import os
import sys

COLS = ["SSN", "DRIVERS", "PASSPORT", "FIRST", "LAST", "MAIDEN", "ADDRESS"]
csv_dir = os.path.dirname(sys.argv[1])
public = ""
for t in ("providers", "organizations", "payers"):
    with open(f"{csv_dir}/{t}.csv", encoding="utf-8") as f:
        public += f.read()

seen, shared = set(), set()
with open(sys.argv[1], encoding="utf-8") as f:
    for row in csv.DictReader(f):
        for c in COLS:
            v = row[c].strip()
            if len(v) < 5 or v in seen or v in shared:
                continue
            if v in public and "--all" not in sys.argv:
                shared.add(v)
                continue
            seen.add(v)
            print(v)
print(f"{len(seen)} protected values; {len(shared)} skipped because they also occur in unencrypted tables",
      file=sys.stderr)
