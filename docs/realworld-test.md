# Real-world test: Synthea patient records

2026-12-14. Hedgerow in front of a realistic clinical database: an ordinary web app, an
off-the-shelf database UI, and warehouse-style analytics, each compared with the same
database unprotected. Reproduce with `examples/synthea/run.sh` (Docker only); the raw
results are in [examples/synthea/results/](../examples/synthea/results/).

## Setup

**Data.** [Synthea](https://synthetichealth.github.io/synthea-sample-data/)'s April 2020
sample (Apache-2.0): 1,171 synthetic patients with realistic SSNs, driver's licences,
passports, names, maiden names and addresses, plus 53,346 encounters, 299,697 observations,
42,989 medications, 34,981 procedures, 8,376 conditions and 5,855 providers. Nobody in it is
real.

**Two copies.** Both are loaded the same way an existing system would hold them (plaintext,
via `COPY`):

- `clinic` is migrated to Hedgerow with `scan`, `prepare`, `backfill` and `verify`, and is
  used only through the proxy.
- `ref` stays plaintext and is used directly, as the baseline for results and timings.

**Protected.** Seven columns of `patients`:

| Column | Policy |
| --- | --- |
| `ssn` | blind index, `digits_only`; unique constraint kept |
| `drivers` | blind index, `lower_trim` |
| `last` | blind index, `lower_trim` |
| `passport`, `first`, `maiden`, `address` | encrypted only |

**Callers.**

| Role | Sees |
| --- | --- |
| `clinic_app` | plaintext, with a decrypt rate limit |
| `analyst` | names as initials, addresses redacted, identifiers as ciphertext |
| anyone else | ciphertext |

Everything ran on one Apple M1 under Colima (4 vCPU).

## Results

| Area | Result |
| --- | --- |
| Migration | 1,171 rows encrypted in 0.2 s; `verify` sampled every row: 0 plaintext, 0 decrypt failures, 0 blind-index mismatches |
| Data at rest | `pg_dump` of `clinic` (96 MB) contains **none** of the 5,692 protected source values. The plaintext `ref` dump contains them (control) |
| Hedgerow logs and audit trail | none of the protected values |
| Warehouse | **32 / 32** checks |
| Front-desk UI and pgweb | **42 / 42** checks |

### Front-desk web app

A deliberately ordinary FastAPI and psycopg app: search, patient chart, registration and
address change. It knows nothing about Hedgerow. Only its `DATABASE_URL` differs between the
two copies.

- **Searches work.** Search by SSN (with or without dashes), driver's licence or last name
  returns the right patient. The chart shows plaintext identity and exactly the same
  clinical data as the direct copy.
- **Writes are encrypted.** Registering a patient and changing an address store ciphertext
  in the database.
- **Uniqueness carries over.** A duplicate SSN is rejected by the unique constraint, which
  now lives on the blind index.
- **Unsupported searches fail closed.** "Name starts with" (`ILIKE 'Sch%'`) is refused with
  a clear error (SQLSTATE `0A000`), and the app keeps working.

| Page | Direct | Through Hedgerow |
| --- | ---: | ---: |
| Home (recently seen; join + aggregate) | 12.8 ms | 12.4 ms |
| Search by SSN | 1.1 ms | 1.4 ms |
| Search by driver's licence | 1.1 ms | 1.4 ms |
| Search by last name | 1.2 ms | 1.3 ms |
| Patient chart (5 queries, joins) | 2.8 ms | 4.1 ms |

The figures are full HTTP round trips, as the median of 10.

### pgweb, an off-the-shelf database UI, as the analyst

pgweb uses Go's `lib/pq` driver.

- **Works:** listing tables, viewing structure and table info, browsing and sorting
  unprotected tables, and running analytic SQL.
- **Patients table:** browsing it shows masked names, ciphertext SSNs and redacted
  addresses.
- **Refused:** sorting by `last` and `GROUP BY last`, with the reason shown in pgweb's own
  error box.

### Warehouse queries as the analyst

Each query ran against the plaintext copy directly and against `clinic` through Hedgerow.
Results were compared row by row, and each timing is the median of 5 runs.

- **Analytics on unprotected columns: 13 of 13 identical.** This includes queries that join
  the protected `patients` table:
  - demographics and age bands;
  - condition prevalence;
  - cost by encounter class and year;
  - running and rolling sums (window functions);
  - 30-day readmissions (`lead()`);
  - HbA1c bands for diabetics (`DISTINCT ON`);
  - spend by payer, provider utilisation and county rates;
  - BMI percentiles (`percentile_cont`);
  - the top-cost patients;
  - a temporary mart built with `CREATE TEMP TABLE AS`.

  Differences ranged from −2.5 to +2.6 ms on queries taking 1–38 ms: within run-to-run noise.
- **Protected columns returned to the analyst: 6 of 6 correct.** Lookups by SSN (literal,
  parameter and `IN` list) and by last name use the blind index. `SELECT *` and a
  339-patient diabetic cohort list return masked names and ciphertext identifiers.
- **Operations that need plaintext inside the database: 9 of 9 refused, nothing leaked.**
  Each was refused with a specific reason, and the session stayed usable:
  - `count(DISTINCT last)`, `GROUP BY last`, `ORDER BY last`;
  - `LIKE` and `lower()` on `last`, and `substr(ssn, …)`;
  - a self-join on `last`;
  - `CREATE TABLE AS` from `patients`;
  - `COPY patients TO STDOUT`.
- **DuckDB's `postgres` extension (a typical ELT/BI path).**
  - Scanning unprotected tables and `postgres_query()` pass-through: identical results.
  - Scanning `patients`, even only its plaintext `gender` column: refused, because DuckDB
    reads tables with `COPY … TO STDOUT (FORMAT binary)` and Hedgerow refuses `COPY` on
    protected tables. So DuckDB fails closed, but it can't do demographic counts that work
    in plain SQL.

## Bugs found and fixed

1. **`lib/pq` clients saw every parameterized statement as having 0 parameters.**
   - **Severity:** high for compatibility, none for confidentiality.
   - **Cause:** the proxy cut PostgreSQL's ParameterDescription down to the number of
     parameter types the client declared in Parse. pgx declares them, but `lib/pq` (pgweb,
     many Go tools) and other drivers declare none.
   - **Symptom:** pgweb failed with "got 2 parameters but the statement requires 0", even on
     unprotected tables.
   - **Fix:** the description is now trimmed only when a rewrite added blind-index
     parameters. Refused statements report the client's real `$n` count, so the client
     receives the refusal and not a driver error.
   - **Tests:** `TestPGUndeclaredParamTypes` (integration; fails on the old code),
     `TestAnalyzeRejectUndeclaredParams`, `TestCountParams`.
2. **`scan` misread this schema.**
   - **Before:** it flagged 9-digit SNOMED codes (`encounters.code`, `procedures.code`,
     `allergies.code`) and ZIP+4 codes as SSNs. It missed `first`, `last`, `maiden`,
     `address`, `drivers` and `passport`: six of the seven sensitive columns.
   - **Now:**
     - an SSN must be dashed, unless the column is named like one;
     - names, addresses and government IDs are recognised by column name (`first`,
       `last_name`, `maiden`, `address`, `home_address`, `drivers`, `passport`, …),
       excluding `ip_address` and similar;
     - the draft says "column name suggests …" when only the name matched.
   - **Result:** on Synthea, `scan` now finds all seven patient columns and no false SSNs.
     It also proposes provider, organisation and payer names and addresses, which a human
     reviewer can keep or drop.
   - **Tests:** `TestClassify`, `TestFindings` (using Synthea's column shapes),
     `TestDraftWithEveryKindParses`.

## Findings that need no code change

- **Blind-index lookups are case- and space-insensitive.** With `normalize: lower_trim`,
  `WHERE last = '  SCHUSTER709 '` matches through Hedgerow but not on the plaintext
  database. This is usually what people want, but it changes query semantics.
- **The source data had a duplicate SSN** (Synthea reuses one). With `patients.ssn UNIQUE`,
  the load failed until the duplicate was cleaned. Uniqueness checks behave the same
  through Hedgerow.
- **The policy demands `canary.email_domain` even when no canaries are planted.** This is
  friction for a first policy. Making it optional would be a policy-schema change.
- **Application logs are outside Hedgerow's reach.** The front-desk app's access log
  records search URLs such as `/search?q=999-76-6866`: 32 lines in this run. Hedgerow keeps
  its own logs and audit trail clean. Applications should search with POST or scrub their
  access logs.
- **Quasi-identifiers stay in the clear.** Hedgerow can protect text columns only. Birth
  date, ZIP code, latitude/longitude, gender and county stay plaintext here, and together
  they can re-identify people. Changing a `date` column to text to protect it would break
  age-band analytics. This is a deliberate trade-off to document for anyone protecting
  health data.
- **Synthea reuses names across patients and providers.** Provider names (plaintext)
  contain patients' surnames. The leak check therefore scans the `patients` table for every
  value, and the rest of the database for values that appear in no unencrypted table.
- **Environment.** The Mac running this test filled its disk while the Docker VM grew. The
  VM then hit write errors and remounted its data disk read-only. `run.sh` now removes
  dangling images after each build, and the downloaded data is excluded from the Docker
  build context.

## Possible next steps

- **Allow `COPY (SELECT <unprotected columns>) TO STDOUT`, and `COPY` of a protected
  table's plaintext columns.** DuckDB and other ELT tools could then read demographic
  columns. Encrypted columns could be streamed as ciphertext, or decrypted per the caller's
  view.
- **Make `canary.email_domain` optional when nothing uses it.**
- **Run this suite in CI on a schedule.** It takes about 5 minutes.
