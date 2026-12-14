# Real-world test: Synthea patient records

Hedgerow in front of 1,171 synthetic patients and about 455,000 clinical records from
[Synthea](https://synthetichealth.github.io/synthea-sample-data/) (Apache-2.0; nobody in it
is real). It exercises three kinds of client:

- a small front-desk web app;
- pgweb, an off-the-shelf database UI;
- warehouse-style analytics in SQL and DuckDB.

Each one is compared with an unprotected copy of the same database. Findings are in
[docs/realworld-test.md](../../docs/realworld-test.md).

```sh
./examples/synthea/run.sh            # about 5 minutes; needs only Docker
KEEP=1 ./examples/synthea/run.sh     # leave it running to explore
```

With `KEEP=1`:

| What | Address |
| --- | --- |
| Front desk through Hedgerow | <http://127.0.0.1:8100> |
| Front desk on the plaintext copy | <http://127.0.0.1:8101> |
| pgweb as the `analyst` (masked view) | <http://127.0.0.1:8081> |
| PostgreSQL directly | `127.0.0.1:25432` |
| Hedgerow | `127.0.0.1:26432` (users `clinic_app`, `analyst`; password = user name) |

Stop it with `docker compose -f examples/synthea/docker-compose.yml --profile proxy --profile tools down -v`.

## What the script does

1. Downloads the Synthea CSV sample (9 MB) into `.data/`, which is not committed.
2. Loads it into two databases: `clinic`, to be protected, and `ref`, which stays plaintext.
3. Migrates `clinic` with `hedgerow scan`, `prepare`, `backfill` and `verify`, using
   [hedgerow.yaml](hedgerow.yaml).
4. Checks that `pg_dump` of `clinic` contains none of the protected values.
5. Runs the warehouse suite ([app/warehouse.py](app/warehouse.py)).
6. Runs the UI suite against the app and pgweb ([app/uitest.py](app/uitest.py)).
7. Checks Hedgerow's logs and audit trail.

Results are written to [results/](results/).

| File | Contents |
| --- | --- |
| [app/main.py](app/main.py) | The front-desk app. It is written the way an ordinary app would be and knows nothing about Hedgerow |
| [app/load.py](app/load.py) | Loads the CSVs |
| [initdb/](initdb/) | The schema and the roles |
