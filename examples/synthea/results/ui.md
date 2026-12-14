| Page | Direct (ms, median of 10) | Through Hedgerow (ms) |
|---|---:|---:|
| home (recently seen) | 12.8 | 12.4 |
| search by SSN | 1.1 | 1.4 |
| search by driver's licence | 1.1 | 1.4 |
| search by last name | 1.2 | 1.3 |
| patient chart | 2.8 | 4.1 |

| Check | Result | Detail |
|---|---|---|
| SSN search finds 8bf92fdc-0cff-4945-b5a9-7fb8ddbee686 | ✅ |  |
| SSN search without dashes | ✅ |  |
| driver's licence search | ✅ |  |
| last-name search is case-insensitive through the proxy | ✅ |  |
| chart shows plaintext identity and the same clinical data as direct | ✅ |  |
| SSN search finds ba756dea-d446-44aa-a3cd-304fcb047bee | ✅ |  |
| SSN search without dashes | ✅ |  |
| driver's licence search | ✅ |  |
| last-name search is case-insensitive through the proxy | ✅ |  |
| chart shows plaintext identity and the same clinical data as direct | ✅ |  |
| SSN search finds a28437ae-41af-497f-92f7-f1ed28d35a74 | ✅ |  |
| SSN search without dashes | ✅ |  |
| driver's licence search | ✅ |  |
| last-name search is case-insensitive through the proxy | ✅ |  |
| chart shows plaintext identity and the same clinical data as direct | ✅ |  |
| SSN search finds be8fc232-6d5c-4d97-9a1b-f9b17e06c3ff | ✅ |  |
| SSN search without dashes | ✅ |  |
| driver's licence search | ✅ |  |
| last-name search is case-insensitive through the proxy | ✅ |  |
| chart shows plaintext identity and the same clinical data as direct | ✅ |  |
| SSN search finds ed043572-d676-4b8b-86d0-435151812fd4 | ✅ |  |
| SSN search without dashes | ✅ |  |
| driver's licence search | ✅ |  |
| last-name search is case-insensitive through the proxy | ✅ |  |
| chart shows plaintext identity and the same clinical data as direct | ✅ |  |
| prefix search works directly | ✅ |  |
| prefix search is refused through the proxy with a clear error | ✅ | 0A000: hedgerow: LIKE is not supported on protected column public.patients.last |
| app keeps working after the refusal | ✅ |  |
| register a patient | ✅ | HTTP 303 |
| new patient found by SSN | ✅ |  |
| new patient's identifiers are ciphertext in the database | ✅ | ssn, first, last, address, drivers |
| duplicate SSN is rejected by the unique constraint | ✅ |  |
| address update shows on the chart | ✅ |  |
| updated address is ciphertext in the database | ✅ |  |
| pgweb lists tables through the proxy | ✅ | HTTP 200 |
| pgweb shows the patients table structure | ✅ | HTTP 200 |
| pgweb table browser shows the analyst masked names, ciphertext SSNs, redacted addresses | ✅ | 25 rows |
| pgweb sort by a protected column is refused, not run on ciphertext | ✅ | HTTP 400: {"error":"pq: hedgerow: protected column public.patients.last cannot be used in ORDER BY","status":400} |
| pgweb browses and sorts an unprotected table | ✅ | HTTP 200 |
| pgweb SQL editor runs an analytic query | ✅ | HTTP 200 |
| pgweb SQL editor shows the refusal for GROUP BY a protected column | ✅ | {"error":"pq: hedgerow: protected column public.patients.last cannot be used in GROUP BY","status":400} |
| pgweb table info (size, row estimate) | ✅ | HTTP 200 |
