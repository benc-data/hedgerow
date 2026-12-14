| Query | Expected | Result | Direct (ms) | Proxy (ms) | Notes |
|---|---|---|---:|---:|---|
| demographics | same | ✅ | 1.1 | 1.3 | 17 rows identical |
| age_bands | same | ✅ | 1.2 | 1.5 | 22 rows identical |
| top_conditions | same | ✅ | 7.4 | 7.8 | 15 rows identical |
| encounters_by_class_year | same | ✅ | 12.5 | 13.2 | 66 rows identical |
| monthly_cost_windows | same | ✅ | 7.1 | 7.1 | 28 rows identical |
| readmissions_30d | same | ✅ | 6.1 | 6.7 | 1 rows identical |
| diabetes_hba1c_bands | same | ✅ | 18.3 | 18.9 | 2 rows identical |
| med_spend_by_payer | same | ✅ | 10.8 | 11.7 | 10 rows identical |
| provider_utilization | same | ✅ | 42.1 | 41.9 | 15 rows identical |
| county_chronic_rates | same | ✅ | 6.9 | 7.4 | 14 rows identical |
| bmi_percentiles | same | ✅ | 23.0 | 26.1 | 1 rows identical |
| top_cost_patients | same | ✅ | 14.4 | 15.6 | 20 rows identical |
| temp_mart_unprotected | same | ✅ | 36.9 | 38.3 | 108 rows identical |
| diabetic_cohort_list | masked | ✅ | 6.5 | 7.6 | 339 rows; protected columns masked/ciphertext |
| select_star_sample | masked | ✅ | 1.4 | 1.7 | 50 rows; protected columns masked/ciphertext |
| lookup_by_ssn_literal | masked | ✅ | 0.7 | 0.8 | 1 rows; protected columns masked/ciphertext |
| lookup_by_ssn_param | masked | ✅ | 0.7 | 0.9 | 1 rows; protected columns masked/ciphertext |
| lookup_by_last_name_any_case | masked | ✅ | 0.8 | 1.0 | 6 rows; protected columns masked/ciphertext |
| ssn_in_list | masked | ✅ | 0.8 | 0.9 | 2 rows; protected columns masked/ciphertext |
| count_distinct_last | refused | ✅ | 1.4 | – | refused (0A000): hedgerow: protected column public.patients.last cannot be used in a function argument |
| group_by_family_name | refused | ✅ | 1.0 | – | refused (0A000): hedgerow: protected column public.patients.last cannot be used in GROUP BY |
| order_by_name | refused | ✅ | 1.1 | – | refused (0A000): hedgerow: protected column public.patients.last cannot be used in ORDER BY |
| last_name_prefix | refused | ✅ | 0.6 | – | refused (0A000): hedgerow: LIKE is not supported on protected column public.patients.last |
| lower_last | refused | ✅ | 0.9 | – | refused (0A000): hedgerow: protected column public.patients.last cannot be used in a function argument |
| ssn_area_number | refused | ✅ | 0.7 | – | refused (0A000): hedgerow: protected column public.patients.ssn cannot be used in a function argument |
| self_join_on_last | refused | ✅ | 1.4 | – | refused (0A000): hedgerow: protected column public.patients.last cannot be used in a join condition |
| ctas_protected_mart | refused | ✅ | 1.8 | – | refused (0A000): hedgerow: CREATE TABLE AS is not supported on protected table public.patients |
| copy_out | refused | ✅ | 1.7 | – | refused (0A000): hedgerow: COPY is not supported on protected table public.patients |
| duckdb: encounters by class (unprotected table) | observe | ✅ | 38.0 | 33.6 | identical to direct |
| duckdb: patients by gender (protected table, plain column) | observe | ✅ | 2.2 | – | proxy: Failed to prepare COPY: ERROR:  hedgerow: COPY is not supported on protected table public.patients |
| duckdb: patient names (protected columns) | observe | ✅ | 2.5 | – | proxy: Failed to prepare COPY: ERROR:  hedgerow: COPY is not supported on protected table public.patients |
| duckdb: postgres_query pass-through | observe | ✅ | 7.8 | 8.7 | identical to direct |
