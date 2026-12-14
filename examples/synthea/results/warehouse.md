| Query | Expected | Result | Direct (ms) | Proxy (ms) | Notes |
|---|---|---|---:|---:|---|
| demographics | same | ✅ | 0.9 | 1.1 | 17 rows identical |
| age_bands | same | ✅ | 1.0 | 1.3 | 22 rows identical |
| top_conditions | same | ✅ | 7.1 | 7.2 | 15 rows identical |
| encounters_by_class_year | same | ✅ | 11.7 | 12.1 | 66 rows identical |
| monthly_cost_windows | same | ✅ | 6.6 | 6.2 | 28 rows identical |
| readmissions_30d | same | ✅ | 5.6 | 6.2 | 1 rows identical |
| diabetes_hba1c_bands | same | ✅ | 16.3 | 17.0 | 2 rows identical |
| med_spend_by_payer | same | ✅ | 10.5 | 11.0 | 10 rows identical |
| provider_utilization | same | ✅ | 36.2 | 37.5 | 15 rows identical |
| county_chronic_rates | same | ✅ | 6.6 | 6.8 | 14 rows identical |
| bmi_percentiles | same | ✅ | 21.4 | 24.0 | 1 rows identical |
| top_cost_patients | same | ✅ | 13.6 | 15.5 | 20 rows identical |
| temp_mart_unprotected | same | ✅ | 37.8 | 35.4 | 108 rows identical |
| diabetic_cohort_list | masked | ✅ | 6.2 | 7.1 | 339 rows; protected columns masked/ciphertext |
| select_star_sample | masked | ✅ | 1.1 | 1.6 | 50 rows; protected columns masked/ciphertext |
| lookup_by_ssn_literal | masked | ✅ | 0.7 | 0.7 | 1 rows; protected columns masked/ciphertext |
| lookup_by_ssn_param | masked | ✅ | 0.7 | 0.7 | 1 rows; protected columns masked/ciphertext |
| lookup_by_last_name_any_case | masked | ✅ | 0.8 | 0.8 | 6 rows; protected columns masked/ciphertext |
| ssn_in_list | masked | ✅ | 0.8 | 0.8 | 2 rows; protected columns masked/ciphertext |
| count_distinct_last | refused | ✅ | 1.3 | – | refused (0A000): hedgerow: protected column public.patients.last cannot be used in a function argument |
| group_by_family_name | refused | ✅ | 0.9 | – | refused (0A000): hedgerow: protected column public.patients.last cannot be used in GROUP BY |
| order_by_name | refused | ✅ | 0.9 | – | refused (0A000): hedgerow: protected column public.patients.last cannot be used in ORDER BY |
| last_name_prefix | refused | ✅ | 0.5 | – | refused (0A000): hedgerow: LIKE is not supported on protected column public.patients.last |
| lower_last | refused | ✅ | 0.7 | – | refused (0A000): hedgerow: protected column public.patients.last cannot be used in a function argument |
| ssn_area_number | refused | ✅ | 0.7 | – | refused (0A000): hedgerow: protected column public.patients.ssn cannot be used in a function argument |
| self_join_on_last | refused | ✅ | 1.3 | – | refused (0A000): hedgerow: protected column public.patients.last cannot be used in a join condition |
| ctas_protected_mart | refused | ✅ | 2.0 | – | refused (0A000): hedgerow: CREATE TABLE AS is not supported on protected table public.patients |
| copy_out | refused | ✅ | 1.6 | – | refused (0A000): hedgerow: COPY is not supported on protected table public.patients |
| duckdb: encounters by class (unprotected table) | observe | ✅ | 37.5 | 30.8 | identical to direct |
| duckdb: patients by gender (protected table, plain column) | observe | ✅ | 1.8 | – | proxy: Failed to prepare COPY: ERROR:  hedgerow: COPY is not supported on protected table public.patients |
| duckdb: patient names (protected columns) | observe | ✅ | 1.9 | – | proxy: Failed to prepare COPY: ERROR:  hedgerow: COPY is not supported on protected table public.patients |
| duckdb: postgres_query pass-through | observe | ✅ | 7.5 | 7.8 | identical to direct |
