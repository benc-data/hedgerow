#!/bin/sh
# Roles and the two databases. Passwords equal role names: test setup only.
set -e
psql -v ON_ERROR_STOP=1 -U postgres <<'SQL'
CREATE ROLE clinic_app LOGIN PASSWORD 'clinic_app';
CREATE ROLE analyst LOGIN PASSWORD 'analyst';
CREATE ROLE fv_catalog LOGIN PASSWORD 'fv_catalog';
CREATE DATABASE clinic;
CREATE DATABASE ref;
SQL
for db in clinic ref; do
  psql -v ON_ERROR_STOP=1 -U postgres -d "$db" -f /docker-entrypoint-initdb.d/schema.sql.in
done
