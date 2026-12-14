-- Demo schema and roles. Passwords equal role names: demo only.
CREATE ROLE app_rw LOGIN PASSWORD 'app_rw';
CREATE ROLE analytics LOGIN PASSWORD 'analytics';
CREATE ROLE fv_catalog LOGIN PASSWORD 'fv_catalog';

CREATE TABLE users (
  id         serial PRIMARY KEY,
  email      varchar(255) CONSTRAINT users_email_key UNIQUE NOT NULL,
  ssn        varchar(11),
  full_name  varchar(100),
  plan       text NOT NULL DEFAULT 'free',
  created_at timestamptz NOT NULL DEFAULT now()
);
GRANT SELECT, INSERT, UPDATE, DELETE ON users TO app_rw;
GRANT USAGE ON SEQUENCE users_id_seq TO app_rw;
GRANT SELECT ON users TO analytics;
