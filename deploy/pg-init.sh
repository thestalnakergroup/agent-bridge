#!/bin/sh
# Sourced by the official PostgreSQL entrypoint only for a fresh data volume.
# No passwords in arguments, SQL logs, or Compose environment definitions.
(
    set -eu
    APP_PASSWORD="$(cat /run/secrets/pg_app_password)"
    export APP_PASSWORD
    PGOPTIONS="-c log_statement=none -c log_min_error_statement=panic" psql --no-psqlrc --set=ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
\getenv app_password APP_PASSWORD
CREATE ROLE bridge_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD :'app_password';
REVOKE ALL ON DATABASE agent_bridge FROM PUBLIC;
GRANT CONNECT ON DATABASE agent_bridge TO bridge_app;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE, CREATE ON SCHEMA public TO bridge_app;
SQL
)
