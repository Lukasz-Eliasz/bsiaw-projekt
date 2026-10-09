#!/bin/bash
# Uruchamiany tylko przy pierwszym starcie bazy (pusty wolumen).
# Tworzy konto aplikacji z ograniczonymi uprawnieniami,
# zeby Flask nie laczyl sie z baza jako administrator.
set -e

psql -v ON_ERROR_STOP=1 \
     -v app_user="$APP_DB_USER" -v app_password="$APP_DB_PASSWORD" \
     --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
CREATE ROLE :"app_user" LOGIN PASSWORD :'app_password';
GRANT CONNECT ON DATABASE :"DBNAME" TO :"app_user";
GRANT USAGE ON SCHEMA public TO :"app_user";
ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO :"app_user";
ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO :"app_user";
SQL
