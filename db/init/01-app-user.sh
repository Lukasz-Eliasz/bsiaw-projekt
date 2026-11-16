#!/bin/bash
# Uruchamiany tylko przy pierwszym starcie bazy (pusty wolumen).
# Tworzy konto aplikacji z ograniczonymi uprawnieniami; same polecenia SQL sa
# w app-user.psql, tym samym pliku, ktorego uzywamy w Azure.
set -e

psql -v ON_ERROR_STOP=1 \
     -v app_user="$APP_DB_USER" -v app_password="$APP_DB_PASSWORD" \
     --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
     -f /docker-entrypoint-initdb.d/app-user.psql
