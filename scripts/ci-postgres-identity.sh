#!/bin/sh
# Read-only identity proof for the actual unique GitHub service, never the daily database.
set -eu
case "${FIXTURE_ID:-}" in *[!a-f0-9]*|'') exit 2;; esac
[ "${#FIXTURE_ID}" -eq 64 ]
expected='ghcr.io/wangjinyangx/vocational-school-db@sha256:e9833e67b092a85ea58ea2d27accf30364ed931383757094497fd88e59f4a78e'
[ "$(docker inspect --type container --format '{{.Config.Image}}' "$FIXTURE_ID")" = "$expected" ]
[ "$DATABASE_USER" = voc_app ]
result=$(docker exec -e PGPASSWORD="$DATABASE_PASSWORD" "$FIXTURE_ID" psql -X -h 127.0.0.1 -U "$DATABASE_USER" -d vocschool -At -v ON_ERROR_STOP=1 -c "SELECT current_user || '|' || CASE WHEN rolsuper THEN 'true' ELSE 'false' END || '|' || current_database() FROM pg_roles WHERE rolname=current_user")
[ "$result" = 'voc_app|false|vocschool' ]
printf 'ACTUAL_FIXED_TEST_POSTGRES_ROLE %s %s\n' "$FIXTURE_ID" "$result"
