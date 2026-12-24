#!/bin/sh
set -eu
# Only executed inside the new postgres service's empty database.
: "${VOC_APP_PASSWORD:?VOC_APP_PASSWORD must be configured}"
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" --set app_password="$VOC_APP_PASSWORD" <<'SQL'
CREATE ROLE voc_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD :'app_password';
ALTER DATABASE vocschool OWNER TO voc_app;
ALTER SCHEMA public OWNER TO voc_app;
SQL
