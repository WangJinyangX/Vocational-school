#!/bin/sh
set -eu
# Only executed inside the new postgres service's empty database.
: "${VOC_APP_PASSWORD:?VOC_APP_PASSWORD must be configured}"
psql -X -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
\getenv app_password VOC_APP_PASSWORD
CREATE ROLE voc_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD :'app_password';
ALTER DATABASE vocschool OWNER TO voc_app;
ALTER SCHEMA public OWNER TO voc_app;
SQL
