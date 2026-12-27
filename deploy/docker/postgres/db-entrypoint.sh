#!/bin/sh
set -eu
umask 077

# Original entrypoint for this isolated, non-root PostgreSQL source build only.
# No root/chown fallback or automatic replacement of a nonempty data directory.
fail() { printf '%s\n' "$1" >&2; exit 1; }
[ "$(id -u)" = '70' ] && [ "$(id -g)" = '70' ] || fail 'PostgreSQL must run as UID/GID 70.'
[ "${PGDATA:-}" = '/var/lib/postgresql/data' ] || fail 'Unexpected PGDATA path.'
[ "${POSTGRES_USER:-}" = 'voc_admin' ] && [ "${POSTGRES_DB:-}" = 'vocschool' ] || fail 'Unexpected database bootstrap names.'
[ "${1:-}" = 'postgres' ] || fail 'Only the PostgreSQL server may run through this entrypoint.'
[ -d "$PGDATA" ] && [ -w "$PGDATA" ] || fail 'PGDATA must be an owned, writable independent volume.'
[ "$(stat -c '%u:%g' "$PGDATA")" = '70:70' ] || fail 'PGDATA owner must be UID/GID 70.'
chmod 0700 "$PGDATA"
marker="$PGDATA/.vocschool-initialized"

if [ ! -e "$PGDATA/PG_VERSION" ]; then
    [ -z "$(find "$PGDATA" -mindepth 1 -maxdepth 1 -print -quit)" ] || fail 'Nonempty uninitialized PGDATA; inspect manually.'
    : "${POSTGRES_PASSWORD:?Set dedicated database admin password}"
    : "${VOC_APP_PASSWORD:?Set dedicated database app password}"
    scratch=$(mktemp -d /tmp/voc-pg-init.XXXXXX)
    pwfile="$scratch/admin-password"
    socket="$scratch/socket"
    log="$scratch/postgres.log"
    mkdir -m 0700 "$socket"
    started=0
    cleanup() {
        if [ "$started" = 1 ]; then pg_ctl -D "$PGDATA" -m fast -w stop >/dev/null 2>&1 || :; fi
        rm -f "$pwfile" "$log"
        rmdir "$socket" "$scratch" 2>/dev/null || :
        unset PGPASSWORD PGHOST
    }
    trap cleanup EXIT
    trap 'exit 1' HUP INT TERM
    printf '%s\n' "$POSTGRES_PASSWORD" > "$pwfile"
    initdb -D "$PGDATA" --username="$POSTGRES_USER" --pwfile="$pwfile" \
        --auth-local=scram-sha-256 --auth-host=scram-sha-256 --encoding=UTF8 \
        --locale=C --locale-provider=icu --icu-locale=und
    rm -f "$pwfile"
    # Only the application role may connect remotely, on the isolated network.
    printf '\n%s\n' 'host vocschool voc_app all scram-sha-256' >> "$PGDATA/pg_hba.conf"
    started=1
    pg_ctl -D "$PGDATA" -l "$log" -o "-c listen_addresses='' -c unix_socket_directories='$socket'" -w start
    export PGHOST="$socket" PGPASSWORD="$POSTGRES_PASSWORD"
    createdb --username "$POSTGRES_USER" --owner "$POSTGRES_USER" "$POSTGRES_DB"
    /bin/sh /usr/local/lib/vocschool/init-db.sh
    pg_ctl -D "$PGDATA" -m fast -w stop
    started=0
    cleanup
    trap - EXIT HUP INT TERM
    # A partially initialized cluster is never silently resumed or deleted.
    printf '%s\n' '16' > "$marker.tmp"
    mv "$marker.tmp" "$marker"
else
    [ "$(cat "$PGDATA/PG_VERSION")" = '16' ] || fail 'Data version is not PostgreSQL 16.'
    [ -f "$marker" ] && [ "$(cat "$marker")" = '16' ] || fail 'Independent bootstrap marker absent; inspect manually.'
fi

unset POSTGRES_PASSWORD VOC_APP_PASSWORD PGPASSWORD PGHOST
exec "$@" -D "$PGDATA" -c listen_addresses='*' -c unix_socket_directories=/tmp
