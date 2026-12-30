FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS postgres-tools
RUN apk add --no-cache --upgrade 'busybox=1.38.0-r13' 'busybox-binsh=1.38.0-r13' 'ssl_client=1.38.0-r13' 'musl=1.2.6-r9' 'musl-utils=1.2.6-r9'
RUN printf '%s\n' 'https://dl-cdn.alpinelinux.org/alpine/v3.25/main' > /etc/apk/repositories \
    && apk add --no-cache 'build-base=0.5-r4' 'linux-headers=7.2.1-r0' 'pkgconf=3.0.11-r0' 'bison=3.8.2-r3' 'flex=2.6.4-r8' \
        'perl=5.44.0-r0' 'bzip2=1.0.8-r6' 'curl=8.24.0-r0' 'ca-certificates=20261020-r0' \
        'readline-dev=8.3.3-r1' 'zlib-dev=1.4-r0' 'openssl-dev=3.5.10-r0' 'icu-dev=78.3-r0' 'icu-data-full=78.3-r0' 'tzdata=2026f-r0' \
    && addgroup -S -g 10001 pgbuild && adduser -S -D -H -u 10001 -G pgbuild -h /build pgbuild \
    && mkdir -p /build /opt/postgresql && chown -R 10001:10001 /build /opt/postgresql
ARG PG_VERSION=16.16
ARG PG_SOURCE_SHA256=9d5cd8633043b75740d5d59749c6b7365e6aeb53c47098b1a5e80bb18f87881a
WORKDIR /build
ENV HOME=/build
USER 10001:10001
RUN curl --fail --show-error --silent --location --retry 2 --output postgresql.tar.bz2 "https://ftp.postgresql.org/pub/source/v${PG_VERSION}/postgresql-${PG_VERSION}.tar.bz2" \
    && printf '%s  %s\n' "$PG_SOURCE_SHA256" postgresql.tar.bz2 | sha256sum -c - \
    && tar -xjf postgresql.tar.bz2
WORKDIR /build/postgresql-16.16
# Use the upstream release without patches; keep the standard tools, ICU, TLS,
# system timezone data and compressed logical backups. Test as non-root.
RUN ./configure --prefix=/opt/postgresql --with-ssl=openssl --with-icu --with-system-tzdata=/usr/share/zoneinfo \
    && make -j2 && make check && make install

FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
ARG SOURCE_REVISION=development
LABEL org.opencontainers.image.revision=$SOURCE_REVISION org.opencontainers.image.version=1.1.0 org.opencontainers.image.title=Vocational-school-independent-db dev.vocschool.postgresql.version=16.16
# No privilege-switch helper or developer tools are needed at runtime.
# The package manager retains the installed database; exact runtime SBOM and
# source-built PostgreSQL identity must supplement the complete image scan.
RUN printf '%s\n' 'https://dl-cdn.alpinelinux.org/alpine/v3.25/main' > /etc/apk/repositories \
    && apk add --no-cache --upgrade 'busybox=1.38.0-r13' 'busybox-binsh=1.38.0-r13' 'ssl_client=1.38.0-r13' \
        'musl=1.2.6-r9' 'musl-utils=1.2.6-r9' 'readline=8.3.3-r1' 'zlib=1.4-r0' 'libcrypto3=3.5.10-r0' 'libssl3=3.5.10-r0' \
        'icu-libs=78.3-r0' 'icu-data-full=78.3-r0' 'tzdata=2026f-r0' 'ca-certificates=20261020-r0' \
    && addgroup -S -g 70 postgres && adduser -S -D -H -u 70 -G postgres -h /var/lib/postgresql postgres \
    && mkdir -p /var/lib/postgresql/data /usr/share/licenses/postgresql /usr/share/doc/postgresql /usr/local/lib/vocschool \
    && chown -R 70:70 /var/lib/postgresql && chmod 0700 /var/lib/postgresql/data
COPY --from=postgres-tools --chown=0:0 /opt/postgresql /opt/postgresql
COPY --from=postgres-tools --chown=0:0 /build/postgresql-16.16/COPYRIGHT /usr/share/licenses/postgresql/COPYRIGHT
COPY db-entrypoint.sh /usr/local/bin/voc-db-entrypoint
COPY init-db.sh /usr/local/lib/vocschool/init-db.sh
RUN chmod 0755 /usr/local/bin/voc-db-entrypoint /usr/local/lib/vocschool/init-db.sh \
    && printf '%s\n' 'PostgreSQL 16.16; official source:' 'https://ftp.postgresql.org/pub/source/v16.16/postgresql-16.16.tar.bz2' \
        'SHA256 9d5cd8633043b75740d5d59749c6b7365e6aeb53c47098b1a5e80bb18f87881a' \
        'configure --prefix=/opt/postgresql --with-ssl=openssl --with-icu --with-system-tzdata=/usr/share/zoneinfo; no local patches' \
        > /usr/share/doc/postgresql/BUILD-SOURCE.txt
ENV PATH=/opt/postgresql/bin:$PATH PGDATA=/var/lib/postgresql/data
USER 70:70
RUN postgres --version && initdb --version && pg_dump --version && pg_restore --version && psql --version
EXPOSE 5432
STOPSIGNAL SIGINT
HEALTHCHECK --interval=5s --timeout=3s --retries=20 CMD pg_isready -h 127.0.0.1 -U voc_admin -d vocschool
ENTRYPOINT ["/usr/local/bin/voc-db-entrypoint"]
CMD ["postgres", "-c", "shared_buffers=64MB", "-c", "max_connections=30"]
