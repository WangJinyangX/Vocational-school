FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS web-tools
RUN apk add --no-cache --upgrade 'busybox=1.37.0-r35' 'busybox-binsh=1.37.0-r35' 'ssl_client=1.37.0-r35' 'musl=1.2.6-r5' 'musl-utils=1.2.6-r5' \
        'zlib=1.4-r0' 'curl=8.23.0-r0' 'ca-certificates=20261020-r0' 'nodejs=24.24.0-r0'
WORKDIR /work
COPY package.json package-lock.json install-locked.sh ./
RUN --mount=type=tmpfs,target=/tmp --mount=type=cache,id=vocschool-independent-bun,target=/root/.bun/install/cache,sharing=locked \
    TMPDIR=/tmp RUNNER_TEMP=/opt sh install-locked.sh musl

COPY index.html tsconfig.json vite.config.ts ./
COPY src ./src
RUN node --run build

FROM nginx:1.30.9-alpine3.24-slim@sha256:2192246648c6f5e77d39051cc572201eca0eb006a4bad0347eeab4768415b682
ARG SOURCE_REVISION=development
LABEL org.opencontainers.image.revision=$SOURCE_REVISION org.opencontainers.image.version=1.1.0 org.opencontainers.image.title=Vocational-school-independent-web
ARG BUSYBOX_VERSION=1.37.0-r35
ARG ZLIB_VERSION=1.4-r0
# Only signed maintenance updates from Alpine 3.24 main; no community additions.
RUN apk add --no-cache --upgrade "busybox=${BUSYBOX_VERSION}" "busybox-binsh=${BUSYBOX_VERSION}" "ssl_client=${BUSYBOX_VERSION}" "musl=1.2.6-r5" "musl-utils=1.2.6-r5" "zlib=${ZLIB_VERSION}"
COPY nginx.conf /etc/nginx/nginx.conf
COPY --from=web-tools /work/dist /usr/share/nginx/html
USER nginx
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=3s --retries=3 CMD wget -q --spider http://127.0.0.1:8080/ || exit 1
ENTRYPOINT ["nginx","-g","daemon off;"]
