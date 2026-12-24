FROM node:24.24.0-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f AS build
WORKDIR /work
COPY package.json package-lock.json ./
RUN --mount=type=cache,id=vocschool-independent-npm,target=/root/.npm,sharing=locked npm ci --ignore-scripts --no-audit --no-fund
COPY index.html tsconfig.json vite.config.ts ./
COPY src ./src
RUN npm run build
FROM nginx:1.30.9-alpine3.24-slim@sha256:2192246648c6f5e77d39051cc572201eca0eb006a4bad0347eeab4768415b682
ARG SOURCE_REVISION=development
LABEL org.opencontainers.image.revision=$SOURCE_REVISION org.opencontainers.image.version=0.1.0-SNAPSHOT org.opencontainers.image.title=Vocational-school-independent-web
ARG BUSYBOX_VERSION=1.37.0-r35
ARG ZLIB_VERSION=1.4-r0
# Only signed maintenance updates from Alpine 3.24 main; no community additions.
RUN apk add --no-cache --upgrade "busybox=${BUSYBOX_VERSION}" "busybox-binsh=${BUSYBOX_VERSION}" "ssl_client=${BUSYBOX_VERSION}" "zlib=${ZLIB_VERSION}"
COPY nginx.conf /etc/nginx/nginx.conf
COPY --from=build /work/dist /usr/share/nginx/html
USER nginx
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=3s --retries=3 CMD wget -q --spider http://127.0.0.1:8080/ || exit 1
ENTRYPOINT ["nginx","-g","daemon off;"]
