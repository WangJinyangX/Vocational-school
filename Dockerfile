FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS java-tools
RUN apk add --no-cache --upgrade 'busybox=1.38.0-r13' 'busybox-binsh=1.38.0-r13' 'ssl_client=1.38.0-r13' 'musl=1.2.6-r9' 'musl-utils=1.2.6-r9' \
    'openjdk21-jdk=21.0.13.1_p2-r0' 'curl=8.24.0-r0' 'ca-certificates=20261020-r0' 'zlib=1.4-r0'
ENV JAVA_HOME=/usr/lib/jvm/java-21-openjdk
ENV PATH="${JAVA_HOME}/bin:${PATH}"
COPY scripts/ci-maven.sh /opt/ci-maven.sh
COPY scripts/maven-classrealm.sh /opt/maven-classrealm.sh
RUN --mount=type=tmpfs,target=/tmp TMPDIR=/tmp RUNNER_TEMP=/opt sh /opt/ci-maven.sh
ENV PATH="/opt/maven/bin:${PATH}"
RUN mvn --version

WORKDIR /work
COPY pom.xml .
COPY src ./src
# Bind the actual Maven resolver to the source POM, and export its physical build/test/plugin inputs
# from this very build step into the separately exported java-tools stage (never the runtime image).
RUN --mount=type=cache,id=vocschool-independent-m2,target=/root/.m2/repository,sharing=locked \
    pom=$(sha256sum pom.xml | cut -d' ' -f1) && repo="/root/.m2/repository/$pom" && mkdir -p "$repo" \
    && (mvn -X -Dstyle.color=never -B -ntp -U -C -Dmaven.repo.local="$repo" package >/tmp/vocschool-maven-build.log 2>&1 || { grep -E '^\[(ERROR|WARNING)\]' /tmp/vocschool-maven-build.log | tail -30; exit 1; }) \
    && sh /opt/maven-classrealm.sh /tmp/vocschool-maven-build.log > /opt/vocschool-maven-classrealm.txt \
    && test -s /opt/vocschool-maven-classrealm.txt && rm /tmp/vocschool-maven-build.log \
    && test "$(find target -maxdepth 1 -name '*.jar' -type f)" = target/vocschool.jar \
    && mkdir /opt/vocschool-maven-resolved \
    && printf '%s\n' "$pom" > /opt/vocschool-maven-resolved.pom-sha256 \
    && find "$repo" -type f \( -name '*.jar' -o -name '*.pom' \) -exec sh -c 'root=$1; out=$2; shift 2; for f do rel=${f#"$root"/}; test "$rel" != "$f" || exit 1; d="$out/$rel"; mkdir -p "$(dirname "$d")" && cp "$f" "$d" || exit 1; done' sh "$repo" /opt/vocschool-maven-resolved {} + \
    && test -n "$(find /opt/vocschool-maven-resolved -type f -name '*.jar' -print)" \
    && test -n "$(find /opt/vocschool-maven-resolved -type f -name '*.pom' -print)"

FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS media-tools
RUN apk add --no-cache --upgrade 'busybox=1.38.0-r13' 'busybox-binsh=1.38.0-r13' 'ssl_client=1.38.0-r13' 'musl=1.2.6-r9' 'musl-utils=1.2.6-r9'
RUN printf '%s\n' 'https://dl-cdn.alpinelinux.org/alpine/v3.25/main' 'https://dl-cdn.alpinelinux.org/alpine/v3.25/community' > /etc/apk/repositories \
    && apk add --no-cache 'build-base=0.5-r4' 'linux-headers=7.2.1-r0' 'nasm=3.01-r0' 'pkgconf=3.0.11-r0' 'xz=5.8.5-r0' \
        'curl=8.24.0-r0' 'ca-certificates=20261020-r0' 'zlib-dev=1.4-r0' 'x264-dev=0.164.3108-r1' \
    && addgroup -S -g 10001 mediabuild && adduser -S -D -H -u 10001 -G mediabuild -h /build mediabuild \
    && mkdir -p /build /opt/vocmedia && chown -R 10001:10001 /build /opt/vocmedia
WORKDIR /build
ENV HOME=/build
USER 10001:10001
# A dropped TLS stream can leave a partial archive. Restart from zero if Range is refused.
RUN download() { \
        offset=-; \
        for attempt in 1 2 3; do \
            http=$(curl --fail --write-out '%{response_code}' --show-error --silent --location --continue-at "$offset" --connect-timeout 20 --max-time 120 --output "$1" "$2"); \
            status=$?; \
            if [ "$http" = 416 ]; then status=33; fi; \
            case "$status:$http" in \
                0:*) return 0 ;; \
                18:*|28:*|56:*) offset=- ;; \
                33:*) offset=0 ;; \
                22:408|22:429|22:500|22:502|22:503|22:504) ;; \
                *) return "$status" ;; \
            esac; \
            if [ "$attempt" = 3 ]; then return "$status"; fi; \
            sleep "$attempt"; \
        done; \
    }; \
    download ffmpeg-9.1.tar.xz 'https://ffmpeg.org/releases/ffmpeg-9.1.tar.xz' \
    && printf '%s  %s\n' '9f1578270ebe924fad8309d254b6adbef9a710d0d5a8a78628b94ef01ae0f8ce9286a780901d9aa37f663d26c685acffaa8f4c2d6ffce956a06b6a0928d2cf96' ffmpeg-9.1.tar.xz | sha512sum -c - \
    && printf '%s  %s\n' '1a4d394ae63d190a526cd052eb4415c156b5c5e2df37efab41a7de0b8fde2433' ffmpeg-9.1.tar.xz | sha256sum -c - \
    && tar -xJf ffmpeg-9.1.tar.xz \
    && download x264-source.tar.gz 'https://distfiles.alpinelinux.org/distfiles/v3.25/x264-31e19f92f00c7003fa115047ce50978bc98c3a0d.tar.gz' \
    && printf '%s  %s\n' '707ff486677a1b5502d6d8faa588e7a03b0dee45491c5cba89341be4be23d3f2e48272c3b11d54cfc7be1b8bf4a3dfc3c3bb6d9643a6b5a2ed77539c85ecf294' x264-source.tar.gz | sha512sum -c - \
    && tar -xzf x264-source.tar.gz x264-31e19f92f00c7003fa115047ce50978bc98c3a0d/COPYING
WORKDIR /build/ffmpeg-9.1
# Native decoders/parsers remain available for ordinary MOV/MP4 input.
# No network, DVD/device components or autodetected external libraries.
RUN ./configure --prefix=/opt/vocmedia --enable-rpath --enable-gpl --enable-libx264 --enable-zlib \
        --disable-autodetect --disable-network --disable-avdevice --disable-devices --disable-ffplay --disable-hwaccels --disable-v4l2-m2m \
        --disable-encoders --enable-encoder=libx264,aac --disable-demuxers --enable-demuxer=mov --disable-muxers --enable-muxer=mp4 \
        --disable-protocols --enable-protocol=file,pipe --disable-filters \
        --enable-filter=scale,aresample,format,aformat,anull,null,trim,atrim,setpts,asetpts,transpose,hflip,vflip,rotate \
        --enable-shared --disable-static --disable-doc --disable-debug \
    && make -j2 && make install \
    && mkdir -p /opt/vocmedia/share/licenses/ffmpeg /opt/vocmedia/share/licenses/x264 \
    && cp COPYING.GPLv2 COPYING.GPLv3 COPYING.LGPLv2.1 COPYING.LGPLv3 LICENSE.md /opt/vocmedia/share/licenses/ffmpeg/ \
    && cp /build/x264-31e19f92f00c7003fa115047ce50978bc98c3a0d/COPYING /opt/vocmedia/share/licenses/x264/ \
    && printf '%s\n' 'FFmpeg 9.1: https://ffmpeg.org/releases/ffmpeg-9.1.tar.xz' \
        'SHA256 1a4d394ae63d190a526cd052eb4415c156b5c5e2df37efab41a7de0b8fde2433; no local patches' \
        'x264-libs 0.164.3108-r1: official Alpine aports commit 21efe0fb007d881e130592303c1a454434e055eb; upstream source commit 31e19f92f00c7003fa115047ce50978bc98c3a0d' \
        'See ffmpeg -buildconf for actual configure flags.' > /opt/vocmedia/share/licenses/BUILD-SOURCE.txt

FROM alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
# Only maintained Alpine 3.25 repositories; signed APK index/package validation is enabled.
# The resulting exact resolved package inventory, source/licenses and security scan remain gates.
ARG SOURCE_REVISION=development
LABEL org.opencontainers.image.revision=$SOURCE_REVISION org.opencontainers.image.version=1.1.0 org.opencontainers.image.title=Vocational-school-independent-api
ARG JAVA_VERSION=21.0.13.1_p2-r0
ARG X264_VERSION=0.164.3108-r1
ARG CURL_VERSION=8.24.0-r0
ARG BUSYBOX_VERSION=1.38.0-r13
ARG ZLIB_VERSION=1.4-r0
RUN printf '%s\n' 'https://dl-cdn.alpinelinux.org/alpine/v3.25/main' 'https://dl-cdn.alpinelinux.org/alpine/v3.25/community' > /etc/apk/repositories \
    && apk add --no-cache --upgrade "openjdk21-jre-headless=${JAVA_VERSION}" "x264-libs=${X264_VERSION}" "curl=${CURL_VERSION}" \
        "busybox=${BUSYBOX_VERSION}" "busybox-binsh=${BUSYBOX_VERSION}" "ssl_client=${BUSYBOX_VERSION}" "musl=1.2.6-r9" "musl-utils=1.2.6-r9" "zlib=${ZLIB_VERSION}" \
    && addgroup -S -g 10001 voc && adduser -S -D -H -u 10001 -G voc -s /sbin/nologin voc \
    && mkdir -p /app /var/lib/vocschool/media && chown -R 10001:10001 /app /var/lib/vocschool
COPY --from=java-tools --chown=10001:10001 /work/target/vocschool.jar /app/vocschool.jar
COPY --from=media-tools --chown=0:0 /opt/vocmedia /opt/vocmedia
WORKDIR /app
USER 10001:10001
ENV MEDIA_ROOT=/var/lib/vocschool/media FFMPEG_PATH=/opt/vocmedia/bin/ffmpeg FFPROBE_PATH=/opt/vocmedia/bin/ffprobe
RUN "$FFMPEG_PATH" -version && "$FFPROBE_PATH" -version
EXPOSE 18173
HEALTHCHECK --interval=15s --timeout=4s --retries=5 CMD curl --fail --silent --max-time 3 http://127.0.0.1:18173/api/catalog?size=1 || exit 1
ENTRYPOINT ["java","-XX:MaxRAMPercentage=65","-jar","/app/vocschool.jar"]
