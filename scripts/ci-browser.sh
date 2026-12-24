#!/usr/bin/env bash
set -euo pipefail
: "${RUNNER_TEMP:?Only in isolated CI runner}"
[[ "$DATABASE_URL" == 'jdbc:postgresql://127.0.0.1:19583/voc_browser' ]] || exit 1
export MEDIA_ROOT="$RUNNER_TEMP/voc-media"
export FFMPEG_PATH="$(command -v ffmpeg)"
export FFPROBE_PATH="$(command -v ffprobe)"
export COOKIE_SECURE=false
export BOOTSTRAP_ADMIN_USERNAME=synthetic-admin
export BOOTSTRAP_ADMIN_PASSWORD="$(openssl rand -hex 24)"
export VOC_E2E_ADMIN_USERNAME="$BOOTSTRAP_ADMIN_USERNAME"
export VOC_E2E_ADMIN_PASSWORD="$BOOTSTRAP_ADMIN_PASSWORD"
export VOC_E2E_ISOLATED=true
export VOC_E2E_MEDIA_FIXTURE="$RUNNER_TEMP/synthetic-silent.mp4"
"$FFMPEG_PATH" -nostdin -v error -f lavfi -i 'color=c=green:s=320x240:r=10:d=28' -an -c:v libx264 -threads 1 -pix_fmt yuv420p "$VOC_E2E_MEDIA_FIXTURE"
java -Xmx512m -jar target/vocschool-0.1.0-SNAPSHOT.jar --server.address=127.0.0.1 > "$RUNNER_TEMP/api.log" 2>&1 &
api_pid=$!
(cd web && exec node node_modules/vite/bin/vite.js --host 127.0.0.1) > "$RUNNER_TEMP/web.log" 2>&1 &
web_pid=$!
trap 'kill "$api_pid" "$web_pid" 2>/dev/null || true; wait "$api_pid" "$web_pid" 2>/dev/null || true' EXIT
ready=false
for i in $(seq 1 60); do
  if curl --fail --silent --max-time 2 http://127.0.0.1:18174/api/catalog >/dev/null; then ready=true; break; fi
  sleep 1
done
[[ "$ready" == true ]]
cd web
npm run test:e2e
