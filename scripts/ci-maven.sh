#!/usr/bin/env bash
set -euo pipefail
: "${RUNNER_TEMP:?Only in isolated CI runner}"
# The Apache project distribution is the canonical release asset, independently
# confirmed to be byte-identical to the previously pinned Maven Central archive.
# curl respects a server Retry-After; do not switch identities or retry the same
# failed response without the normal bounded backoff.
url=https://downloads.apache.org/maven/maven-3/3.10.3/binaries/apache-maven-3.10.3-bin.zip
archive=$(mktemp "${TMPDIR:-$RUNNER_TEMP}/vocschool-maven.XXXXXXXX")
curl --fail --location --proto '=https' --proto-redir '=https' --retry 3 --retry-max-time 240 --max-time 180 "$url" -o "$archive"
[ "$(wc -c < "$archive")" -eq 9439663 ]
printf '%s  %s\n' '008350813d96c3c8acfb9aab794f4ee6604d6834a48b313201a4dbd37836b65b1a116dd1f70a6352155fd9cde0296574beb00ee74e9d3484ecd233932d298fe9' "$archive" | sha512sum -c -
(cd "$RUNNER_TEMP" && jar xf "$archive")
# The pinned distribution embeds sample proxy and server credentials in XML
# comments. Keep the license and every active setting, including the HTTP blocker.
settings="$RUNNER_TEMP/apache-maven-3.10.3/conf/settings.xml"
awk '
  /^[[:space:]]+<!--/ { example = 1 }
  !example { print }
  /-->[[:space:]]*$/ { example = 0 }
  END { if (example) exit 1 }
' "$settings" > "$settings.active"
mv "$settings.active" "$settings"
chmod +x "$RUNNER_TEMP/apache-maven-3.10.3/bin/mvn"
ln -s "$RUNNER_TEMP/apache-maven-3.10.3" "$RUNNER_TEMP/maven"
