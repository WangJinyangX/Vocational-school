#!/usr/bin/env bash
set -euo pipefail
: "${RUNNER_TEMP:?Only in isolated CI runner}"
url=https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/3.10.3/apache-maven-3.10.3-bin.zip
archive=$(mktemp "${TMPDIR:-$RUNNER_TEMP}/vocschool-maven.XXXXXXXX")
curl --fail --location --retry 3 --max-time 180 "$url" -o "$archive"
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
