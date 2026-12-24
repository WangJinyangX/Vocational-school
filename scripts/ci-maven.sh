#!/usr/bin/env bash
set -euo pipefail
: "${RUNNER_TEMP:?Only in isolated CI runner}"
url=https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/3.9.16/apache-maven-3.9.16-bin.zip
archive="$RUNNER_TEMP/maven-3.9.16.zip"
curl --fail --location --retry 3 --max-time 180 "$url" -o "$archive"
printf '%s  %s\n' 'ED41650D42485CFC243FAD22158CAF9CBB5DC408CE7A09DDB94DD42A019DE929CA43065BFA450612CF12BF78B5CAFA3884B96C090DE326FF590448C933454AF3' "$archive" | sha512sum -c -
unzip -q "$archive" -d "$RUNNER_TEMP"
chmod +x "$RUNNER_TEMP/apache-maven-3.9.16/bin/mvn"
