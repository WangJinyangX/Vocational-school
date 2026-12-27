#!/bin/sh
# Linux x86_64 runners and the isolated Alpine build stage use the same npm lock.
set -eu
: "${RUNNER_TEMP:?Missing isolated tool directory}"
case "$1" in
  glibc) platform=linux-x64
    digest=0f8d9d2902aa10918627b102487905f0157633f9d33fa6493ebd69d698772c7a3bf51e163e270b4437b077d3bbc8b467131131366af4df761e6d613c20d1c03e ;;
  musl) platform=linux-x64-musl
    digest=18ca008ecc80aa0984ffca0ebf2cecf37e939df09b7739b7947d72758f16dd27edb42c3c5b27e0acdfcd4867a9f6e9961fdc0d62c8f11cdbff2015e90e04daac ;;
  *) exit 2 ;;
esac
version=1.5.0
tools="$RUNNER_TEMP/web-tools"
mkdir "$tools"
archive=$(mktemp "${TMPDIR:-$RUNNER_TEMP}/vocschool-bun.XXXXXXXX")
url="https://registry.npmjs.org/@oven/bun-$platform/-/bun-$platform-$version.tgz"
curl --fail --silent --show-error --location --retry 3 --max-time 240 "$url" -o "$archive"
printf '%s  %s\n' "$digest" "$archive" | sha512sum -c -
tar -xzf "$archive" -C "$tools" package/bin/bun
test "$("$tools/package/bin/bun" --version)" = "$version"
test -f package-lock.json
test ! -e bun.lock
test ! -e bun.lockb
BUN_TELEMETRY_DISABLE=1 "$tools/package/bin/bun" install --frozen-lockfile --ignore-scripts
test ! -e bun.lock
test ! -e bun.lockb
node --input-type=commonjs <<'NODE'
const fs = require("node:fs")
const expected = new Set()
const required = new Set()
const installed = new Set()
for (const [path, pkg] of Object.entries(require("./package-lock.json").packages)) {
  if (!path) continue
  const id = path.split("node_modules/").at(-1) + "@" + pkg.version
  expected.add(id)
  if (!pkg.optional) required.add(id)
}
// Package managers may hoist a nested dependency to a different directory.
for (const file of fs.globSync("node_modules/**/package.json")) {
  if (!/(^|\/)node_modules\/(?:@[^/]+\/)?[^/]+\/package.json$/.test(file.replaceAll("\\", "/"))) continue
  const {name, version} = JSON.parse(fs.readFileSync(file, "utf8"))
  const id = name + "@" + version
  if (!expected.has(id)) throw Error("Unreviewed package " + id)
  installed.add(id)
}
for (const id of required) {
  if (!installed.has(id)) throw Error("Missing locked package " + id)
}
console.log("Verified installed packages:", installed.size)
NODE
