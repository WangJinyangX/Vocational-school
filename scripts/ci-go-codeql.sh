#!/usr/bin/env bash
# Default setup rejects Go until Go actually exists on main. Analyze this PR's own
# Go source with the official runner CodeQL bundle without uploading over Default Setup.
set -euo pipefail
umask 077
root=$(git rev-parse --show-toplevel)
cd "$root"
[[ "$(git rev-parse HEAD)" == "$GITHUB_SHA" && "$GITHUB_REPOSITORY_ID" == 1510230919 && "$GITHUB_EVENT_NAME" == pull_request ]]
[[ "$PR_HEAD" =~ ^[0-9a-f]{40}$ ]]
mapfile -t bundles < <(find "$RUNNER_TOOL_CACHE/CodeQL" -mindepth 2 -maxdepth 2 -name x64 -type d | LC_ALL=C sort)
(( ${#bundles[@]} == 1 ))
bundle=${bundles[0]}
[[ -f "$bundle/pinned-version" && -f "$bundle.complete" && -x "$bundle/codeql/codeql" ]]
codeql="$bundle/codeql/codeql"
dest="$RUNNER_TEMP/vocschool-go-codeql-private"
[[ -d "$dest" && -s "$dest/recipient.pem" ]]
"$codeql" version --format=json > "$dest/codeql-version.json"
sha256sum "$codeql" | cut -d ' ' -f 1 > "$dest/codeql-executable.sha256"
# Use the same public authenticated Go toolchain as the actual maintenance build.
# No project dependencies, credentials or extra package sources are needed here.
archive="$RUNNER_TEMP/vocschool-codeql-go.tar.gz"
curl --fail --location --proto '=https' --proto-redir '=https' --retry 3 --silent --show-error https://go.dev/dl/go1.27.5.linux-amd64.tar.gz -o "$archive"
[[ "$(wc -c < "$archive")" == 70771336 ]]
printf '%s  %s\n' 174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91 "$archive" | sha256sum -c -
mkdir "$RUNNER_TEMP/vocschool-codeql-go"
tar -xzf "$archive" -C "$RUNNER_TEMP/vocschool-codeql-go"
export PATH="$RUNNER_TEMP/vocschool-codeql-go/go/bin:$PATH"
export GOTOOLCHAIN=local GO111MODULE=off GOOS=linux GOARCH=amd64 CGO_ENABLED=0 GOPROXY=off GOMAXPROCS=2
go version | grep -Fx 'go version go1.27.5 linux/amd64'
export GOCACHE="$RUNNER_TEMP/vocschool-codeql-go-cache"
db="$RUNNER_TEMP/vocschool-go-codeql-db"
"$codeql" database create --language=go --source-root="$root" --build-mode=manual --command="go build -a -trimpath -o $RUNNER_TEMP/vocschool-codeql-helper deploy/docker/trivy/verify-module.go" "$db" > "$dest/database-create.log" 2>&1 || { echo 'Go CodeQL database creation failed; raw diagnostic will be sealed.' >&2; exit 1; }
"$codeql" database analyze --format=sarifv2.1.0 --sarif-add-baseline-file-info --sarif-category=vocschool-go-pr --output="$dest/go-codeql.sarif" "$db" 'codeql/go-queries:codeql-suites/go-code-scanning.qls' > "$dest/database-analyze.log" 2>&1 || { echo 'Go CodeQL analysis failed; raw diagnostic will be sealed.' >&2; exit 1; }
python3 - "$root" "$db" "$dest" <<'PY'
import hashlib,json,os,sys,zipfile
from pathlib import Path
root,db,dest=map(Path,sys.argv[1:]);relative='deploy/docker/trivy/verify-module.go';source=(root/relative).read_bytes()
with zipfile.ZipFile(db/'src.zip') as zs:
    matches=[n for n in zs.namelist() if n==relative or n.endswith('/'+relative)]
    assert len(matches)==1 and zs.read(matches[0])==source, 'exact actual Go source not extracted'
raw=(dest/'go-codeql.sarif').read_bytes();sarif=json.loads(raw);runs=sarif['runs'];assert sarif['version']=='2.1.0' and runs and all(r['tool']['driver']['name']=='CodeQL' and isinstance(r.get('results'),list) for r in runs)
assert all(inv.get('executionSuccessful') is not False for r in runs for inv in r.get('invocations',[])), 'CodeQL reported incomplete analysis'
report={'source':os.environ['GITHUB_SHA'],'prHead':os.environ['PR_HEAD'],'run':os.environ['GITHUB_RUN_ID'],'attempt':os.environ['GITHUB_RUN_ATTEMPT'],'relative':relative,'sourceSHA256':hashlib.sha256(source).hexdigest(),'sarifSHA256':hashlib.sha256(raw).hexdigest(),'goVersion':'go1.27.5','suite':'go-code-scanning.qls','results':sum(len(r['results']) for r in runs),'uploadedToDefaultSetup':False}
(dest/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print('ACTUAL_GO_CODEQL',report['source'],report['prHead'],report['sarifSHA256'],report['results']);assert report['results']==0,'unresolved independent Go CodeQL findings'
PY
