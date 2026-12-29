#!/bin/sh
set -eu
umask 022
mkdir -p /opt/scanner/bin /opt/scanner/provenance /work/source
cd /work
# Official release metadata and exact SHA-256, not an untrusted replacement distribution.
curl --fail --location --proto '=https' --proto-redir '=https' --retry 3 --silent --show-error \
    https://go.dev/dl/go1.27.5.linux-amd64.tar.gz -o go.tar.gz
[ "$(wc -c < go.tar.gz)" = '70771336' ]
printf '%s  %s\n' '174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91' go.tar.gz | sha256sum -c -
tar -xzf go.tar.gz -C /opt
/opt/go/bin/go version | grep -Fx 'go version go1.27.5 linux/amd64'
# Go's public checksum database authenticates the immutable official release module and go.mod.
go mod download -json github.com/aquasecurity/trivy@v0.77.0 > /work/official-module.json
grep -F '"Sum": "h1:B3EW+sy125g++U1Qp6L4WUd1Yw4JKMM1KI7hQxH+oIA="' /work/official-module.json
grep -F '"GoModSum": "h1:5WMgMqgGT+eOqlX8euvJPYlBSaQFIHw+6FxlSlLfJV4="' /work/official-module.json
out=/opt/scanner/provenance
# Recompute the Go module canonical h1 of the actual cached ZIP and materialize exactly those bytes.
# Never trust a possibly altered extracted Go cache directory merely because metadata reports a checksum.
zip="$GOMODCACHE/cache/download/github.com/aquasecurity/trivy/@v/v0.77.0.zip"
GO111MODULE=off go vet /usr/local/bin/verify-module.go
GO111MODULE=off go run /usr/local/bin/verify-module.go "$zip" /work/source > "$out/source-archive.json"
printf '%s  %s\n' '530e378bcaf0b598f107d39c5b0bbf76f4316617b45964d7f6f9bdab8c1b9d52' /work/source/go.mod \
    'c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4' /work/source/LICENSE | sha256sum -c -
cd /work/source
cp go.mod "$out/original-go.mod"
cp go.sum "$out/original-go.sum"
cp LICENSE "$out/LICENSE"
# The official maintained main has selected x/net 0.64.0; use only the security update and its required MVS closure.
go get golang.org/x/net@v0.64.0
go mod download -json all > "$out/module-downloads.json"
go mod verify
go list -mod=readonly -m -json all > "$out/selected-modules.json"
go list -mod=readonly -deps ./cmd/trivy/ > "$out/compiled-packages.txt"
# Export the actual package/module graph (including test-only dependencies) before running the tests.
go list -mod=readonly -deps -test -json ./pkg/version/... > "$out/test-packages.json"
go test -p 2 -mod=readonly ./pkg/version/...
go vet -mod=readonly ./pkg/version/...
go mod verify
go build -p 2 -mod=readonly -trimpath -buildvcs=false \
    -ldflags '-s -w -extldflags "-static" -X github.com/aquasecurity/trivy/pkg/version/app.ver=0.77.0' \
    -o /opt/scanner/bin/trivy ./cmd/trivy/
cp go.mod go.sum "$out/"
go version -m /opt/scanner/bin/trivy > "$out/build-info.txt"
/opt/scanner/bin/trivy --version | grep -Fx 'Version: 0.77.0'
grep -F 'go1.27.5' "$out/build-info.txt"
grep -F 'golang.org/x/net' "$out/build-info.txt" | grep -F 'v0.64.0' | grep -F 'h1:53ifrhEzp+ONK30skBCpjs0ucZyn/eIpWUhqQQjrFNM='
# Record input identity independently from build-cache contents; the compiled module set is scanned, not a cache pretending to be runtime.
cat > "$out/source-identity.txt" <<'EOF'
upstream=v0.77.0
source_commit=4443afacf0ed5869ea54462418ba06d9aaecdc0d
module_sum=h1:B3EW+sy125g++U1Qp6L4WUd1Yw4JKMM1KI7hQxH+oIA=
module_go_mod_sum=h1:5WMgMqgGT+eOqlX8euvJPYlBSaQFIHw+6FxlSlLfJV4=
go_archive_sha256=174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91
x_net_selected=v0.64.0
x_net_sum=h1:53ifrhEzp+ONK30skBCpjs0ucZyn/eIpWUhqQQjrFNM=
license=Apache-2.0
kind=local-maintenance-build-not-upstream-binary
EOF
