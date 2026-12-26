# Local containers, release acquisition and recovery

The default Compose arrangement has three services: `db` (non-root PostgreSQL 16.16), `api` (Java 21/Spring Boot API and source-built media tools), and `web` (Nginx/Vue). Its two named volumes hold database data and private media; DB/API use an internal private network. Only the Web gateway binds to local loopback `127.0.0.1:18174`. The separated application database role is not a superuser. Local insecure-cookie mode is intentionally restricted to this arrangement, not to a public TLS deployment.

## Source build and first installation

From a new separate checkout of the desired source revision, copy [.env.example](../.env.example) to `.env` and generate independent strong DB admin/app and one-time bootstrap admin credentials. Set `WEB_PORT=28175` for the separate source-demo project, and confirm the port and project name are unused. Environment files and real upload data are excluded from source. Never use an existing business database or media volume for first-install tests.

```powershell
$composeArgs = @('compose', '--env-file', '.env', '-p', 'vocschool-source-demo')
docker @composeArgs config --quiet
if ($LASTEXITCODE -ne 0) { throw 'Configuration check failed.' }
$env:SOURCE_REVISION = (git rev-parse HEAD)
if ($LASTEXITCODE -ne 0) { throw 'Cannot identify source revision.' }
docker @composeArgs build
if ($LASTEXITCODE -ne 0) { throw 'Source image build failed.' }
docker @composeArgs up -d --no-build --wait
if ($LASTEXITCODE -ne 0) { throw 'Services not ready.' }
docker @composeArgs ps
```

Access `http://127.0.0.1:28175`. After successful provisioning, clear the two bootstrap admin values in the original source-demo .env and run `docker @composeArgs up -d --no-build --wait --no-deps --force-recreate api`. To stop the stack while preserving data, use `docker @composeArgs stop`; to start the same containers, `docker @composeArgs start --wait`. Reopening the shell requires the same project directory and `$composeArgs`. **Do not use `down -v` on a retained environment.**

Actual build inputs are pinned in the [API Dockerfile](../deploy/Dockerfile.api), [database Dockerfile](../deploy/Dockerfile.db) and [Web Dockerfile](../web/Dockerfile):
- Maven 3.9.16 Java 21 Noble builder; Alpine 3.25.1 JRE headless/x264 packages and verified upstream FFmpeg 9.1 source-build, no full FFmpeg APK.
- Non-root PostgreSQL 16.16 official upstream source, built with SSL, ICU and system time-zone data; actual upstream regression suite and runtime identity are documented.
- Node 24.24.0 Alpine web builder; Nginx 1.30.9 Alpine 3.24 slim with maintained signed package updates.

See [media build](media-source-candidate.md), [database build](postgresql-source-candidate.md), [security history](security-candidate-plan.md) and [v1.0.1 actual acceptance](releases/v1.0.1.md).

The API media build makes at most three attempts per source archive. Interrupted transfers can resume from the saved byte offset. If the server refuses the range, the next attempt starts from byte zero. A failed download or checksum mismatch stops the build. The FFmpeg SHA-512 and SHA-256 checks and the x264 SHA-512 check run before extraction.

## Published release acquisition

### Preparing another release

The [v1.0.0 publisher](https://github.com/WangJinyangX/Vocational-school/blob/bc49dfd8c581627d2f098cb11d6a213dd8640a72/.github/workflows/publish-verified-v1.0.0.yml) and [v1.0.1 publisher](https://github.com/WangJinyangX/Vocational-school/blob/4b26ef5985a1083ea91c881126af9469a0dcd640/.github/workflows/publish-verified-v1.0.1.yml) were manual, single-use workflows tied to those exact releases. They are preserved in Git history. The [v1.0.2 controller](https://github.com/WangJinyangX/Vocational-school/blob/7381f422c77f7474cc2402b65d02c1f3a056271b/.github/workflows/publish-verified-v1.0.2.yml) followed the same single-use model for its exact R2 archive. The [verification workflow](../.github/workflows/verify.yml) checks pull requests and pushes to main without publishing.

For a new version, review a fresh source revision and build all three images from that revision. Check the version labels, run the verification and [scan gates](../scripts/scan-candidate.ps1), and test the actual candidate images with isolated data, including recovery. Publish the approved source, notices and corresponding source first. After checking anonymous access, use a separately reviewed promotion for those exact image archives under unused version tags. Compare configuration digests and ordered layer diffIDs before and after the push, record the registry digests, then verify anonymous installation. Never overwrite an existing version.

### Installing an existing release

The [v1.0.2 formal release](https://github.com/WangJinyangX/Vocational-school/releases/tag/v1.0.2) and three [Packages](https://github.com/WangJinyangX/Vocational-school/packages) are public. Use the matching source `7963932` and the [digest-pinned installation in the README](../README.md#从正式镜像快速开始). Find the published Linux/amd64 manifest and configuration digest of each image in the [v1.0.2 acceptance record](releases/v1.0.2.md#actual-published-images). Earlier [v1.0.1](releases/v1.0.1.md) and [v1.0.0](releases/v1.0.0.md) records remain bound to their own artifacts.

The tag is the frozen source snapshot, not a later delivery-document revision. Use the digest table in the public [v1.0.2 release](https://github.com/WangJinyangX/Vocational-school/releases/tag/v1.0.2) or the current README for this install.

The quickstart uses a separate Compose project and port, with the original tag's compose.yaml, .env.example and a local .local/compose.release.yaml override; preserve both Compose files and the same project name for subsequent stops and starts. Do not source-build over this published-image profile. A developer who deliberately needs to rebuild should use the independent source-demo route above.

For an existing local project, first back up and independently restore the current data, then verify exact identities and data compatibility before using the new image references. Do not initialize an existing data volume as a fresh installation.

## Backup, restore, upgrading

1. Identify the exact intended instance and stop writers (Web/API). Retain the source database and media volumes.
2. Take an actual PostgreSQL custom-format logical backup with the authorized appropriate account, and archive the private media volume consistently while writers are stopped. Compute SHA-256 and retain protected recovery metadata; do not publish these assets.
3. Prepare a **new** separate restore project and volumes, initialize database roles and restore with the matching database tool version; restore media into the actual `/var/lib/vocschool/media` mount with the app UID/GID and permissions. Verify all relevant table counts/fingerprints and file sizes/hashes against DB metadata.
4. Start the restored application with the matching version; check access permissions, readback, media playback and history. Keep the original volumes until the new environment is independently verified. Do not silently substitute a blank setup for migration of existing records.

For v1.0.2, initial installation and restore, a private old → new → old exercise, the existing-dataset upgrade, direct restart and return to the original stopped state were separately verified. See [v1.0.2 evidence](releases/v1.0.2.md). This describes an authorized non-production installation, not a promise about arbitrary datasets or production use.

Historically, the v1.0.1 actual published images passed independent anonymous fresh installation, 40-table/13-migration synthetic recovery, the separate privately restored-copy upgrade, and the actual existing local daily upgrade with two normal direct starts. All existing business-table and private media fingerprints were verified; the daily service was healthy and running at the historical acceptance endpoint, not a statement about its current state. No real user password or recovery code was used in acceptance. The earlier v1.0.0 private migration was separately tested. No automatic older-project migration is provided; existing data requires an explicitly authorized verified export and compatibility plan.

For security scanning, [scripts/scan-candidate.ps1](../scripts/scan-candidate.ps1) requires the independent current official Trivy DB and Java DB, exact four file hashes, validity and a separate candidate project. It scans clean source and actual image archives with no Docker socket inside the scanner. Do not borrow another project's cache, relax severities or remove package metadata.
