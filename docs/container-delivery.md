# Local containers, release acquisition and recovery

The default Compose arrangement has three services: `db` (non-root PostgreSQL 16.16), `api` (Java 21/Spring Boot API and source-built media tools), and `web` (Nginx/Vue). Its two named volumes hold database data and private media; DB/API use an internal private network. Only the Web gateway binds to local loopback `127.0.0.1:18174`. The separated application database role is not a superuser. Local insecure-cookie mode is intentionally restricted to this arrangement, not to a public TLS deployment.

## Source build and first installation

From a new separate checkout, copy [.env.example](../.env.example) to `.env` and generate independent strong DB admin/app and one-time bootstrap admin credentials. Environment files and real upload data are excluded from source. Never use an existing business database or media volume for first-install tests.

```powershell
docker compose config --quiet
$env:SOURCE_REVISION = (git rev-parse HEAD)
docker compose build
docker compose up -d --no-build --wait
docker compose ps
```

Access `http://127.0.0.1:18174`. Remove bootstrap admin settings after successful provisioning and recreate only the new API service with the updated configuration. To stop the stack while preserving data, use `docker compose stop`. **Do not use `down -v` on a retained environment.**

Actual build inputs are pinned in the [API Dockerfile](../deploy/Dockerfile.api), [database Dockerfile](../deploy/Dockerfile.db) and [Web Dockerfile](../web/Dockerfile):
- Maven 3.9.16 Java 21 Noble builder; Alpine 3.25.1 JRE headless/x264 packages and verified upstream FFmpeg 9.1 source-build, no full FFmpeg APK.
- Non-root PostgreSQL 16.16 official upstream source, built with SSL, ICU and system time-zone data; actual upstream regression suite and runtime identity are documented.
- Node 24.24.0 Alpine web builder; Nginx 1.30.9 Alpine 3.24 slim with maintained signed package updates.

See [media build](media-source-candidate.md), [database build](postgresql-source-candidate.md), [security history](security-candidate-plan.md) and [v1.0.1 actual acceptance](releases/v1.0.1.md).

## Published release acquisition

The independent [v1.0.1 Release](https://github.com/WangJinyangX/Vocational-school/releases/tag/v1.0.1) and three [Packages](https://github.com/WangJinyangX/Vocational-school/packages) are public and independently verified. For a fresh deployment use the matching v1.0.1 source (`8499ffe`) and a local Compose override that pins the actual published manifest digests, rather than rebuilding. Check the Release page for the current formal release marking; [v1.0.0](releases/v1.0.0.md) is a separate historical release, not a substitute for the v1.0.1 image digests.

```yaml
services:
  api:
    image: ghcr.io/wangjinyangx/vocational-school-api@sha256:53dcc478a41d35a081514e7c1b24b5fd1e0432babab7fd9076c4ff53a787fdf1
    pull_policy: never
  web:
    image: ghcr.io/wangjinyangx/vocational-school-web@sha256:6a67486364f83aa19f959ba74f93f3a776f55e74c9daee5024ec523b79b29515
    pull_policy: never
  db:
    image: ghcr.io/wangjinyangx/vocational-school-db@sha256:196c03aba9cfb87b15c11912bb2141404088967661c8e710afbd1227173078bc
    pull_policy: never
```

Save as a local `compose.release.yaml` alongside the **v1.0.1** Compose file, copy its environment example to `.env`, and configure unique strong local credentials. First pull the three exact digest references, then start without rebuilding:

```powershell
docker pull ghcr.io/wangjinyangx/vocational-school-api@sha256:53dcc478a41d35a081514e7c1b24b5fd1e0432babab7fd9076c4ff53a787fdf1
docker pull ghcr.io/wangjinyangx/vocational-school-web@sha256:6a67486364f83aa19f959ba74f93f3a776f55e74c9daee5024ec523b79b29515
docker pull ghcr.io/wangjinyangx/vocational-school-db@sha256:196c03aba9cfb87b15c11912bb2141404088967661c8e710afbd1227173078bc
docker compose -f compose.yaml -f compose.release.yaml config --quiet
docker compose -f compose.yaml -f compose.release.yaml up -d --no-build --pull never --wait
```

Access `http://127.0.0.1:18174`. Remove the one-time bootstrap settings after successful provisioning, and use the same two Compose files for later stops and direct starts:

```powershell
docker compose -f compose.yaml -f compose.release.yaml stop
docker compose -f compose.yaml -f compose.release.yaml start --wait
```

For an existing local project, first back up and independently restore the current data, then verify exact identities and data compatibility before using the new image references. Do not initialize an existing data volume as a fresh installation.

## Backup, restore, upgrading

1. Identify the exact intended instance and stop writers (Web/API). Retain the source database and media volumes.
2. Take an actual PostgreSQL custom-format logical backup with the authorized appropriate account, and archive the private media volume consistently while writers are stopped. Compute SHA-256 and retain protected recovery metadata; do not publish these assets.
3. Prepare a **new** separate restore project and volumes, initialize database roles and restore with the matching database tool version; restore media into the actual `/var/lib/vocschool/media` mount with the app UID/GID and permissions. Verify all relevant table counts/fingerprints and file sizes/hashes against DB metadata.
4. Start the restored application with the matching version; check access permissions, readback, media playback and history. Keep the original volumes until the new environment is independently verified. Do not silently substitute a blank setup for migration of existing records.

The v1.0.1 actual published images passed independent anonymous fresh installation, 40-table/13-migration synthetic recovery, the separate privately restored-copy upgrade, and the actual existing local daily upgrade with two normal direct starts. All existing business-table and private media fingerprints were verified, and the daily service remained healthy running. No real user password or recovery code was used in acceptance. The earlier v1.0.0 private migration was separately tested. No automatic older-project migration is provided; existing data requires an explicitly authorized verified export and compatibility plan.

For security scanning, [scripts/scan-candidate.ps1](../scripts/scan-candidate.ps1) requires the independent current official Trivy DB and Java DB, exact four file hashes, validity and a separate candidate project. It scans clean source and actual image archives with no Docker socket inside the scanner. Do not borrow another project's cache, relax severities or remove package metadata.
