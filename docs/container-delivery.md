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

See [media build](media-source-candidate.md), [database build](postgresql-source-candidate.md), [security history](security-candidate-plan.md) and [actual version acceptance](releases/v1.0.0.md).

## Formal release acquisition (not yet published)

The intended new independent public repository is `WangJinyangX/Vocational-school`; one product Release `v1.0.0` will identify the exact source, Linux amd64 API/Web/DB Packages, immutable digests, verified Compose release overlay and necessary checksums/third-party materials. Proposed package names are `ghcr.io/wangjinyangx/vocational-school-api`, `.../vocational-school-web` and `.../vocational-school-db`. These names and the release acquisition method remain subject to final registry conflict/permission and anonymous download checks. Do not pull old Preview images or presume these new package URLs are available.

Once the actual released overlay and image digests have been verified, a user can obtain the source/Compose plus release overlay, fill a fresh `.env`, and use the documented overlay with `docker compose pull` then `docker compose up -d --no-build --pull never --wait`. The actual overlay, its filename and exact immutable image digests must be included and validated in the Release; no placeholder image or alternative source rebuild substitutes for that public artifact test.

## Backup, restore, upgrading

1. Identify the exact intended instance and stop writers (Web/API). Retain the source database and media volumes.
2. Take an actual PostgreSQL custom-format logical backup with the authorized appropriate account, and archive the private media volume consistently while writers are stopped. Compute SHA-256 and retain protected recovery metadata; do not publish these assets.
3. Prepare a **new** separate restore project and volumes, initialize database roles and restore with the matching database tool version; restore media into the actual `/var/lib/vocschool/media` mount with the app UID/GID and permissions. Verify all relevant table counts/fingerprints and file sizes/hashes against DB metadata.
4. Start the restored application with the matching version; check access permissions, readback, media playback and history. Keep the original volumes until the new environment is independently verified. Do not silently substitute a blank setup for migration of existing records.

The actual v1.0.0 business candidate passed a fresh install, 24-table persistent restart and independent DB/media recovery with real synthetic browser readback. These are not proof of compatibility with historical or real data. No automatic older-project migration is provided. Existing data requires a separate explicitly authorized, verified export and compatibility plan.

For security scanning, [scripts/scan-candidate.ps1](../scripts/scan-candidate.ps1) requires the independent current official Trivy DB and Java DB, exact four file hashes, validity and a separate candidate project. It scans clean source and actual image archives with no Docker socket inside the scanner. Do not borrow another project's cache, relax severities or remove package metadata.
