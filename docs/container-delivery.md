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

## Formal release acquisition

The independent [v1.0.0 Release](https://github.com/WangJinyangX/Vocational-school/releases/tag/v1.0.0) and three [Packages](https://github.com/WangJinyangX/Vocational-school/packages) are public and independently verified. For a fresh deployment use the matching v1.0.0 source and a local Compose override that pins the actual published manifest digests, rather than rebuilding:

```yaml
services:
  api:
    image: ghcr.io/wangjinyangx/vocational-school-api@sha256:8dd5be87c0b84dcba9fe3d9e48c99c8bedb6415c6376a96767eac3a54de705fe
    pull_policy: never
  web:
    image: ghcr.io/wangjinyangx/vocational-school-web@sha256:c7a3d3ed68c9c100097e41db3a7d7358fccbf6ef8bf687ae3fa82a7ab03ac36d
    pull_policy: never
  db:
    image: ghcr.io/wangjinyangx/vocational-school-db@sha256:179b1a77f38e3075173aaa5cc496019cd5cf8246621f540ff7ce27e7a86aec1f
    pull_policy: never
```

Save as a local `compose.release.yaml` alongside the v1.0.0 Compose file, copy its environment example, configure unique strong local credentials, then pull each of the three exact digest references above with `docker pull <full-digest-reference>` followed by `docker compose -f compose.yaml -f compose.release.yaml up -d --no-build --pull never --wait`. Remove one-time bootstrap values after provisioning. For an existing local project, back up and independently restore before any upgrade. The v1.0.1 candidate must publish its own verified image identities; do not use these v1.0.0 digests as substitutes.


## Backup, restore, upgrading

1. Identify the exact intended instance and stop writers (Web/API). Retain the source database and media volumes.
2. Take an actual PostgreSQL custom-format logical backup with the authorized appropriate account, and archive the private media volume consistently while writers are stopped. Compute SHA-256 and retain protected recovery metadata; do not publish these assets.
3. Prepare a **new** separate restore project and volumes, initialize database roles and restore with the matching database tool version; restore media into the actual `/var/lib/vocschool/media` mount with the app UID/GID and permissions. Verify all relevant table counts/fingerprints and file sizes/hashes against DB metadata.
4. Start the restored application with the matching version; check access permissions, readback, media playback and history. Keep the original volumes until the new environment is independently verified. Do not silently substitute a blank setup for migration of existing records.

The formal v1.0.0 actual published images passed independent fresh installation, 39-table synthetic recovery and separate private real-data transfer/recovery verification. Individual real-user credentials were not used by the acceptance agent. No automatic older-project migration is provided. Existing data requires a separate explicitly authorized, verified export and compatibility plan.

For security scanning, [scripts/scan-candidate.ps1](../scripts/scan-candidate.ps1) requires the independent current official Trivy DB and Java DB, exact four file hashes, validity and a separate candidate project. It scans clean source and actual image archives with no Docker socket inside the scanner. Do not borrow another project's cache, relax severities or remove package metadata.
