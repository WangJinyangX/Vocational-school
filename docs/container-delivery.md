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

Actual build inputs are pinned in the [API Dockerfile](../Dockerfile), [database Dockerfile](../deploy/docker/postgres/Dockerfile) and [Web Dockerfile](../web/Dockerfile):
- Apache Maven 3.10.3 (same verified ZIP as CI), Alpine OpenJDK 21 builder; Alpine 3.25.1 JRE headless/x264 packages and verified upstream FFmpeg 9.1 source-build, no full FFmpeg APK.
- Non-root PostgreSQL 16.16 official upstream source, built with SSL, ICU and system time-zone data; actual upstream regression suite and runtime identity are documented.
- Node 24.24.0 Alpine web builder with Bun 1.5.0 for frozen dependency installation only; Nginx 1.30.9 Alpine 3.24 slim with maintained signed package updates.

The API media build makes at most three attempts per source archive. Interrupted transfers can resume from the saved byte offset. If the server refuses the range, the next attempt starts from byte zero. A failed download or checksum mismatch stops the build. The FFmpeg SHA-512 and SHA-256 checks and the x264 SHA-512 check run before extraction.

## Published release acquisition

### Preparing another release

Only the repository owner can start the manual workflows on main. The ordinary [source checks](../.github/workflows/verify.yml) do not publish. Use a new version with unused registry tags.

The isolated Maven installer omits commented examples from the settings file. CI compares the effective XML against the verified Maven archive and checks that the Apache license header is retained. The repository mirror policy is unchanged.

1. Verify the exact commit, Git tree, main CI run IDs and successful attempts. Review all Dockerfiles, [runtime inventory](../scripts/release/dependencies.json), notices and corresponding sources. The API builds beside the root Maven project, the DB context contains its bootstrap files and recipe, and Web uses its own lockfile.
2. Dispatch [candidate](../.github/workflows/candidate.yml) with the full `source` SHA and official `sha256:` manifest digests for `aquasecurity/trivy-db:2` and `aquasecurity/trivy-java-db:1` in `database` and `java_database`. Supply the review owner's per-project public RSA certificate in `scan_recipient` as base64 DER (only certificate bytes, never a private key), and keep the matching private key in a restricted local `.local/` directory. The candidate seals the original reports using AES-256-GCM with its RSA recipient; the separate artifact is encrypted, not a release attachment. Retrieve it by the normal verified artifact route and run `scripts/release/sealed_scan_reports.py open` with the exact source, run ID and candidate receipt, local certificate/key and a new controlled destination. A failed run can retain partial encrypted originals but is not a successful candidate. Review each upstream finding against the actual updated tool and runtime package inventories. Every original base finding must be tied to all of its real consuming targets, with exact original and installed package identity, the official fixed version, the consumer’s native APK version comparison, and clean full scans. An independently running auxiliary image cannot borrow a final application’s repair. Unresolved findings remain in encrypted evidence and block candidate delivery and promotion; independent browser and recovery checks may still complete, without claiming a successful candidate. The [candidate receipt](../scripts/release/candidate.py) separates original base images, the fixed Verify database and candidate scanner auxiliary images, four complete build stages and three final images. The four stage targets are exported in the same Buildx Bake graph as the final images, explicitly linked as named target contexts. The candidate records the build definition, metadata and actual config digests and verifies the copied outputs; no post-build replacement stage is accepted. Each build target retains its tools and compiled output. The gate compares the JAR, Vite assets, `ffmpeg`, `ffprobe`, `postgres` and `pg_restore` hashes with the runtime inventory. It records each report hash and UTC check time, and the image ID and archive hash for each image. Keep the receipt and job link before artifact expiry. For a rejected target, review the job's CANDIDATE_REPORT records. Completed checks retain the public summaries and a separate encrypted owner-review artifact, rather than public raw findings. The envelope protects confidentiality and integrity; it is not a candidate signature or identity substitute. After decrypting, compare each raw hash to the exact candidate receipt and verified official artifact identity. Raw reports never appear in public plaintext: the candidate also produces a separate authenticated encrypted scan-evidence artifact for the review owner. Keep its original bytes and local decryption receipts; it is not an input to image publication. A failed build may have no report. The log omits secret values and raw paths. A missing or incomplete check blocks promotion. Unresolved issues require review before distribution. The Windows diagnostic checks source and final images only. [Bun](https://github.com/oven-sh/bun) installs the existing npm lock in memory. It runs only in disposable Linux environments. Its platform archive is checked by SHA-512, and installed package names and versions are compared with the lock before the Node build. Review isolated installation, both browser flows and restore. Compare the artifact digest, receipt, runtime closure, configuration and ordered layers. For local checks use [scan-candidate.ps1](../scripts/scan-candidate.ps1) with a dedicated project, verified databases and all four checksums. It prints report digests and recycles temporary exports.
3. Bind the tag to that commit. Publish source, third-party sources and licenses, manifest and checksums as a prerelease. Verify anonymous downloads before uploading the approved runtime archive. Keep the previous release as Latest.
4. Dispatch [publish](../.github/workflows/publish.yml) once with the reviewed JSON defined by [load_review](../scripts/release/promote.py). Include source, tree, tag, release ID, previous tag/commit/release/manifest digests, publication and anonymous check times, exact asset IDs/sizes/hashes/times, candidate run/artifact/ZIP digest/size, receipt digest and the `verify` and `codeql` pairs of run ID and attempt. Investigate any partial result before continuing. Never overwrite a tag.
5. Verify anonymous registry downloads, ordered layers, clean installation and recovery before marking the release Latest. Record actual digests in the installation guide and acceptance record.

### Installing an existing release

The [v1.0.3 formal release](https://github.com/WangJinyangX/Vocational-school/releases/tag/v1.0.3) and three [Packages](https://github.com/WangJinyangX/Vocational-school/packages) are public. Use the matching source `7cb9149` and the [digest-pinned installation guide](quickstart.md). Find the published Linux/amd64 manifest and configuration digest of each image in the [v1.0.3 acceptance record](releases/v1.0.3.md#actual-published-images). Earlier [v1.0.2](releases/v1.0.2.md), [v1.0.1](releases/v1.0.1.md) and [v1.0.0](releases/v1.0.0.md) records remain bound to their own artifacts.

The tag is the frozen source snapshot, not a later delivery-document revision. Use the digest table in the public [v1.0.3 release](https://github.com/WangJinyangX/Vocational-school/releases/tag/v1.0.3) or the current README for this install.

The quickstart uses a separate Compose project and port, with the original tag's compose.yaml, .env.example and a local .local/compose.release.yaml override; preserve both Compose files and the same project name for subsequent stops and starts. Do not source-build over this published-image profile. A developer who deliberately needs to rebuild should use the independent source-demo route above.

For an existing local project, first back up and independently restore the current data, then verify exact identities and data compatibility before using the new image references. Do not initialize an existing data volume as a fresh installation.

## Backup, restore, upgrading

1. Identify the exact intended instance and stop writers (Web/API). Retain the source database and media volumes.
2. Take an actual PostgreSQL custom-format logical backup with the authorized appropriate account, and archive the private media volume consistently while writers are stopped. Compute SHA-256 and retain protected recovery metadata; do not publish these assets.
3. Prepare a **new** separate restore project and volumes, initialize database roles and restore with the matching database tool version; restore media into the actual `/var/lib/vocschool/media` mount with the app UID/GID and permissions. Verify all relevant table counts/fingerprints and file sizes/hashes against DB metadata.
4. Start the restored application with the matching version; check access permissions, readback, media playback and history. Keep the original volumes until the new environment is independently verified. Do not silently substitute a blank setup for migration of existing records.

For v1.0.3, all three actual anonymous Docker pulls and isolated clean installation, a protected private old → new → old exercise, the existing data-volume upgrade, direct restart and return to the original stopped state were verified. See [v1.0.3 evidence](releases/v1.0.3.md). The verified original two volume identities, database and media fingerprints remained consistent. For v1.0.2, initial installation and restore, a private old → new → old exercise, the existing-dataset upgrade, direct restart and return to the original stopped state were separately verified. See [v1.0.2 evidence](releases/v1.0.2.md). This describes an authorized non-production installation, not a promise about arbitrary datasets or production use.

Historically, the v1.0.1 actual published images passed independent anonymous fresh installation, 40-table/13-migration synthetic recovery, the separate privately restored-copy upgrade, and the actual existing local daily upgrade with two normal direct starts. All existing business-table and private media fingerprints were verified; the daily service was healthy and running at the historical acceptance endpoint, not a statement about its current state. No real user password or recovery code was used in acceptance. The earlier v1.0.0 private migration was separately tested. No automatic older-project migration is provided; existing data requires an explicitly authorized verified export and compatibility plan.

For security scanning, [scripts/scan-candidate.ps1](../scripts/scan-candidate.ps1) requires the independent current official Trivy DB and Java DB, exact four file hashes, validity and a separate candidate project. It scans clean source and actual image archives with no Docker socket inside the scanner. Do not borrow another project's cache, relax severities or remove package metadata.
