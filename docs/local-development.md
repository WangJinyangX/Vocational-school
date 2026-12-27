# Isolated development and acceptance

Use a new dedicated database, ports and private media directory. Never point test variables at an existing or live database. No real payment or external notification service is required.

## Host development

Prerequisites: maintained Java 21, Maven 3.10.3, PostgreSQL 16, Node 24 and npm. For media use licensed maintained FFmpeg / FFprobe with the required codec support and set `FFMPEG_PATH` and `FFPROBE_PATH` to absolute executable paths. For persistent media tests also set `VOC_TEST_FIXTURE_FFMPEG` independently to a verified host-only fixture generator. The host may use a fuller FFmpeg for original visual/silent-track fixtures; the formal runtime tool is deliberately narrower and must not inherit unnecessary generation devices or encoders.

Set `DATABASE_URL`, `DATABASE_USER`, `DATABASE_PASSWORD` to the fresh dedicated database, and `MEDIA_ROOT` to a non-public new directory. Provision an initial admin with `BOOTSTRAP_ADMIN_USERNAME` and `BOOTSTRAP_ADMIN_PASSWORD`, then clear them. Secure cookies default true; only for local same-origin loopback development set `COOKIE_SECURE=false`.

- Backend: `mvn verify`, then locally `java -jar target/vocschool.jar --server.address=127.0.0.1`. On the current branch the [Maven build](../pom.xml) keeps the output name stable across project versions. The image build, [dependency audit](../scripts/audit-dependencies.ps1) and [browser tests](../scripts/ci-browser.sh) all use this executable. Rebuild after changing the version. Historical tags such as v1.0.1 use the versioned name `target/vocschool-1.0.1.jar`. Neither JAR is published separately.
- Frontend: from `web`, run `npm ci --ignore-scripts --no-audit --no-fund`, `npm run build`, and `npm run dev`. On Linux x86_64, CI and Docker use [Bun 1.5.0](https://bun.com/docs/pm/cli/install) only to install the same frozen npm lock with lifecycle scripts disabled. The [installer](../web/install-locked.sh) verifies the platform archive. Node runs the build and Playwright, and CI still runs npm audit. Do not add a second lockfile. Vite listens on local 18174 and proxies `/api` to 18173.

## Preparing a version change

Use the project version in [pom.xml](../pom.xml), keeping the Spring Boot parent version separate. In `web/`, run `npm version <version> --no-git-tag-version --ignore-scripts` to update the package and lockfile. Match the three `org.opencontainers.image.version` labels in [API](../Dockerfile), [DB](../deploy/docker/postgres/Dockerfile) and [Web](../web/Dockerfile). Verify compares those declarations before compiling. Check the resulting image labels and digests separately [before promotion](container-delivery.md#preparing-another-release).

## Full verification

Set `VOC_INTEGRATION_DATABASE=true` against a fresh synthetic PostgreSQL instance. Without this flag JUnit skips the database tests. Media tests additionally require all three executable variables above. The [report checker](../scripts/verify_results.py) verifies class and method names across 17 general database cases, three media persistence cases, four recovery cases, three input unit tests and one redaction test. Missing, duplicate, skipped or failed cases block the build. Run `python scripts/verify_results.py backend target/surefire-reports` against fresh results. Both Playwright flows must pass without retries or skips.

The [three-role browser scenario](../web/e2e/learning.spec.ts) uses a real isolated application and database. It delays selected reads to check that controls cannot submit against an incomplete selection. It also injects one failed note read and a synthetic history row followed by a failed filter request. These cases check how the browser clears stale state. The subsequent note reads use the application again to verify the original note and the empty second lesson.

Windows [verify-isolated-postgres.ps1](../scripts/verify-isolated-postgres.ps1) requires local initialized PostgreSQL tooling and the media-tool variables, accepts `-Maven <absolute-maven-cmd>` and optional `-RestoreDrill`, creates a unique ignored test cluster on the isolated local test port and stops it and recycles its temporary workspace in finally. It is a host test route, not proof of production image acceptance.

For host browser smoke testing, install the pinned Playwright dependency in `web` and the locked Chromium in `.local/pw-browsers/`. Place the independently verified FFmpeg and FFprobe test binaries under `.local/tools/`. Use an isolated headless executable, not a personal browser profile. [verify-browser.ps1](../scripts/verify-browser.ps1) accepts `-Jar`, `-Chromium`, `-FFmpeg` and `-FFprobe`; it uses a host-capable FFmpeg for a visual silent fixture and separate temporary services. The actual final container browser flow additionally used a 28-second visual input with zero-valued audio, and direct runtime media matrix used short/long/no audio. These are separate checks, see [v1.0.0 acceptance](releases/v1.0.0.md).

The [CI workflow](../.github/workflows/verify.yml) runs persistent tests, locked web build, dependency audit and a separate real three-role browser acceptance using only synthetic data. A local source/image check is not proof of remote CI, registry publication or public fresh installation. Final official OCI images are verified independently using the exact candidate identity and publish/restore procedures. See the [version-specific evidence](releases).
