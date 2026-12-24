# Isolated development and acceptance

This project must use its own new database, separate media root and ports. Never point the variables below at an older or live database. No real payment or notification channels are configured.

Prerequisites: a maintained Java 21 runtime, Maven 3.9.16 or compatible, PostgreSQL 16 (fresh database), Node 24, npm. For media actions, install and configure a separately licensed, maintained FFmpeg/FFprobe executable: set FFMPEG_PATH and FFPROBE_PATH to absolute local executable paths. No FFmpeg binary or teaching material is bundled. Check exact build options and licensing; a build featuring libx264 invokes GPL components, and final distribution needs an independent source/license review. Only original synthetic silent test video may be uploaded in acceptance.

Set DATABASE_URL, DATABASE_USER, DATABASE_PASSWORD to a new dedicated database. Set MEDIA_ROOT to a directory that is not served statically and not shared with any other project. Set BOOTSTRAP_ADMIN_USERNAME and BOOTSTRAP_ADMIN_PASSWORD once on the initial empty database; remove both environment variables after provisioning. Use a strong password. Secure cookies default true for TLS; for loopback-only development, set COOKIE_SECURE=false. Never use the insecure-cookie setting on a network-facing deployment.

Backend: `mvn verify`, then `java -jar target/vocschool-0.1.0-SNAPSHOT.jar --server.address=127.0.0.1`.
Frontend: from web, `npm ci`, `npm run build`, `npm run dev`. Browse http://127.0.0.1:18174. Vite provides the local same-origin /api proxy to port 18173. Production distribution/HTTPS proxy and pinned images need separate acceptance.

Windows integration: `scripts/verify-isolated-postgres.ps1 -Maven <absolute-maven-cmd>` provisions a unique temporary cluster under the new project's ignored .local directory and stops it in finally. Criteria: PostgreSQL migrations validated, all tests pass with zero skips. The tests reject absent VOC_INTEGRATION_DATABASE instead of silently running against an existing database.

Browser: install the locked Playwright dependency with npm ci. Set PLAYWRIGHT_BROWSERS_PATH to the new checkout's .local/pw-browsers and explicitly install Chromium using the locked Playwright CLI. Do not use the user's existing browser profile. Then run `scripts/verify-browser.ps1 -Jar <absolute-independent-built-jar> -Chromium <verified-headless-exe> -FFmpeg <verified-ffmpeg-exe> -FFprobe <verified-ffprobe-exe>` only during an allowed resource window. The script uses new data, loopback services, temporary credentials, three independent browser contexts, and cleans up only its own started processes. No browser result is claimed until executed.

The final candidate must be rebuilt from a clean Git commit, compare locked dependencies and build outputs, independently scan source/runtime/third-party material, perform fresh installation and genuine restore, verify media and browser interactions, and record limitations. Source-only Preview publication is not authorized by this local-development work.
