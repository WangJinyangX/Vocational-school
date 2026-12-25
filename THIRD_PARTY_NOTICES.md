# Third-party notices and corresponding-source policy

The project [MIT license](LICENSE) applies to its original application code and documentation only. It does not relicense the following dependencies, container layers, official upstream source files, or any instructional materials or previous project.

This source checkout contains no bundled third-party runtime binaries or course media. Builds resolve fixed public upstream dependencies. The intended formal release additionally distributes OCI application/runtime images; those images have independent redistribution obligations. A formal Release must make the complete applicable original license/NOTICE and corresponding source/patches/build instructions available together with the exact image/component inventory and SHA-256 manifest. A list of web links or a successful vulnerability scan alone is not a substitute for required corresponding sources and notices.

| Component or scope | Actual v1.0.0 business candidate material |
| --- | --- |
| Spring Boot 4.2.1 / Java server dependencies | 56 actual embedded Maven runtime dependencies matched to official binary and source classifiers; retain each applicable original license/NOTICE, including inherited/dual-license obligations. |
| Vue / Vite / TypeScript / browser tooling | 80 exact public npm lock entries (including development and optional entries); distinguish build inputs from actual browser output. Preserve applicable license texts and notices. |
| Alpine 3.25.1 and Alpine 3.24 Nginx slim | 34 API, 21 Web, 25 DB installed APK records, 43 unique origin/version/commit records; preserve original package licenses, applicable source and exact Alpine aports recipes/patches. |
| OpenJDK 21.0.13.1_p2-r0 | Official Alpine package source commit `90cefc304b839b0e9da34c061a3b3faf1ee92439`; GPL-2.0 with Classpath Exception, original LICENSE, ADDITIONAL_LICENSE_INFO and ASSEMBLY_EXCEPTION, exact six package recipe inputs. |
| FFmpeg 9.1 | [Official source](https://ffmpeg.org/releases/ffmpeg-9.1.tar.xz), SHA-256 `1a4d394ae63d190a526cd052eb4415c156b5c5e2df37efab41a7de0b8fde2433`; upstream signature verified, source build with GPL-enabled libx264, no local patches. Actual build is GPL version 2 or later; retain original FFmpeg GPL/LGPL texts and LICENSE.md, with build recipe and exact sources. |
| libx264 0.164.3108-r1 | Upstream commit `31e19f92f00c7003fa115047ce50978bc98c3a0d`, official Alpine aports `21efe0fb007d881e130592303c1a454434e055eb`; exact source and official patches, GPL-2.0-or-later, original COPYING. |
| PostgreSQL 16.16 | [Official source](https://ftp.postgresql.org/pub/source/v16.16/postgresql-16.16.tar.bz2), SHA-256 `9d5cd8633043b75740d5d59749c6b7365e6aeb53c47098b1a5e80bb18f87881a`, no local patches; retain original PostgreSQL COPYRIGHT and actual build recipe. |
| NGINX 1.30.9-r1 | [Official nginx source](https://nginx.org/download/nginx-1.30.9.tar.gz) and official packaging `nginx/pkg-oss` tag `1.30.9-1` commit `c84a4c9f782dfca525f8129d339ebe3a0be8a39d`; original BSD-like licenses/COPYRIGHT and package recipe. |

The locally verified media fixture generator and Chromium used only for tests are not distributed inside these runtime images. The narrow runtime media build excludes network protocols, external autodetected libraries and DVD/device functionality. H.264/AAC coding with FFmpeg/x264 can have additional use-specific obligations; do not assume all codec-related rights in every jurisdiction or use this project to redistribute media you do not own.

Official licensing references: [FFmpeg legal](https://ffmpeg.org/legal.html), [PostgreSQL license](https://www.postgresql.org/about/licence/), [Alpine package sources](https://gitlab.alpinelinux.org/alpine/aports), [NGINX packaging](https://github.com/nginx/pkg-oss), [OpenJDK source](https://github.com/openjdk/jdk21u).

The published v1.0.0 Release provides the verified third-party notice/source bundle, per-image inventory (including source-built FFmpeg/PostgreSQL) and checksums. The v1.0.0 corresponding-source bundle and actual public image correspondence were independently verified; see the formal release acceptance. A subsequent v1.0.1 candidate must bind its own exact source and actual images to the corresponding legal materials before release.
