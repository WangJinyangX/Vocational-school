# Source and component provenance

The independent application was authored from a reviewed product-level requirement, not copied from a previous implementation. The sole product input is the requirement with SHA-256 `3916083D2ADA0AE26B184E3D3A7C327F71CBCDED868D22441B7F7CE394B8A2DB`. No legacy source, tests, SQL, course material, protected media, real records or Git history formed part of this implementation. Original code is licensed [MIT](../LICENSE); third-party components are not relicensed.

Official technical references:
- https://docs.spring.io/spring-boot/system-requirements.html
- https://docs.spring.io/spring-security/reference/servlet/authentication/session-management.html
- https://www.postgresql.org/docs/current/explicit-locking.html
- https://vuejs.org/guide/quick-start.html
- https://playwright.dev/docs/browser-contexts
- https://maven.apache.org/download.cgi
- https://ffmpeg.org/ffprobe.html, https://ffmpeg.org/ffmpeg.html, https://ffmpeg.org/legal.html

Declared dependencies use official public registries and fixed versions. Spring Boot 4.2.1 uses the official managed BOM and replaces the earlier unsupported patch line; no individual downgrade or hidden scanner suppression is applied. The actual v1.0.0 business candidate JAR's 56 embedded runtime components matched the independently collected official binaries and source classifiers; 80 npm lock entries were matched, and current OSV results covered 136 coordinates. Raw private security reports and synthetic records are not public distribution assets.

The actual container candidate uses signed official Alpine package repos, pinned base indexes and verified upstream FFmpeg 9.1/PostgreSQL16.16 source builds. The complete runtime package/native binary correspondence and legally applicable license/NOTICE and source archive must accompany the actual public image delivery. The source checkout itself contains no third-party binary or course content. The local test fixture generator and browser are not part of release runtime images.

For exact formal identities and verified business boundaries see [v1.0.0 acceptance](releases/v1.0.0.md) and for the subsequent candidate see [v1.0.1](releases/v1.0.1.md); for original component source/license references and formal distribution obligations see [third-party notices](../THIRD_PARTY_NOTICES.md).
