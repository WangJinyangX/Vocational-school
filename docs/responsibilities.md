# Independent source responsibility and review map

Only the reviewed requirements SHA256 and official public technical references informed this project. Original source files are tracked in the clean Git root; old instructional code, SQL, assets, tests, history, documents and real records were not used. Generated dependency caches, raw evidence, tool binaries, build outputs and synthetic DB/media are excluded.

- identity: account creation/password/active status, server-side roles, credential-erased sessions and CSRF; never delegates role claims to browser.
- catalog: category hierarchy, owner authorization, versioned editable draft, review/publish/withdraw, immutable release projection and database-backed public search. No external search index needs synchronization; relational indexes can be rebuilt independently, queries always evaluate published-state filter.
- commerce: server-calculated price and discount snapshots, unique request/event identifiers, order state and source-specific entitlement transaction. No live payment provider.
- learning: entitlement verification on each read/write, scoped notes, separate resume cursor and server-observed time, aggregated learner history; observed seconds are not proof of actual attention or guaranteed course completion.
- media: private UUID storage, fixed external executable arguments, decoded synthetic video validation, standalone preview derivative, hash-checked access. No external URL, no original course media, no outbound sharing.
- teaching: class membership interval and entitlement transfer, assignment and exam drafts/grades/release, historical feedback ownership, Q&A scope. No release of answer key before learner result publication.
- assessment: independent course assessments and discussion scopes, recorded historical attempts and results, explicit known authored question semantics; no learner answer-key leakage.
- history: authorized owner/course/admin historical records, imported-state metadata and private compatibility views; no new current access or side-effect replay from historical state.
- operations: role-scoped summaries, synthetic notification outbox, deduplicated daily reward history. No external provider.
- web: original responsive components per role; server authorization is authoritative; error/empty/recovery states; no external fonts, imagery or scripts.
- deploy: independent Compose, protected volume/data ownership, internal private network and loopback-only gateway; CI source verifies persistent/business workflows and package audit.
- scripts: isolated fresh PostgreSQL/browser tests, source/actual JAR inventory and backup fingerprints; no commands against old project or production data.

## Work and independent review gates

| Phase | Three work items | Two required independent reviews |
|---|---|---|
| 1 | clean source boundary & Git; domain contracts; acceptance scenarios | source independence; architecture/domain responsibility |
| 2 | identity/catalog/media; teaching/commerce/operations; three-role UI | module responsibility and data/authorization; responsive interaction |
| 3 | real DB/media/browser; dependency/version/license/scan; candidate build and artifact identity | business/negative/concurrency proof; actual source/image supply chain |
| 4 | exact frozen candidate; isolated fresh install/backup/restore; formal v1.0.0 notes and evidence | restoration; final full source and distribution scope |

Actual implementation tests and self-review do not substitute for independent release review. The formal source/OCI distribution target and later local replacement are separate gates; the original application implementation uses no prior source, Git history or teaching materials. Limited authorized legacy release metadata and private local data migration review are separate from public source provenance.

## Scope limitations

A loopback demonstration is not a production deployment: HTTPS, externally enforced request budgets, distributed deployment/session design, backup scheduling, storage lifecycle and monitoring need production operations design. No real student profile, payment, notification, educational material or external provider is included. Migrating an existing environment requires an explicitly authorized local-private data conversion and actual restored-account, relationship, authorization and media verification. The source implementation does not contain historical schema/code/material, and any real user/course media obtained for migration is never part of public source or image delivery.
