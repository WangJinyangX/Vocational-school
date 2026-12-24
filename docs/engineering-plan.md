# Architecture and acceptance
Product input: independent product requirements SHA256 3916083D2ADA0AE26B184E3D3A7C327F71CBCDED868D22441B7F7CE394B8A2DB. No old implementation, assets, data, or Git history used.
Modular monolith: identity; catalog; learning/media; teaching; commerce; operations/notifications. PostgreSQL is authoritative; private media files have DB metadata and controlled access. Browser uses same-origin JSON and role-specific navigation. No real external payments or notifications.
Identity: persistent users, per-request active role checks, Spring Security session and CSRF, password hash.
Catalog: draft and immutable published snapshot, validated publishing; synchronous database search with public-state filter.
Learning: scoped entitlements; separate resume location and observed active time, deduplicated heartbeats; private media and preview derivative.
Teaching: membership intervals, assignment revisions, exam draft and immutable submission, released grades only.
Commerce: currency minor units, server-side price, transactional grant and revoke of source-specific entitlement, idempotency and row locks.
Operations: scoped reports, auditable rewards, synthetic outbox notifications.
Phases (each pair separately reviewed):
1. clean source ledger, contract, acceptance scenarios (source isolation, architecture).
2. account/catalog/learning, teaching, commerce/operations/UI (module responsibility, authorization and UX).
3. database/concurrency testing, browser workflows, security and license evidence (business, supply chain).
4. frozen candidate, fresh install and recovery, formal v1.0.0 source and OCI distribution documentation (recovery, final source manifest).
No prior-schema migration is inferred from synthetic restoration. A separately authorized private data conversion must verify account, reference, rights and media compatibility before any historical data cutover. Formal release and actual artifact access are independently verified; this design document is not evidence of publication.
