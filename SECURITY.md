# Security policy

The v1.0.3 release is intended for local loopback use. Its source and actual runtime have separate security gates; a passing dependency scan does not guarantee the absence of all defects.

- Do not publish credentials, real student data, private media, full security scanner outputs, or vulnerability reproduction material in public issues/PRs.
- If GitHub private vulnerability reporting is enabled for the independent repository, use its Security tab. If it is unavailable, ask the maintainer for a private reporting channel without including sensitive details publicly. Do not assume an unverified email address or response SLA.
- Report the affected version or exact revision, relevant component, concise non-sensitive impact and remediation context. Keep any required sensitive evidence private.
- The default Compose arrangement exposes only the Web gateway on loopback; database and API are internal and the DB application role is non-superuser. Public deployments require an independently designed TLS, rate-limit, upload/storage and backup/operations policy.
- The project includes simulated payment/notification workflows only. Do not introduce real credentials or external actions into synthetic acceptance.

For current delivery-specific checks, see [v1.0.3 acceptance](docs/releases/v1.0.3.md). [v1.0.2 acceptance](docs/releases/v1.0.2.md) remains a separate historical record. For the verified v1.0.1 source, published images and local acceptance, see [v1.0.1 acceptance](docs/releases/v1.0.1.md) and [third-party materials](THIRD_PARTY_NOTICES.md). [v1.0.0 acceptance](docs/releases/v1.0.0.md) is a separate historical record. This remains a local demonstration application, not a supported public production service. See the [administrator-assisted recovery boundary](docs/password-recovery.md).
