# Contributing

This repository contains the independent implementation of Vocational-school. Contributions should be original and lawfully licensed; do not add third-party teaching material, former project source, screenshots, real student records, credentials, or media without authorization.

1. Start from the current source and use a new local database/media directory. Follow [isolated development](docs/local-development.md).
2. Keep changes limited to the relevant domain module; server-side authorization and transactional integrity are authoritative.
3. Add tests for business states, permission boundaries, relevant concurrent/idempotent paths, and failure recovery. Run backend persistent tests against a fresh synthetic PostgreSQL instance, and run the locked web build and applicable browser tests. A run with skipped persistent/media tests is not full acceptance.
4. For dependency or deployment changes, record official upstream source, version, license, lock and actual resulting artifact implications. Do not suppress security findings or alter package metadata to produce a passing scan.
5. Describe the change, actual commands/results, limitations and data migrations in the pull request. Contributions are subject to the original code [MIT license](LICENSE); preserve third-party notices separately.

Update the [named coverage gate](scripts/verify_results.py) and its tests when mandatory cases change. Follow the [release checks](docs/container-delivery.md#preparing-another-release) before distribution. Keep PostgreSQL bootstrap files with the [image recipe](deploy/docker/postgres) and business migrations in Flyway.

The CI installer retries only HTTP 503 before writing an asset, waiting 2 then 5 seconds. It keeps the pinned Temurin source and the same archive, signature and installed-tree checks. Check the named asset in the job log if the third request fails.

Use ordinary issues for reproducible non-sensitive functionality defects. For security or privacy concerns follow [SECURITY.md](SECURITY.md). No real payment, messaging, or external model accounts are needed for the tests.
