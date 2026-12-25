-- Only administrator-assisted recovery, no unverified email/phone channel.
CREATE TABLE password_recovery (
    id UUID PRIMARY KEY,
    account_id UUID NOT NULL REFERENCES account(id),
    issued_by UUID NOT NULL REFERENCES account(id),
    code_digest VARCHAR(64) NOT NULL UNIQUE CHECK(code_digest ~ '^[0-9a-f]{64}$'),
    auth_version BIGINT NOT NULL,
    issued_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    CHECK(expires_at>issued_at),
    CHECK(used_at IS NULL OR revoked_at IS NULL)
);
CREATE UNIQUE INDEX password_recovery_one_unresolved
    ON password_recovery(account_id) WHERE used_at IS NULL AND revoked_at IS NULL;
