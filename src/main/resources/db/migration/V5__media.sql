CREATE TABLE media_asset (
 id UUID PRIMARY KEY, course_id UUID NOT NULL REFERENCES course(id), created_by UUID NOT NULL REFERENCES account(id),
 duration_seconds INT NOT NULL CHECK(duration_seconds BETWEEN 1 AND 7200),
 full_sha256 CHAR(64) NOT NULL, preview_sha256 CHAR(64) NOT NULL,
 full_bytes BIGINT NOT NULL CHECK(full_bytes>0), preview_bytes BIGINT NOT NULL CHECK(preview_bytes>0),
 created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
ALTER TABLE draft_lesson ADD COLUMN media_id UUID REFERENCES media_asset(id);
ALTER TABLE released_lesson ADD COLUMN media_id UUID REFERENCES media_asset(id);
