-- Independently designed optional migrated course metadata and owner-visible history.
ALTER TABLE course ADD COLUMN imported BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE course DROP CONSTRAINT course_difficulty_check;
ALTER TABLE course ADD CONSTRAINT course_difficulty_check
 CHECK(difficulty IN ('FOUNDATION','INTERMEDIATE','ADVANCED','UNSPECIFIED') AND (imported OR difficulty<>'UNSPECIFIED'));
ALTER TABLE course DROP CONSTRAINT course_duration_minutes_check;
ALTER TABLE course ADD CONSTRAINT course_duration_minutes_check
 CHECK(duration_minutes>=0 AND (imported OR duration_minutes>0));

CREATE TABLE course_import_context (
 course_id UUID PRIMARY KEY REFERENCES course(id),
 source_state VARCHAR(12) NOT NULL CHECK(source_state IN ('DRAFT','PUBLISHED','DELETED')),
 availability VARCHAR(24) NOT NULL CHECK(availability IN ('READY','DRAFT','RETIRED','MISSING_CONTENT','MISSING_OWNER','MISSING_BOTH')),
 owner_missing BOOLEAN NOT NULL DEFAULT FALSE,
 description_missing BOOLEAN NOT NULL DEFAULT FALSE,
 validity_days INTEGER CHECK(validity_days IS NULL OR validity_days>=0)
);
CREATE TABLE course_cover_asset (
 id UUID PRIMARY KEY, sha256 CHAR(64) NOT NULL CHECK(sha256 ~ '^[0-9a-f]{64}$'),
 bytes BIGINT NOT NULL CHECK(bytes>0 AND bytes<=10485760)
);
ALTER TABLE course ADD COLUMN draft_cover_id UUID REFERENCES course_cover_asset(id);
ALTER TABLE course_release ADD COLUMN cover_id UUID REFERENCES course_cover_asset(id);
ALTER TABLE draft_lesson ADD COLUMN chapter_heading VARCHAR(160);
ALTER TABLE released_lesson ADD COLUMN chapter_heading VARCHAR(160);
ALTER TABLE draft_lesson ADD COLUMN lesson_kind VARCHAR(12) NOT NULL DEFAULT 'TEXT' CHECK(lesson_kind IN ('TEXT','MEDIA','ASSESSMENT'));
ALTER TABLE released_lesson ADD COLUMN lesson_kind VARCHAR(12) NOT NULL DEFAULT 'TEXT' CHECK(lesson_kind IN ('TEXT','MEDIA','ASSESSMENT'));
UPDATE draft_lesson SET lesson_kind='MEDIA' WHERE media_id IS NOT NULL;
UPDATE released_lesson SET lesson_kind='MEDIA' WHERE media_id IS NOT NULL;
CREATE TABLE course_supplement (
 course_id UUID NOT NULL REFERENCES course(id), phase VARCHAR(8) NOT NULL CHECK(phase IN ('DRAFT','RELEASED')),
 kind VARCHAR(16) NOT NULL CHECK(kind IN ('AUDIENCE','DETAIL','OUTCOMES','PREREQUISITES','PRACTICE','HANDOUT')),
 body TEXT NOT NULL,
 visibility VARCHAR(10) NOT NULL DEFAULT 'ENTITLED' CHECK(visibility IN ('PUBLIC','ENTITLED')),
 CHECK(visibility<>'PUBLIC' OR kind IN ('AUDIENCE','DETAIL','OUTCOMES','PREREQUISITES')),
 PRIMARY KEY(course_id,phase,kind)
);

-- Multiple imported historical notes do not change the existing editable note
-- key. Unmapped historical lessons are explicitly absent, not linked to a
-- random other lesson.
CREATE TABLE historical_note (
 id UUID PRIMARY KEY, learner_id UUID NOT NULL REFERENCES account(id), course_id UUID NOT NULL REFERENCES course(id),
 lesson_id UUID, source_reference VARCHAR(120) NOT NULL UNIQUE, original_section_reference VARCHAR(120),
 moment_second INTEGER CHECK(moment_second IS NULL OR moment_second>=0),
 body TEXT NOT NULL, original_revision BIGINT NOT NULL DEFAULT 0,
 created_at TIMESTAMPTZ, edited_at TIMESTAMPTZ
);
CREATE INDEX historical_note_owner_idx ON historical_note(learner_id,course_id,edited_at DESC,id);

-- A deliberately typed, immutable summary; no arbitrary raw old tables, tokens
-- or replayable payloads. Scope is server-authorized, never caller-selected.
CREATE TABLE history_entry (
 id UUID PRIMARY KEY, source_reference VARCHAR(120) NOT NULL UNIQUE,
 scope VARCHAR(10) NOT NULL CHECK(scope IN ('SELF','COURSE','ADMIN')),
 owner_id UUID REFERENCES account(id), course_id UUID REFERENCES course(id), lesson_id UUID,
 kind VARCHAR(24) NOT NULL CHECK(kind IN ('ENROLLMENT','PROGRESS','ORDER','PAYMENT','REFUND','COUPON',
 'REWARD','SIGN_IN','ACHIEVEMENT','MILESTONE','RANK','NOTICE','AUDIT','RECONCILIATION','ASSESSMENT')),
 title VARCHAR(240) NOT NULL, body TEXT NOT NULL, state VARCHAR(40), occurred_at TIMESTAMPTZ,
 amount_minor BIGINT, quantity BIGINT, related_reference VARCHAR(120),
 CHECK((scope='SELF' AND owner_id IS NOT NULL) OR (scope='COURSE' AND course_id IS NOT NULL) OR scope='ADMIN')
);
CREATE INDEX history_entry_self_idx ON history_entry(owner_id,scope,occurred_at DESC,id);
CREATE INDEX history_entry_course_idx ON history_entry(course_id,scope,occurred_at DESC,id);
CREATE INDEX history_entry_admin_idx ON history_entry(scope,occurred_at DESC,id);
