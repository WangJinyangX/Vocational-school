CREATE TABLE account (
 id UUID PRIMARY KEY, username VARCHAR(80) NOT NULL UNIQUE, password_hash TEXT NOT NULL,
 role VARCHAR(16) NOT NULL CHECK (role IN ('STUDENT','TEACHER','ADMIN')),
 active BOOLEAN NOT NULL DEFAULT TRUE,
 auth_version BIGINT NOT NULL DEFAULT 0, created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE category (
 id UUID PRIMARY KEY, parent_id UUID REFERENCES category(id), name VARCHAR(100) NOT NULL,
 CHECK(parent_id IS NULL OR parent_id <> id), UNIQUE NULLS NOT DISTINCT(parent_id,name)
);
CREATE TABLE course (
 id UUID PRIMARY KEY, owner_id UUID NOT NULL REFERENCES account(id), version BIGINT NOT NULL DEFAULT 0,
 draft_title VARCHAR(160) NOT NULL, draft_description TEXT NOT NULL,
 category_id UUID NOT NULL REFERENCES category(id),
 difficulty VARCHAR(16) NOT NULL CHECK (difficulty IN ('FOUNDATION','INTERMEDIATE','ADVANCED')),
 duration_minutes INT NOT NULL CHECK(duration_minutes > 0),
 minor_price BIGINT NOT NULL CHECK(minor_price >= 0),
 public_state VARCHAR(12) NOT NULL DEFAULT 'DRAFT' CHECK(public_state IN ('DRAFT','PUBLISHED','WITHDRAWN'))
);
CREATE TABLE course_release (
 course_id UUID PRIMARY KEY REFERENCES course(id), revision BIGINT NOT NULL,
 title VARCHAR(160) NOT NULL, description TEXT NOT NULL, category_id UUID NOT NULL REFERENCES category(id),
 difficulty VARCHAR(16) NOT NULL, duration_minutes INT NOT NULL, minor_price BIGINT NOT NULL,
 released_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX course_release_category_idx ON course_release(category_id,difficulty);
