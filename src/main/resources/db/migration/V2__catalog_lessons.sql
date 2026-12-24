ALTER TABLE course ADD COLUMN draft_state VARCHAR(12) NOT NULL DEFAULT 'EDITING' CHECK(draft_state IN ('EDITING','REVIEW','APPROVED'));
CREATE TABLE draft_lesson (
 id UUID PRIMARY KEY, course_id UUID NOT NULL REFERENCES course(id), ordinal INT NOT NULL CHECK(ordinal>0),
 title VARCHAR(160) NOT NULL, study_text TEXT NOT NULL, preview BOOLEAN NOT NULL DEFAULT FALSE,
 UNIQUE(course_id,ordinal)
);
CREATE TABLE released_lesson (
 course_id UUID NOT NULL REFERENCES course_release(course_id), lesson_id UUID NOT NULL,
 ordinal INT NOT NULL, title VARCHAR(160) NOT NULL, study_text TEXT NOT NULL, preview BOOLEAN NOT NULL,
 PRIMARY KEY(course_id,lesson_id), UNIQUE(course_id,ordinal)
);
