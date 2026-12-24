-- Imported order facts never become executable order commands.
ALTER TABLE learning_order ADD COLUMN historical BOOLEAN NOT NULL DEFAULT FALSE;
DROP INDEX learning_order_active_unique;
CREATE UNIQUE INDEX learning_order_active_unique ON learning_order(learner_id,course_id) WHERE NOT historical AND state IN ('PENDING','PAID');
-- Original question-bank records are retained independent of immutable paper snapshots.
CREATE TABLE course_question_archive (
 id UUID PRIMARY KEY, course_id UUID NOT NULL REFERENCES course(id), lesson_id UUID,
 source_reference VARCHAR(120) NOT NULL UNIQUE, prompt TEXT NOT NULL, source_kind VARCHAR(40) NOT NULL,
 options TEXT[] NOT NULL DEFAULT '{}', original_answer TEXT, original_analysis TEXT, max_score INT CHECK(max_score>=0),
 occurred_at TIMESTAMPTZ
);
CREATE INDEX course_question_archive_course_idx ON course_question_archive(course_id,id);
CREATE TABLE course_assessment_grader_history (
 assessment_id UUID NOT NULL REFERENCES course_assessment(id), grader_id UUID NOT NULL REFERENCES account(id),
 PRIMARY KEY(assessment_id,grader_id)
);
-- Historical counters are facts, not new executable likes or events.
ALTER TABLE course_discussion_reply ADD COLUMN historical_likes BIGINT CHECK(historical_likes>=0);
ALTER TABLE course_discussion_reply ADD COLUMN historical_likes_version BIGINT CHECK(historical_likes_version>=0);
ALTER TABLE course_discussion_reply ADD CHECK((historical_likes IS NULL)=(historical_likes_version IS NULL));
