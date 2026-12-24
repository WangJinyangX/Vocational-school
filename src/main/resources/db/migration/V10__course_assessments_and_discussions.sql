-- Course-scoped examinations are separate from class examination tasks.
-- No imported unknown question is changed to a guessed objective question.
CREATE TABLE course_assessment (
 id UUID PRIMARY KEY, course_id UUID NOT NULL REFERENCES course(id), lesson_id UUID,
 revision INT NOT NULL CHECK(revision>0), title VARCHAR(240) NOT NULL,
 total_score INT NOT NULL CHECK(total_score>=0), pass_percent INT NOT NULL CHECK(pass_percent BETWEEN 0 AND 100),
 state VARCHAR(12) NOT NULL CHECK(state IN ('AVAILABLE','HISTORICAL')),
 source_reference VARCHAR(120) UNIQUE, UNIQUE(course_id,lesson_id,revision)
);
CREATE TABLE course_assessment_question (
 id UUID PRIMARY KEY, assessment_id UUID NOT NULL REFERENCES course_assessment(id),
 ordinal INT NOT NULL CHECK(ordinal>0), prompt TEXT NOT NULL,
 kind VARCHAR(20) NOT NULL CHECK(kind IN ('SINGLE_CHOICE','MULTI_CHOICE','TEXT','UNSUPPORTED')),
 max_score INT NOT NULL CHECK(max_score>=0), options TEXT[] NOT NULL DEFAULT '{}',
 -- Only explicitly supported original new questions may be graded automatically.
 correct_indices INT[], original_answer TEXT, original_analysis TEXT,
 CHECK((kind IN ('SINGLE_CHOICE','MULTI_CHOICE') AND cardinality(options)>=2
   AND correct_indices IS NOT NULL AND cardinality(correct_indices)>0)
   OR (kind IN ('TEXT','UNSUPPORTED') AND correct_indices IS NULL)),
 CHECK(kind<>'SINGLE_CHOICE' OR cardinality(correct_indices)=1),
 UNIQUE(assessment_id,ordinal), UNIQUE(assessment_id,id)
);
CREATE TABLE course_assessment_attempt (
 id UUID PRIMARY KEY, assessment_id UUID NOT NULL REFERENCES course_assessment(id),
 learner_id UUID NOT NULL REFERENCES account(id), state VARCHAR(16) NOT NULL CHECK(state IN ('IN_PROGRESS','SUBMITTED','FINISHED')),
 revision BIGINT NOT NULL DEFAULT 0 CHECK(revision>=0),
 score INT CHECK(score>=0), passed BOOLEAN,
 continuation_block VARCHAR(240), source_reference VARCHAR(120) UNIQUE,
 created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP, submitted_at TIMESTAMPTZ, graded_at TIMESTAMPTZ,
 CHECK((state='FINISHED' AND score IS NOT NULL AND passed IS NOT NULL) OR
       (state<>'FINISHED' AND score IS NULL AND passed IS NULL)),
 UNIQUE(assessment_id,id)
);
CREATE UNIQUE INDEX course_assessment_active_attempt ON course_assessment_attempt(assessment_id,learner_id) WHERE state IN ('IN_PROGRESS','SUBMITTED');
CREATE INDEX course_assessment_learner_idx ON course_assessment_attempt(learner_id,created_at DESC,id);
CREATE TABLE course_assessment_response (
 assessment_id UUID NOT NULL, attempt_id UUID NOT NULL, question_id UUID NOT NULL,
 draft_text TEXT, submitted_text TEXT, selected_indices INT[],
 score INT CHECK(score>=0), grader_id UUID REFERENCES account(id), feedback TEXT,
 PRIMARY KEY(attempt_id,question_id),
 FOREIGN KEY(assessment_id,attempt_id) REFERENCES course_assessment_attempt(assessment_id,id),
 FOREIGN KEY(assessment_id,question_id) REFERENCES course_assessment_question(assessment_id,id)
);
-- A course discussion retains original authorship and visibility independently
-- of classes or anonymous display. The composite FK prevents cross-thread acceptance.
CREATE TABLE course_discussion (
 id UUID PRIMARY KEY, course_id UUID NOT NULL REFERENCES course(id), lesson_id UUID,
 author_id UUID NOT NULL REFERENCES account(id), title VARCHAR(255) NOT NULL, body TEXT NOT NULL,
 anonymous BOOLEAN NOT NULL DEFAULT FALSE, hidden BOOLEAN NOT NULL DEFAULT FALSE,
 source_reference VARCHAR(120) UNIQUE, created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
 edited_at TIMESTAMPTZ, accepted_reply_id UUID, accepted_at TIMESTAMPTZ, accepted_by UUID REFERENCES account(id)
);
CREATE TABLE course_discussion_reply (
 id UUID PRIMARY KEY, discussion_id UUID NOT NULL REFERENCES course_discussion(id),
 author_id UUID NOT NULL REFERENCES account(id), body TEXT NOT NULL, anonymous BOOLEAN NOT NULL DEFAULT FALSE,
 hidden BOOLEAN NOT NULL DEFAULT FALSE, parent_reply_id UUID,
 source_reference VARCHAR(120) UNIQUE, created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP, edited_at TIMESTAMPTZ,
 UNIQUE(discussion_id,id), FOREIGN KEY(discussion_id,parent_reply_id) REFERENCES course_discussion_reply(discussion_id,id)
);
ALTER TABLE course_discussion ADD FOREIGN KEY(id,accepted_reply_id) REFERENCES course_discussion_reply(discussion_id,id);
CREATE INDEX course_discussion_course_idx ON course_discussion(course_id,created_at DESC,id);
CREATE INDEX course_discussion_own_idx ON course_discussion(author_id,created_at DESC,id);
