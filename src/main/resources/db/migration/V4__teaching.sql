CREATE TABLE cohort (
 id UUID PRIMARY KEY, course_id UUID NOT NULL REFERENCES course(id), teacher_id UUID NOT NULL REFERENCES account(id),
 title VARCHAR(160) NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
 UNIQUE(id,course_id)
);
CREATE TABLE membership (
 id UUID PRIMARY KEY, cohort_id UUID NOT NULL, course_id UUID NOT NULL, learner_id UUID NOT NULL REFERENCES account(id),
 joined_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP, left_at TIMESTAMPTZ,
 FOREIGN KEY(cohort_id,course_id) REFERENCES cohort(id,course_id)
);
CREATE UNIQUE INDEX membership_one_active_course ON membership(learner_id,course_id) WHERE left_at IS NULL;
CREATE TABLE teaching_task (
 id UUID PRIMARY KEY, cohort_id UUID NOT NULL REFERENCES cohort(id), title VARCHAR(160) NOT NULL,
 instructions TEXT NOT NULL, due_at TIMESTAMPTZ NOT NULL, state VARCHAR(12) NOT NULL CHECK(state IN ('OPEN','WITHDRAWN')),
 allow_revision BOOLEAN NOT NULL DEFAULT TRUE, kind VARCHAR(12) NOT NULL CHECK(kind IN ('ASSIGNMENT','EXAM')),
 created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE task_submission (
 id UUID PRIMARY KEY, task_id UUID NOT NULL REFERENCES teaching_task(id), membership_id UUID NOT NULL REFERENCES membership(id),
 learner_id UUID NOT NULL REFERENCES account(id), body TEXT NOT NULL, revision BIGINT NOT NULL DEFAULT 0,
 state VARCHAR(12) NOT NULL CHECK(state IN ('DRAFT','SUBMITTED','GRADED','RELEASED')),
 score INT CHECK(score BETWEEN 0 AND 100), feedback TEXT,
 updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
 UNIQUE(task_id,learner_id)
);
CREATE TABLE exam_question (
 id UUID PRIMARY KEY, task_id UUID NOT NULL REFERENCES teaching_task(id), ordinal INT NOT NULL CHECK(ordinal>0),
 prompt TEXT NOT NULL, option_a TEXT NOT NULL, option_b TEXT NOT NULL, option_c TEXT NOT NULL, option_d TEXT NOT NULL,
 correct_option CHAR(1) NOT NULL CHECK(correct_option IN ('A','B','C','D')),
 UNIQUE(task_id,ordinal)
);
CREATE TABLE exam_answer (
 submission_id UUID NOT NULL REFERENCES task_submission(id), question_id UUID NOT NULL REFERENCES exam_question(id),
 chosen CHAR(1) NOT NULL CHECK(chosen IN ('A','B','C','D')), PRIMARY KEY(submission_id,question_id)
);
