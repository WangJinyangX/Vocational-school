CREATE TABLE learning_order (
 id UUID PRIMARY KEY, learner_id UUID NOT NULL REFERENCES account(id), course_id UUID NOT NULL REFERENCES course(id),
 request_key VARCHAR(80) NOT NULL, state VARCHAR(16) NOT NULL CHECK(state IN ('PENDING','PAID','CANCELLED','REFUNDED')),
 quoted_minor BIGINT NOT NULL CHECK(quoted_minor>=0), currency CHAR(3) NOT NULL DEFAULT 'CNY' CHECK(currency='CNY'),
 created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
 paid_at TIMESTAMPTZ, refunded_at TIMESTAMPTZ,
 UNIQUE(learner_id,request_key)
);
CREATE UNIQUE INDEX learning_order_active_unique ON learning_order(learner_id,course_id) WHERE state IN ('PENDING','PAID');
CREATE TABLE simulation_event (
 id UUID PRIMARY KEY, order_id UUID NOT NULL REFERENCES learning_order(id), kind VARCHAR(12) NOT NULL CHECK(kind IN ('PAY','REFUND','CANCEL')),
 occurred_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
 UNIQUE(order_id,kind)
);
CREATE TABLE entitlement (
 id UUID PRIMARY KEY, learner_id UUID NOT NULL REFERENCES account(id), course_id UUID NOT NULL REFERENCES course(id),
 source_kind VARCHAR(12) NOT NULL CHECK(source_kind IN ('ORDER','CLASS')), source_id UUID NOT NULL,
 granted_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP, revoked_at TIMESTAMPTZ,
 UNIQUE(source_kind,source_id,learner_id,course_id)
);
CREATE INDEX entitlement_current_idx ON entitlement(learner_id,course_id) WHERE revoked_at IS NULL;
CREATE TABLE learning_note (
 learner_id UUID NOT NULL REFERENCES account(id), course_id UUID NOT NULL REFERENCES course(id),
 lesson_id UUID NOT NULL, body TEXT NOT NULL, revision BIGINT NOT NULL DEFAULT 0,
 edited_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
 PRIMARY KEY(learner_id,course_id,lesson_id)
);
CREATE TABLE study_progress (
 learner_id UUID NOT NULL REFERENCES account(id), course_id UUID NOT NULL REFERENCES course(id),
 lesson_id UUID NOT NULL, resume_second INT NOT NULL CHECK(resume_second>=0),
 observed_seconds BIGINT NOT NULL DEFAULT 0 CHECK(observed_seconds>=0),
 last_observed_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
 PRIMARY KEY(learner_id,course_id,lesson_id)
);
CREATE TABLE study_heartbeat (
 learner_id UUID NOT NULL REFERENCES account(id), event_id UUID NOT NULL,
 course_id UUID NOT NULL REFERENCES course(id), lesson_id UUID NOT NULL,
 observed_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
 PRIMARY KEY(learner_id,event_id)
);
