CREATE TABLE synthetic_notice (
 id UUID PRIMARY KEY, recipient_id UUID NOT NULL REFERENCES account(id), topic VARCHAR(40) NOT NULL,
 source_id UUID NOT NULL, message VARCHAR(500) NOT NULL,
 state VARCHAR(12) NOT NULL DEFAULT 'PENDING' CHECK(state IN ('PENDING','DELIVERED','FAILED')),
 attempts INT NOT NULL DEFAULT 0 CHECK(attempts>=0), created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
 delivered_at TIMESTAMPTZ, UNIQUE(recipient_id,topic,source_id)
);
CREATE TABLE reward_ledger (
 id UUID PRIMARY KEY, learner_id UUID NOT NULL REFERENCES account(id), source_kind VARCHAR(20) NOT NULL,
 source_key VARCHAR(80) NOT NULL, points INT NOT NULL CHECK(points>0),
 earned_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(learner_id,source_kind,source_key)
);
CREATE TABLE class_question (
 id UUID PRIMARY KEY, cohort_id UUID NOT NULL REFERENCES cohort(id), learner_id UUID NOT NULL REFERENCES account(id),
 body TEXT NOT NULL, response TEXT, created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
 answered_at TIMESTAMPTZ
);
