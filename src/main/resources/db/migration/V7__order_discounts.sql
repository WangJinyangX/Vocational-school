CREATE TABLE discount_offer (
 code VARCHAR(40) PRIMARY KEY, course_id UUID NOT NULL REFERENCES course(id),
 minor_discount BIGINT NOT NULL CHECK(minor_discount>0), expires_at TIMESTAMPTZ NOT NULL,
 active BOOLEAN NOT NULL DEFAULT TRUE
);
ALTER TABLE learning_order ADD COLUMN list_minor BIGINT;
UPDATE learning_order SET list_minor=quoted_minor;
ALTER TABLE learning_order ALTER COLUMN list_minor SET NOT NULL;
ALTER TABLE learning_order ADD COLUMN discount_minor BIGINT NOT NULL DEFAULT 0 CHECK(discount_minor>=0);
ALTER TABLE learning_order ADD COLUMN discount_code VARCHAR(40) REFERENCES discount_offer(code);
ALTER TABLE learning_order ADD CONSTRAINT order_price_consistency CHECK(list_minor>=0 AND list_minor-discount_minor=quoted_minor);
