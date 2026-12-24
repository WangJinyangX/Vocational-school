-- Exact original sale timing and private availability explanations. These
-- metadata do not confer access, alter historical order facts, or publish a course.
ALTER TABLE course_import_context ADD COLUMN availability_reason VARCHAR(40)
 CHECK(availability_reason IS NULL OR availability_reason IN ('NO_CURRICULUM','NO_INSTRUCTOR_OR_CURRICULUM',
 'ASSESSMENT_PAPER_MISSING','HISTORICAL_ASSESSMENT_ONLY','ORIGINAL_DRAFT','ORIGINAL_RETIRED','NO_ACTIVE_INSTRUCTOR','MISSING_VERIFIED_CONTENT'));
ALTER TABLE course_import_context ADD COLUMN purchase_available_from TIMESTAMPTZ;
ALTER TABLE course_import_context ADD COLUMN purchase_available_until TIMESTAMPTZ;
