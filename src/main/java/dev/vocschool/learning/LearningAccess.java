package dev.vocschool.learning;

import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;

@Service
public class LearningAccess {
    private final JdbcClient db;

    public LearningAccess(JdbcClient db) {
        this.db = db;
    }

    // All learning consumers use the same current-grant semantics, with course aliased as c.
    static final String CURRENT_ENTITLEMENT = """
        c.public_state='PUBLISHED' AND EXISTS(
            SELECT 1 FROM entitlement e
            WHERE e.learner_id=:u AND e.course_id=c.id
              AND e.revoked_at IS NULL AND (e.expires_at IS NULL OR e.expires_at>CURRENT_TIMESTAMP)
              AND (e.source_kind<>'ORDER' OR EXISTS(
                  SELECT 1 FROM learning_order o
                  WHERE o.id=e.source_id AND o.learner_id=e.learner_id
                    AND o.course_id=e.course_id AND o.state='PAID')))
        """;
    public boolean entitled(UUID learner, UUID course) {
        return db.sql("SELECT EXISTS(SELECT 1 FROM course c WHERE c.id=:c AND "+CURRENT_ENTITLEMENT+")")
            .param("u",learner).param("c",course).query(Boolean.class).single();
    }
}
