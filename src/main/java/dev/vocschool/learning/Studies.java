package dev.vocschool.learning;
import dev.vocschool.identity.Accounts;
import dev.vocschool.identity.Accounts.Role;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;
import java.util.*;

@Service
public class Studies {
    public record Entry(UUID course,String title,int durationMinutes,long observedSeconds,boolean canStudy,String originalState,String availabilityReason,java.time.OffsetDateTime expiresAt){}
    public record Lesson(UUID id,String title,String text){}
    public record Note(String body,long revision){}
    public record Progress(int resumeSecond,long observedSeconds){}
    private final JdbcClient db;
    private final Accounts accounts;
    public Studies(JdbcClient db,Accounts accounts){this.db=db;this.accounts=accounts;}
    private static ResponseStatusException denied(){return new ResponseStatusException(HttpStatus.FORBIDDEN,"Current learning entitlement required");}
    private UUID learner(String actor){return accounts.require(actor,Role.STUDENT).id();}
    private void access(UUID learner,UUID course){
        if(!db.sql("""
            SELECT EXISTS(SELECT 1 FROM entitlement e JOIN course c ON c.id=e.course_id
            WHERE e.learner_id=:u AND e.course_id=:c AND e.revoked_at IS NULL AND (e.expires_at IS NULL OR e.expires_at>CURRENT_TIMESTAMP) AND (e.source_kind<>'ORDER' OR EXISTS(SELECT 1 FROM learning_order o
                    WHERE o.id=e.source_id AND o.learner_id=e.learner_id AND o.course_id=e.course_id AND o.state='PAID')) AND c.public_state='PUBLISHED')
            """).param("u",learner).param("c",course).query(Boolean.class).single())throw denied();
    }
    private Lesson verifyLesson(UUID course,UUID lesson){
        return db.sql("SELECT lesson_id,title,study_text FROM released_lesson WHERE course_id=:c AND lesson_id=:l")
            .param("c",course).param("l",lesson).query((r,n)->new Lesson(r.getObject(1,UUID.class),r.getString(2),r.getString(3)))
            .optional().orElseThrow(()->new ResponseStatusException(HttpStatus.NOT_FOUND,"Lesson unavailable"));
    }
    public List<Entry> center(String actor){
        UUID u=learner(actor);
        return db.sql("""
            SELECT c.id,coalesce(r.title,c.draft_title),coalesce(r.duration_minutes,c.duration_minutes),
                COALESCE((SELECT sum(p.observed_seconds) FROM study_progress p WHERE p.learner_id=:u AND p.course_id=c.id),0),
                (c.public_state='PUBLISHED' AND r.course_id IS NOT NULL) AS can_study,
                i.source_state,i.availability_reason,rights.effective_expiry
            FROM course c LEFT JOIN course_release r ON c.id=r.course_id
              LEFT JOIN course_import_context i ON i.course_id=c.id
              JOIN LATERAL (
                SELECT count(*) AS grants,
                  CASE WHEN bool_or(e.expires_at IS NULL) THEN NULL ELSE max(e.expires_at) END AS effective_expiry,
                  bool_or(e.source_kind='MIGRATION' OR (e.source_kind='ORDER' AND EXISTS(
                    SELECT 1 FROM learning_order o WHERE o.id=e.source_id AND o.historical
                      AND o.learner_id=e.learner_id AND o.course_id=e.course_id))) AS historical
                FROM entitlement e WHERE e.course_id=c.id AND e.learner_id=:u AND e.revoked_at IS NULL
                  AND (e.expires_at IS NULL OR e.expires_at>CURRENT_TIMESTAMP) AND (e.source_kind<>'ORDER' OR EXISTS(SELECT 1 FROM learning_order o
                    WHERE o.id=e.source_id AND o.learner_id=e.learner_id AND o.course_id=e.course_id AND o.state='PAID'))
              ) rights ON rights.grants>0
            WHERE (c.public_state='PUBLISHED' AND r.course_id IS NOT NULL)
              OR (c.imported AND i.course_id IS NOT NULL AND rights.historical)
            ORDER BY coalesce(r.title,c.draft_title),c.id
            """).param("u",u).query((r,n)->new Entry(r.getObject(1,UUID.class),r.getString(2),r.getInt(3),r.getLong(4),
                r.getBoolean(5),r.getString(6),r.getString(7),r.getObject(8,java.time.OffsetDateTime.class))).list();
    }
    @Transactional(readOnly=true)
    public Lesson lesson(String actor,UUID course,UUID lesson){
        UUID u=learner(actor);access(u,course);return verifyLesson(course,lesson);
    }
    @Transactional(readOnly=true)
    public Note note(String actor,UUID course,UUID lesson){
        UUID u=learner(actor);access(u,course);verifyLesson(course,lesson);
        return db.sql("SELECT body,revision FROM learning_note WHERE learner_id=:u AND course_id=:c AND lesson_id=:l")
            .param("u",u).param("c",course).param("l",lesson).query((r,n)->new Note(r.getString(1),r.getLong(2))).optional().orElse(new Note("",-1));
    }
    @Transactional
    public Note saveNote(String actor,UUID course,UUID lesson,String body,long revision){
        UUID u=learner(actor);
        if(body==null||body.length()>20000||revision< -1)throw new ResponseStatusException(HttpStatus.BAD_REQUEST,"Invalid note");
        access(u,course);verifyLesson(course,lesson);
        int updated;
        if(revision==-1){
            updated=db.sql("""
                INSERT INTO learning_note(learner_id,course_id,lesson_id,body) VALUES(:u,:c,:l,:b)
                ON CONFLICT DO NOTHING
                """).param("u",u).param("c",course).param("l",lesson).param("b",body).update();
        }else{
            updated=db.sql("""
                UPDATE learning_note SET body=:b,revision=revision+1,edited_at=CURRENT_TIMESTAMP
                WHERE learner_id=:u AND course_id=:c AND lesson_id=:l AND revision=:r
                """).param("u",u).param("c",course).param("l",lesson).param("b",body).param("r",revision).update();
        }
        if(updated!=1)throw new ResponseStatusException(HttpStatus.CONFLICT,"Note version changed");
        return new Note(body,revision+1);
    }
    private Progress progressRow(UUID u,UUID c,UUID l){
        return db.sql("SELECT resume_second,observed_seconds FROM study_progress WHERE learner_id=:u AND course_id=:c AND lesson_id=:l")
            .param("u",u).param("c",c).param("l",l).query((r,n)->new Progress(r.getInt(1),r.getLong(2))).optional().orElse(new Progress(0,0));
    }
    @Transactional(readOnly=true)
    public Progress progress(String actor,UUID course,UUID lesson){
        UUID u=learner(actor);access(u,course);verifyLesson(course,lesson);return progressRow(u,course,lesson);
    }
    @Transactional
    public Progress heartbeat(String actor,UUID course,UUID lesson,UUID event,int position,boolean active){
        UUID u=learner(actor);access(u,course);verifyLesson(course,lesson);
        if(event==null||position<0||position>86400)throw new ResponseStatusException(HttpStatus.BAD_REQUEST,"Invalid progress event");
        db.sql("SELECT id FROM account WHERE id=:u FOR UPDATE").param("u",u).query(UUID.class).single();
        var previous=db.sql("SELECT course_id,lesson_id FROM study_heartbeat WHERE learner_id=:u ORDER BY observed_at DESC,event_id DESC LIMIT 1")
            .param("u",u).query((r,n)->Map.entry(r.getObject(1,UUID.class),r.getObject(2,UUID.class))).optional();
        boolean sameStream=previous.map(p->p.getKey().equals(course)&&p.getValue().equals(lesson)).orElse(false);
        Integer duration=db.sql("SELECT a.duration_seconds FROM released_lesson l JOIN media_asset a ON l.media_id=a.id WHERE l.course_id=:c AND l.lesson_id=:l")
            .param("c",course).param("l",lesson).query(Integer.class).optional().orElse(null);
        if(duration!=null&&position>duration+1)throw new ResponseStatusException(HttpStatus.BAD_REQUEST,"Position exceeds media duration");
        int inserted=db.sql("INSERT INTO study_heartbeat(learner_id,event_id,course_id,lesson_id) VALUES(:u,:e,:c,:l) ON CONFLICT DO NOTHING")
            .param("u",u).param("e",event).param("c",course).param("l",lesson).update();
        if(inserted==0){
            boolean same=db.sql("SELECT EXISTS(SELECT 1 FROM study_heartbeat WHERE learner_id=:u AND event_id=:e AND course_id=:c AND lesson_id=:l)")
                .param("u",u).param("e",event).param("c",course).param("l",lesson).query(Boolean.class).single();
            if(!same)throw new ResponseStatusException(HttpStatus.CONFLICT,"Progress event reused");
            return progressRow(u,course,lesson);
        }
        // Resume position is not itself evidence of study. Only short server-observed intervals count.
        db.sql("""
            INSERT INTO study_progress(learner_id,course_id,lesson_id,resume_second) VALUES(:u,:c,:l,:p)
            ON CONFLICT(learner_id,course_id,lesson_id) DO UPDATE SET
              observed_seconds=study_progress.observed_seconds+CASE WHEN :active AND :p>=study_progress.resume_second
                AND :p-study_progress.resume_second<=20
                THEN LEAST(:p-study_progress.resume_second, GREATEST(0,LEAST(20,FLOOR(EXTRACT(EPOCH FROM (CURRENT_TIMESTAMP-study_progress.last_observed_at)))::integer)))
                ELSE 0 END,
              resume_second=:p,last_observed_at=CURRENT_TIMESTAMP
            """).param("u",u).param("c",course).param("l",lesson).param("p",position).param("active",active&&sameStream).update();
        return progressRow(u,course,lesson);
    }
}
