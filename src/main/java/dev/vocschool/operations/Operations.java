package dev.vocschool.operations;
import dev.vocschool.identity.Accounts;
import dev.vocschool.identity.Accounts.Role;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;
import java.util.*;
import java.time.OffsetDateTime;
import java.time.LocalDate;
import java.time.ZoneOffset;

@Service
public class Operations {
    public record Notice(UUID id,String topic,String message,String state,int attempts,OffsetDateTime createdAt){}
    public record Summary(long activeStudents,long publishedCourses,long cohorts,long paidOrders,long paidMinor,long refundMinor,long pendingNotices){}
    public record TeachingSummary(long classes,long activeLearners,long pendingGrades){}
    public record Rewards(long points,boolean checkedIn){}
    private final JdbcClient db;
    private final Accounts accounts;
    public Operations(JdbcClient db,Accounts accounts){this.db=db;this.accounts=accounts;}
    public void enqueue(UUID recipient,String topic,UUID source,String message){
        db.sql("""
          INSERT INTO synthetic_notice(id,recipient_id,topic,source_id,message) VALUES(:id,:u,:t,:s,:m)
          ON CONFLICT(recipient_id,topic,source_id) DO NOTHING
          """).param("id",UUID.randomUUID()).param("u",recipient).param("t",topic).param("s",source).param("m",message).update();
    }
    public List<Notice> inbox(String actor){
        UUID u=accounts.require(actor,Role.ADMIN,Role.STUDENT,Role.TEACHER).id();
        return db.sql("""
            SELECT id,topic,message,state,attempts,created_at FROM synthetic_notice WHERE recipient_id=:u AND state='DELIVERED'
            ORDER BY created_at DESC,id LIMIT 200
            """).param("u",u).query((r,n)->new Notice(r.getObject(1,UUID.class),r.getString(2),r.getString(3),r.getString(4),r.getInt(5),r.getObject(6,OffsetDateTime.class))).list();
    }
    @Transactional
    public int dispatch(String actor,boolean simulateFailure){
        accounts.require(actor,Role.ADMIN);
        return db.sql("""
            WITH batch AS (
              SELECT id FROM synthetic_notice WHERE state IN ('PENDING','FAILED') ORDER BY created_at,id LIMIT 50 FOR UPDATE SKIP LOCKED
            )
            UPDATE synthetic_notice n SET state=CASE WHEN :fail THEN 'FAILED' ELSE 'DELIVERED' END,
              attempts=attempts+1,delivered_at=CASE WHEN :fail THEN NULL ELSE CURRENT_TIMESTAMP END
            FROM batch WHERE n.id=batch.id
            """).param("fail",simulateFailure).update();
    }
    public Summary admin(String actor){
        accounts.require(actor,Role.ADMIN);
        return db.sql("""
            SELECT (SELECT count(*) FROM account WHERE role='STUDENT' AND active),
              (SELECT count(*) FROM course WHERE public_state='PUBLISHED'),
              (SELECT count(*) FROM cohort),
              (SELECT count(*) FROM learning_order WHERE state='PAID'),
              (SELECT coalesce(sum(quoted_minor),0) FROM learning_order WHERE paid_at IS NOT NULL),
              (SELECT coalesce(sum(quoted_minor),0) FROM learning_order WHERE refunded_at IS NOT NULL),
              (SELECT count(*) FROM synthetic_notice WHERE state<>'DELIVERED')
            """).query((r,n)->new Summary(r.getLong(1),r.getLong(2),r.getLong(3),r.getLong(4),r.getLong(5),r.getLong(6),r.getLong(7))).single();
    }
    public TeachingSummary teacher(String actor){
        UUID teacher=accounts.require(actor,Role.TEACHER).id();
        return db.sql("""
            SELECT (SELECT count(*) FROM cohort WHERE teacher_id=:t),
            (SELECT count(DISTINCT m.learner_id) FROM membership m JOIN cohort c ON m.cohort_id=c.id WHERE c.teacher_id=:t AND m.left_at IS NULL),
            (SELECT count(*) FROM task_submission s JOIN teaching_task k ON s.task_id=k.id JOIN cohort c ON c.id=k.cohort_id
              WHERE c.teacher_id=:t AND s.state IN ('SUBMITTED','GRADED'))
            """).param("t",teacher).query((r,n)->new TeachingSummary(r.getLong(1),r.getLong(2),r.getLong(3))).single();
    }
    @Transactional
    public Rewards checkIn(String actor){
        UUID u=accounts.require(actor,Role.STUDENT).id();
        db.sql("""
            INSERT INTO reward_ledger(id,learner_id,source_kind,source_key,points) VALUES(:id,:u,'CHECKIN',:k,5)
            ON CONFLICT(learner_id,source_kind,source_key) DO NOTHING
            """).param("id",UUID.randomUUID()).param("u",u).param("k",LocalDate.now(ZoneOffset.UTC).toString()).update();
        return rewards(actor);
    }
    public Rewards rewards(String actor){
        UUID u=accounts.require(actor,Role.STUDENT).id();
        return db.sql("""
            SELECT coalesce(sum(points),0),coalesce(bool_or(source_kind='CHECKIN' AND source_key=:k),false)
            FROM reward_ledger WHERE learner_id=:u
            """).param("u",u).param("k",LocalDate.now(ZoneOffset.UTC).toString()).query((r,n)->new Rewards(r.getLong(1),r.getBoolean(2))).single();
    }
}
