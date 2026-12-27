package dev.vocschool.assessment;
import dev.vocschool.learning.LearningAccess;
import dev.vocschool.identity.Accounts;
import dev.vocschool.identity.Accounts.Account;
import dev.vocschool.identity.Accounts.Role;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.http.HttpStatus;
import java.time.OffsetDateTime;
import java.util.*;
import static dev.vocschool.assessment.CourseAssessments.*;

@Service
public class CourseDiscussions {
    public record Thread(UUID id,UUID course,UUID lesson,String title,String body,String author,boolean own,boolean hidden,boolean anonymous,UUID accepted,OffsetDateTime createdAt){}
    public record Reply(UUID id,UUID parent,String body,String author,boolean own,boolean hidden,boolean anonymous,OffsetDateTime createdAt,Long historicalLikes,Long historicalLikesVersion){}
    public record Detail(Thread question,List<Reply> replies,boolean canReply,boolean canAccept){}
    public record NewThread(UUID lesson,String title,String body,boolean anonymous){}
    public record NewReply(UUID parent,String body,boolean anonymous){}
    private final JdbcClient db;private final Accounts accounts;private final LearningAccess access;
    public CourseDiscussions(JdbcClient db,Accounts accounts,LearningAccess access){this.db=db;this.accounts=accounts;this.access=access;}
    private Account actor(String p){return accounts.require(p,Role.STUDENT,Role.TEACHER,Role.ADMIN);}
    private boolean authorized(Account a,UUID course){
        if(a.role()==Role.STUDENT)return access.entitled(a.id(),course);
        return db.sql("SELECT EXISTS(SELECT 1 FROM course WHERE id=:c AND (:admin OR owner_id=:u))")
            .param("c",course).param("u",a.id()).param("admin",a.role()==Role.ADMIN).query(Boolean.class).single();
    }
    private static final String THREADS="""
       SELECT d.id,d.course_id,d.lesson_id,d.title,d.body,CASE WHEN d.anonymous THEN NULL ELSE a.username END,
        d.author_id=:u,d.hidden,d.anonymous,d.accepted_reply_id,d.created_at,d.author_id
        FROM course_discussion d JOIN account a ON a.id=d.author_id
       """;
    private static Thread thread(java.sql.ResultSet r,int n)throws java.sql.SQLException{
        return new Thread(r.getObject(1,UUID.class),r.getObject(2,UUID.class),r.getObject(3,UUID.class),
          r.getString(4),r.getString(5),r.getString(6),r.getBoolean(7),r.getBoolean(8),r.getBoolean(9),r.getObject(10,UUID.class),r.getObject(11,OffsetDateTime.class));
    }
    public List<Thread> course(String p,UUID course){
        Account a=actor(p);check(authorized(a,course),HttpStatus.FORBIDDEN,"Course access required");
        return db.sql(THREADS+" WHERE d.course_id=:c AND (NOT d.hidden OR d.author_id=:u OR :staff) ORDER BY d.created_at DESC,d.id LIMIT 500")
            .param("u",a.id()).param("c",course).param("staff",a.role()!=Role.STUDENT).query(CourseDiscussions::thread).list();
    }
    public List<Thread> mine(String p){Account a=actor(p);return db.sql(THREADS+" WHERE d.author_id=:u OR (NOT d.hidden AND EXISTS(SELECT 1 FROM course_discussion_reply r WHERE r.discussion_id=d.id AND r.author_id=:u)) ORDER BY d.created_at DESC,d.id LIMIT 500")
        .param("u",a.id()).query(CourseDiscussions::thread).list();}
    public Detail detail(String p,UUID id){
        Account a=actor(p);Thread q=db.sql(THREADS+" WHERE d.id=:id").param("u",a.id()).param("id",id).query(CourseDiscussions::thread).optional()
            .orElseThrow(()->fail(HttpStatus.NOT_FOUND,"Discussion not found"));
        boolean current=authorized(a,q.course()),staff=current&&a.role()!=Role.STUDENT;
        boolean participant=db.sql("SELECT EXISTS(SELECT 1 FROM course_discussion_reply WHERE discussion_id=:id AND author_id=:u)").param("id",id).param("u",a.id()).query(Boolean.class).single();
        check((q.own()||participant||current)&&(!q.hidden()||q.own()||staff),HttpStatus.FORBIDDEN,"Discussion not accessible");
        List<Reply> replies=db.sql("""
          SELECT r.id,r.parent_reply_id,r.body,CASE WHEN r.anonymous THEN NULL ELSE a.username END,
            r.author_id=:u,r.hidden,r.anonymous,r.created_at,r.historical_likes,r.historical_likes_version FROM course_discussion_reply r JOIN account a ON a.id=r.author_id
          WHERE r.discussion_id=:id AND (NOT r.hidden OR r.author_id=:u OR :staff)
          AND (:current OR r.author_id=:u OR r.source_reference IS NOT NULL OR EXISTS(
            SELECT 1 FROM entitlement e WHERE e.learner_id=:u AND e.course_id=:c
              AND LEAST(e.expires_at,e.revoked_at)<=CURRENT_TIMESTAMP
              AND e.granted_at<=r.created_at AND r.created_at<LEAST(e.expires_at,e.revoked_at)
              AND (e.source_kind<>'ORDER' OR EXISTS(SELECT 1 FROM learning_order o WHERE o.id=e.source_id
                    AND o.learner_id=e.learner_id AND o.course_id=e.course_id AND o.state IN ('PAID','REFUNDED')))))
          ORDER BY r.created_at,r.id LIMIT 1000
          """).param("u",a.id()).param("id",id).param("staff",staff).param("current",current).param("c",q.course())
          .query((r,n)->new Reply(r.getObject(1,UUID.class),r.getObject(2,UUID.class),r.getString(3),r.getString(4),r.getBoolean(5),
            r.getBoolean(6),r.getBoolean(7),r.getObject(8,OffsetDateTime.class),r.getObject(9,Long.class),r.getObject(10,Long.class))).list();
        // Do not expose an accepted-reply pointer if its corresponding reply
        // is not inside this viewer's currently authorized or historical range.
        UUID accepted=q.accepted();
        if(accepted!=null&&replies.stream().noneMatch(r->r.id().equals(accepted))){
            q=new Thread(q.id(),q.course(),q.lesson(),q.title(),q.body(),q.author(),q.own(),q.hidden(),q.anonymous(),null,q.createdAt());
        }
        return new Detail(q,replies,current&&!q.hidden(),current&&!q.hidden()&&(q.own()||staff));
    }
    @Transactional public UUID create(String p,UUID course,NewThread input){
        Account a=actor(p);check(authorized(a,course),HttpStatus.FORBIDDEN,"Course access required");
        check(input!=null&&text(input.title(),255)&&text(input.body(),20000),HttpStatus.BAD_REQUEST,"Invalid discussion");
        check(input.lesson()==null||db.sql("SELECT EXISTS(SELECT 1 FROM released_lesson WHERE course_id=:c AND lesson_id=:l)")
            .param("c",course).param("l",input.lesson()).query(Boolean.class).single(),HttpStatus.BAD_REQUEST,"Invalid lesson");
        UUID id=UUID.randomUUID();db.sql("INSERT INTO course_discussion(id,course_id,lesson_id,author_id,title,body,anonymous) VALUES(:id,:c,:l,:u,:t,:b,:a)")
            .param("id",id).param("c",course).param("l",input.lesson()).param("u",a.id()).param("t",input.title()).param("b",input.body()).param("a",input.anonymous()).update();return id;
    }
    @Transactional public UUID reply(String p,UUID id,NewReply input){
        Account a=actor(p);Detail current=detail(p,id);check(current.canReply(),HttpStatus.FORBIDDEN,"Discussion is read only");
        check(input!=null&&text(input.body(),20000),HttpStatus.BAD_REQUEST,"Invalid reply");
        check(input.parent()==null||current.replies().stream().anyMatch(r->r.id().equals(input.parent())&&!r.hidden()),HttpStatus.BAD_REQUEST,"Invalid parent reply");
        UUID reply=UUID.randomUUID();db.sql("INSERT INTO course_discussion_reply(id,discussion_id,author_id,body,anonymous,parent_reply_id) VALUES(:id,:d,:u,:b,:a,:p)")
            .param("id",reply).param("d",id).param("u",a.id()).param("b",input.body()).param("a",input.anonymous()).param("p",input.parent()).update();return reply;
    }
    @Transactional public Detail accept(String p,UUID id,UUID reply){
        Account a=actor(p);Detail current=detail(p,id);check(current.canAccept(),HttpStatus.FORBIDDEN,"Cannot accept this reply");
        check(current.replies().stream().anyMatch(r->r.id().equals(reply)&&!r.hidden()),HttpStatus.BAD_REQUEST,"Invalid reply");
        db.sql("UPDATE course_discussion SET accepted_reply_id=:r,accepted_by=:u,accepted_at=CURRENT_TIMESTAMP WHERE id=:id")
            .param("r",reply).param("u",a.id()).param("id",id).update();return detail(p,id);
    }
}
