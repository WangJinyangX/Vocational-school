package dev.vocschool.history;
import dev.vocschool.identity.Accounts;
import dev.vocschool.identity.Accounts.Role;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;
import java.time.OffsetDateTime;
import java.util.*;

@Service
public class HistoryService {
    public record Entry(UUID id,UUID course,String courseTitle,UUID lesson,String kind,String title,String body,
        String state,OffsetDateTime occurredAt,Long amountMinor,Long quantity,String relatedReference){}
    public record Note(UUID id,UUID course,String courseTitle,UUID lesson,String lessonTitle,Integer momentSecond,
        String body,long revision,OffsetDateTime createdAt,OffsetDateTime editedAt){}
    private static final Set<String> KINDS=Set.of("ENROLLMENT","PROGRESS","ORDER","PAYMENT","REFUND","COUPON","REWARD",
        "SIGN_IN","ACHIEVEMENT","MILESTONE","RANK","NOTICE","AUDIT","RECONCILIATION","ASSESSMENT");
    private static final String ENTRY_SELECT="""
        SELECT h.id,h.course_id,coalesce(r.title,c.draft_title),h.lesson_id,h.kind,h.title,h.body,h.state,h.occurred_at,
          h.amount_minor,h.quantity,h.related_reference
        FROM history_entry h LEFT JOIN course c ON c.id=h.course_id LEFT JOIN course_release r ON r.course_id=c.id
        """;
    private static final String FILTER="""
        AND (CAST(:kind AS varchar) IS NULL OR h.kind=:kind)
        ORDER BY h.occurred_at DESC NULLS LAST,h.id LIMIT :size OFFSET :offset
        """;
    private final JdbcClient db;
    private final Accounts accounts;
    public HistoryService(JdbcClient db,Accounts accounts){this.db=db;this.accounts=accounts;}
    private static ResponseStatusException fail(HttpStatus s,String m){return new ResponseStatusException(s,m);}
    private static int offset(int page,int size){
        if(page<0||page>10000||size<1||size>100)throw fail(HttpStatus.BAD_REQUEST,"Invalid history page");
        return page*size;
    }
    private static String filter(String kind){
        if(kind==null||kind.isBlank())return null;
        if(!KINDS.contains(kind))throw fail(HttpStatus.BAD_REQUEST,"Invalid history kind");
        return kind;
    }
    private static Entry entry(java.sql.ResultSet r,int n)throws java.sql.SQLException{
        return new Entry(r.getObject(1,UUID.class),r.getObject(2,UUID.class),r.getString(3),r.getObject(4,UUID.class),
            r.getString(5),r.getString(6),r.getString(7),r.getString(8),r.getObject(9,OffsetDateTime.class),
            r.getObject(10,Long.class),r.getObject(11,Long.class),r.getString(12));
    }
    public List<Entry> mine(String actor,String kind,int page,int size){
        var a=accounts.require(actor,Role.STUDENT,Role.TEACHER,Role.ADMIN);
        return db.sql(ENTRY_SELECT+" WHERE h.scope='SELF' AND h.owner_id=:u "+FILTER)
            .param("u",a.id()).param("kind",filter(kind)).param("size",size).param("offset",offset(page,size)).query(HistoryService::entry).list();
    }
    public List<Entry> course(String actor,UUID course,String kind,int page,int size){
        var a=accounts.require(actor,Role.TEACHER,Role.ADMIN);
        boolean allowed=db.sql("SELECT EXISTS(SELECT 1 FROM course WHERE id=:c AND (:admin OR owner_id=:u))")
            .param("c",course).param("admin",a.role()==Role.ADMIN).param("u",a.id()).query(Boolean.class).single();
        if(!allowed)throw fail(HttpStatus.FORBIDDEN,"Course not assigned to actor");
        return db.sql(ENTRY_SELECT+" WHERE h.scope='COURSE' AND h.course_id=:c "+FILTER)
            .param("c",course).param("kind",filter(kind)).param("size",size).param("offset",offset(page,size)).query(HistoryService::entry).list();
    }
    public List<Entry> admin(String actor,String kind,int page,int size){
        accounts.require(actor,Role.ADMIN);
        return db.sql(ENTRY_SELECT+" WHERE h.scope='ADMIN' "+FILTER).param("kind",filter(kind)).param("size",size)
            .param("offset",offset(page,size)).query(HistoryService::entry).list();
    }
    public List<Note> notes(String actor,UUID course,int page,int size){
        UUID owner=accounts.require(actor,Role.STUDENT).id();
        // A person's own historical note remains readable after expiry. No
        // course/media access is conferred and an unmatched lesson stays absent.
        return db.sql("""
            SELECT n.id,n.course_id,coalesce(r.title,c.draft_title),n.lesson_id,coalesce(l.title,d.title),
              n.moment_second,n.body,n.original_revision,n.created_at,n.edited_at
            FROM historical_note n JOIN course c ON c.id=n.course_id LEFT JOIN course_release r ON r.course_id=c.id
              LEFT JOIN released_lesson l ON l.course_id=n.course_id AND l.lesson_id=n.lesson_id
              LEFT JOIN draft_lesson d ON d.course_id=n.course_id AND d.id=n.lesson_id
            WHERE n.learner_id=:u AND (CAST(:c AS uuid) IS NULL OR n.course_id=:c)
            ORDER BY n.edited_at DESC NULLS LAST,n.id LIMIT :size OFFSET :offset
            """).param("u",owner).param("c",course).param("size",size).param("offset",offset(page,size))
            .query((r,n)->new Note(r.getObject(1,UUID.class),r.getObject(2,UUID.class),r.getString(3),r.getObject(4,UUID.class),
                r.getString(5),r.getObject(6,Integer.class),r.getString(7),r.getLong(8),r.getObject(9,OffsetDateTime.class),r.getObject(10,OffsetDateTime.class))).list();
    }
}
