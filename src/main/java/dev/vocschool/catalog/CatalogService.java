package dev.vocschool.catalog;

import dev.vocschool.identity.Accounts;
import dev.vocschool.identity.Accounts.Account;
import dev.vocschool.identity.Accounts.Role;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;
import java.util.*;

@Service
public class CatalogService {
    public record Category(UUID id,UUID parentId,String name){}
    public record Course(UUID id,UUID ownerId,long version,String title,String description,UUID categoryId,String difficulty,
                         int durationMinutes,long minorPrice,String publicState,String draftState,boolean hasCover){}
    public record PublicCourse(UUID id,UUID instructorId,String instructor,String title,String description,UUID categoryId,
                              String difficulty,int durationMinutes,long minorPrice,long revision,boolean preview,boolean hasCover,boolean saleOpen){}
    public record Lesson(UUID id,int ordinal,String title,String studyText,boolean preview,String chapter,String kind){}
    public record Outline(UUID id,int ordinal,String title,boolean preview,String chapter,String kind){}
    public record Supplement(String kind,String body){}
    public record ImportContext(String originalState,String availability,boolean ownerMissing,boolean descriptionMissing,Integer validityDays,String availabilityReason,java.time.OffsetDateTime purchaseAvailableFrom,java.time.OffsetDateTime purchaseAvailableUntil){}
    private final JdbcClient db;
    private final Accounts accounts;
    public CatalogService(JdbcClient db,Accounts accounts){this.db=db;this.accounts=accounts;}
    private static ResponseStatusException fail(HttpStatus status,String message){return new ResponseStatusException(status,message);}
    private static void check(boolean condition,HttpStatus status,String message){if(!condition)throw fail(status,message);}
    public List<Category> categories(){
        return db.sql("SELECT id,parent_id,name FROM category ORDER BY name,id")
            .query((r,n)->new Category(r.getObject(1,UUID.class),r.getObject(2,UUID.class),r.getString(3))).list();
    }
    @Transactional
    public UUID createCategory(String actor,UUID parent,String name){
        accounts.require(actor,Role.ADMIN);
        check(name!=null&&!name.isBlank()&&name.length()<=100,HttpStatus.BAD_REQUEST,"Invalid category");
        if(parent!=null) check(db.sql("SELECT EXISTS(SELECT 1 FROM category WHERE id=:p)").param("p",parent).query(Boolean.class).single(),
            HttpStatus.NOT_FOUND,"Category not found");
        UUID id=UUID.randomUUID();
        db.sql("INSERT INTO category(id,parent_id,name) VALUES(:id,:parent,:name)")
            .param("id",id).param("parent",parent).param("name",name.strip()).update();
        return id;
    }
    private void validCategory(UUID id){
        check(db.sql("SELECT EXISTS(SELECT 1 FROM category WHERE id=:id)").param("id",id).query(Boolean.class).single(),
            HttpStatus.BAD_REQUEST,"Unknown category");
    }
    @Transactional
    public UUID create(String actor,CourseInput input){
        Account a=accounts.require(actor,Role.TEACHER,Role.ADMIN);
        validCategory(input.categoryId());
        UUID id=UUID.randomUUID();
        db.sql("""
            INSERT INTO course(id,owner_id,draft_title,draft_description,category_id,difficulty,duration_minutes,minor_price)
            VALUES(:id,:owner,:title,:description,:category,:difficulty,:minutes,:price)
            """).param("id",id).param("owner",a.id()).param("title",input.title()).param("description",input.description())
            .param("category",input.categoryId()).param("difficulty",input.difficulty().name())
            .param("minutes",input.durationMinutes()).param("price",input.minorPrice()).update();
        return id;
    }
    private Course load(UUID id,boolean locked){
        return db.sql("SELECT id,owner_id,version,draft_title,draft_description,category_id,difficulty,duration_minutes,minor_price,public_state,draft_state,draft_cover_id IS NOT NULL FROM course WHERE id=:id"+(locked?" FOR UPDATE":""))
            .param("id",id).query((r,n)->new Course(r.getObject(1,UUID.class),r.getObject(2,UUID.class),r.getLong(3),
                r.getString(4),r.getString(5),r.getObject(6,UUID.class),r.getString(7),r.getInt(8),r.getLong(9),r.getString(10),r.getString(11),r.getBoolean(12)))
            .optional().orElseThrow(()->fail(HttpStatus.NOT_FOUND,"Course not found"));
    }
    private Course owned(String actor,UUID id,boolean locked){
        Account a=accounts.require(actor,Role.TEACHER,Role.ADMIN); Course c=load(id,locked);
        check(a.role()==Role.ADMIN || a.id().equals(c.ownerId()),HttpStatus.FORBIDDEN,"Course not assigned to actor");
        return c;
    }
    private void editable(Course c,long expected){
        check(c.version()==expected,HttpStatus.CONFLICT,"Course version changed");
        check(!c.draftState().equals("REVIEW"),HttpStatus.CONFLICT,"Course awaiting review");
    }
    @Transactional(readOnly=true)
    public Course draft(String actor,UUID id){return owned(actor,id,false);}
    @Transactional(readOnly=true)
    public List<Lesson> draftLessons(String actor,UUID id){
        owned(actor,id,false);
        return db.sql("SELECT id,ordinal,title,study_text,preview,chapter_heading,lesson_kind FROM draft_lesson WHERE course_id=:id ORDER BY ordinal")
          .param("id",id).query((r,n)->new Lesson(r.getObject(1,UUID.class),r.getInt(2),r.getString(3),r.getString(4),r.getBoolean(5),r.getString(6),r.getString(7))).list();
    }
    @Transactional
    public void update(String actor,UUID id,long version,CourseInput input){
        Course c=owned(actor,id,true);editable(c,version);validCategory(input.categoryId());
        db.sql("""
            UPDATE course SET draft_title=:title,draft_description=:description,category_id=:category,
            difficulty=:difficulty,duration_minutes=:minutes,minor_price=:price,version=version+1,draft_state='EDITING' WHERE id=:id
            """).param("id",id).param("title",input.title()).param("description",input.description()).param("category",input.categoryId())
            .param("difficulty",input.difficulty().name()).param("minutes",input.durationMinutes()).param("price",input.minorPrice()).update();
    }
    @Transactional
    public UUID addLesson(String actor,UUID courseId,long version,int ordinal,String title,String text,boolean preview){
        Course c=owned(actor,courseId,true);editable(c,version);
        check(ordinal>0&&ordinal<=1000&&title!=null&&!title.isBlank()&&title.length()<=160&&text!=null&&text.length()<=100000,
            HttpStatus.BAD_REQUEST,"Invalid lesson");
        UUID id=UUID.randomUUID();
        db.sql("INSERT INTO draft_lesson(id,course_id,ordinal,title,study_text,preview) VALUES(:id,:c,:o,:t,:s,:p)")
            .param("id",id).param("c",courseId).param("o",ordinal).param("t",title.strip()).param("s",text.strip()).param("p",preview).update();
        db.sql("UPDATE course SET version=version+1,draft_state='EDITING' WHERE id=:c").param("c",courseId).update();
        return id;
    }
    private void requireResolvedImportedOwner(Course c){
        check(!db.sql("""
            SELECT EXISTS(SELECT 1 FROM course_import_context i JOIN course c ON c.id=i.course_id
            JOIN account a ON a.id=c.owner_id WHERE i.course_id=:id AND (i.owner_missing OR a.role<>'TEACHER' OR NOT a.active))
            """).param("id",c.id()).query(Boolean.class).single(),HttpStatus.CONFLICT,"Imported course requires an assigned active instructor");
    }
    @Transactional
    public void submit(String actor,UUID id,long version){
        Course c=owned(actor,id,true);editable(c,version);
        requireResolvedImportedOwner(c);
        check(!db.sql("SELECT EXISTS(SELECT 1 FROM course_import_context WHERE course_id=:id AND source_state='DELETED' AND availability='RETIRED')")
            .param("id",id).query(Boolean.class).single(),HttpStatus.CONFLICT,"Retired historical course cannot be submitted");
        check(!c.description().isBlank(),HttpStatus.BAD_REQUEST,"Course requires a description");
        check(db.sql("SELECT EXISTS(SELECT 1 FROM draft_lesson WHERE course_id=:c) AND NOT EXISTS(SELECT 1 FROM draft_lesson WHERE course_id=:c AND length(trim(study_text))=0 AND media_id IS NULL)")
            .param("c",id).query(Boolean.class).single(),HttpStatus.BAD_REQUEST,"Every lesson requires substantive text or processed media");
        db.sql("UPDATE course SET draft_state='REVIEW',version=version+1 WHERE id=:c").param("c",id).update();
    }
    @Transactional
    public void decide(String actor,UUID id,long version,boolean publish){
        accounts.require(actor,Role.ADMIN); Course c=load(id,true);
        check(c.version()==version&&c.draftState().equals("REVIEW"),HttpStatus.CONFLICT,"Course not awaiting this review");
        if(!publish){
            db.sql("UPDATE course SET draft_state='EDITING',version=version+1 WHERE id=:id").param("id",id).update();return;
        }
        requireResolvedImportedOwner(c);
        db.sql("""
            INSERT INTO course_release(course_id,revision,title,description,category_id,difficulty,duration_minutes,minor_price,cover_id)
            SELECT id,version,draft_title,draft_description,category_id,difficulty,duration_minutes,minor_price,draft_cover_id FROM course WHERE id=:id
            ON CONFLICT(course_id) DO UPDATE SET revision=EXCLUDED.revision,title=EXCLUDED.title,
            description=EXCLUDED.description,category_id=EXCLUDED.category_id,difficulty=EXCLUDED.difficulty,
            duration_minutes=EXCLUDED.duration_minutes,minor_price=EXCLUDED.minor_price,cover_id=EXCLUDED.cover_id,released_at=CURRENT_TIMESTAMP
            """).param("id",id).update();
        db.sql("DELETE FROM released_lesson WHERE course_id=:id").param("id",id).update();
        db.sql("""
            INSERT INTO released_lesson(course_id,lesson_id,ordinal,title,study_text,preview,media_id,chapter_heading,lesson_kind)
            SELECT course_id,id,ordinal,title,study_text,preview,media_id,chapter_heading,lesson_kind FROM draft_lesson WHERE course_id=:id
            """).param("id",id).update();
        db.sql("DELETE FROM course_supplement WHERE course_id=:id AND phase='RELEASED'").param("id",id).update();
        db.sql("INSERT INTO course_supplement(course_id,phase,kind,body,visibility) SELECT course_id,'RELEASED',kind,body,visibility FROM course_supplement WHERE course_id=:id AND phase='DRAFT'").param("id",id).update();
        db.sql("UPDATE course SET draft_state='APPROVED',public_state='PUBLISHED',version=version+1 WHERE id=:id").param("id",id).update();
        db.sql("UPDATE course_import_context SET availability='READY',availability_reason=NULL WHERE course_id=:id").param("id",id).update();
    }
    @Transactional
    public void withdraw(String actor,UUID id,long version){
        accounts.require(actor,Role.ADMIN); Course c=load(id,true);
        check(c.version()==version&&c.publicState().equals("PUBLISHED"),HttpStatus.CONFLICT,"Course state changed");
        db.sql("UPDATE course SET public_state='WITHDRAWN',version=version+1 WHERE id=:id").param("id",id).update();
    }
    private static final String PUBLIC_QUERY="""
        SELECT c.id,c.owner_id,a.username,r.title,r.description,r.category_id,r.difficulty,r.duration_minutes,r.minor_price,r.revision,
        EXISTS(SELECT 1 FROM released_lesson l WHERE l.course_id=c.id AND l.preview) AS preview,r.cover_id IS NOT NULL AS has_cover,
        (i.course_id IS NULL OR (i.availability='READY'
          AND (i.purchase_available_from IS NULL OR i.purchase_available_from<=CURRENT_TIMESTAMP)
          AND (i.purchase_available_until IS NULL OR i.purchase_available_until>CURRENT_TIMESTAMP))) AS sale_open
        FROM course_release r JOIN course c ON r.course_id=c.id JOIN account a ON a.id=c.owner_id
        LEFT JOIN course_import_context i ON i.course_id=c.id
        WHERE c.public_state='PUBLISHED'
        """;
    private static PublicCourse mapPublic(java.sql.ResultSet r,int n)throws java.sql.SQLException{
        return new PublicCourse(r.getObject(1,UUID.class),r.getObject(2,UUID.class),r.getString(3),r.getString(4),r.getString(5),
            r.getObject(6,UUID.class),r.getString(7),r.getInt(8),r.getLong(9),r.getLong(10),r.getBoolean(11),r.getBoolean(12),r.getBoolean(13));
    }
    public List<PublicCourse> search(String q,UUID category,CourseInput.Difficulty difficulty,Integer maxMinutes,Boolean preview,int page,int size){
        check(page>=0&&page<=10000&&size>=1&&size<=100&&q!=null&&q.length()<=160&&(maxMinutes==null||maxMinutes>0),
            HttpStatus.BAD_REQUEST,"Invalid search");
        var stmt=db.sql(PUBLIC_QUERY+"""
            AND (:q='' OR strpos(lower(r.title||' '||r.description),lower(:q))>0)
            AND (CAST(:cat AS uuid) IS NULL OR r.category_id IN (
              WITH RECURSIVE subtree(id) AS (SELECT id FROM category WHERE id=:cat UNION SELECT t.id FROM category t JOIN subtree s ON t.parent_id=s.id)
              SELECT id FROM subtree))
            AND (CAST(:difficulty AS varchar) IS NULL OR r.difficulty=:difficulty)
            AND (CAST(:minutes AS integer) IS NULL OR (r.duration_minutes>0 AND r.duration_minutes<=:minutes))
            AND (CAST(:preview AS boolean) IS NULL OR :preview=EXISTS(SELECT 1 FROM released_lesson l WHERE l.course_id=c.id AND l.preview))
            ORDER BY r.released_at DESC,c.id LIMIT :size OFFSET :offset
            """).param("q",q.strip()).param("cat",category).param("difficulty",difficulty==null?null:difficulty.name())
            .param("minutes",maxMinutes).param("preview",preview).param("size",size).param("offset",page*size);
        return stmt.query(CatalogService::mapPublic).list();
    }
    public PublicCourse detail(UUID id){
        return db.sql(PUBLIC_QUERY+" AND c.id=:id").param("id",id).query(CatalogService::mapPublic).optional()
            .orElseThrow(()->fail(HttpStatus.NOT_FOUND,"Course not found"));
    }
    public List<Outline> outline(UUID course){
        detail(course);
        return db.sql("""
            SELECT l.lesson_id,l.ordinal,l.title,l.preview,l.chapter_heading,l.lesson_kind FROM released_lesson l JOIN course c ON c.id=l.course_id
            WHERE c.id=:c AND c.public_state='PUBLISHED' ORDER BY l.ordinal
            """).param("c",course).query((r,n)->new Outline(r.getObject(1,UUID.class),r.getInt(2),r.getString(3),r.getBoolean(4),r.getString(5),r.getString(6))).list();
    }
    public Lesson preview(UUID course,UUID lesson){
        return db.sql("""
            SELECT l.lesson_id,l.ordinal,l.title,l.study_text,l.preview,l.chapter_heading,l.lesson_kind FROM released_lesson l JOIN course c ON c.id=l.course_id
            WHERE c.id=:c AND l.lesson_id=:l AND c.public_state='PUBLISHED' AND l.preview
            """).param("c",course).param("l",lesson).query((r,n)->new Lesson(r.getObject(1,UUID.class),r.getInt(2),r.getString(3),r.getString(4),r.getBoolean(5),r.getString(6),r.getString(7)))
            .optional().orElseThrow(()->fail(HttpStatus.NOT_FOUND,"Preview unavailable"));
    }
    public List<Supplement> publicSupplements(UUID course){
        detail(course);
        return db.sql("SELECT kind,body FROM course_supplement WHERE course_id=:c AND phase='RELEASED' AND visibility='PUBLIC' ORDER BY kind")
            .param("c",course).query((r,n)->new Supplement(r.getString(1),r.getString(2))).list();
    }
    public List<Supplement> learningSupplements(String actor,UUID course){
        UUID learner=accounts.require(actor,Role.STUDENT).id();
        check(db.sql("""
            SELECT EXISTS(SELECT 1 FROM entitlement e JOIN course c ON c.id=e.course_id
              WHERE e.learner_id=:u AND e.course_id=:c AND e.revoked_at IS NULL
                AND (e.expires_at IS NULL OR e.expires_at>CURRENT_TIMESTAMP) AND (e.source_kind<>'ORDER' OR EXISTS(SELECT 1 FROM learning_order o
                    WHERE o.id=e.source_id AND o.learner_id=e.learner_id AND o.course_id=e.course_id AND o.state='PAID')) AND c.public_state='PUBLISHED')
            """).param("u",learner).param("c",course).query(Boolean.class).single(),HttpStatus.FORBIDDEN,"Current learning entitlement required");
        return db.sql("SELECT kind,body FROM course_supplement WHERE course_id=:c AND phase='RELEASED' ORDER BY kind")
            .param("c",course).query((r,n)->new Supplement(r.getString(1),r.getString(2))).list();
    }
    public List<Supplement> draftSupplements(String actor,UUID course){
        owned(actor,course,false);
        return db.sql("SELECT kind,body FROM course_supplement WHERE course_id=:c AND phase='DRAFT' ORDER BY kind")
            .param("c",course).query((r,n)->new Supplement(r.getString(1),r.getString(2))).list();
    }
    public ImportContext importContext(String actor,UUID course){
        owned(actor,course,false);
        return db.sql("SELECT source_state,availability,owner_missing,description_missing,validity_days,availability_reason,purchase_available_from,purchase_available_until FROM course_import_context WHERE course_id=:c")
            .param("c",course).query((r,n)->new ImportContext(r.getString(1),r.getString(2),r.getBoolean(3),r.getBoolean(4),r.getObject(5,Integer.class),r.getString(6),r.getObject(7,java.time.OffsetDateTime.class),r.getObject(8,java.time.OffsetDateTime.class))).optional().orElse(null);
    }
    public List<Course> drafts(String actor){
        var a=accounts.require(actor,Role.TEACHER,Role.ADMIN);
        List<UUID> ids=db.sql("SELECT id FROM course WHERE :admin OR owner_id=:u ORDER BY id LIMIT 300")
            .param("admin",a.role()==Role.ADMIN).param("u",a.id()).query(UUID.class).list();
        return ids.stream().map(id->owned(actor,id,false)).toList();
    }
    @Transactional
    public void editLesson(String actor,UUID course,UUID lesson,long version,String title,String text,boolean preview){
        Course c=owned(actor,course,true);editable(c,version);
        check(title!=null&&!title.isBlank()&&title.length()<=160&&text!=null&&text.length()<=100000,HttpStatus.BAD_REQUEST,"Invalid lesson");
        check(db.sql("UPDATE draft_lesson SET title=:t,study_text=:s,preview=:p WHERE id=:id AND course_id=:c")
            .param("t",title.strip()).param("s",text.strip()).param("p",preview).param("id",lesson).param("c",course).update()==1,HttpStatus.NOT_FOUND,"Lesson not found");
        db.sql("UPDATE course SET version=version+1,draft_state='EDITING' WHERE id=:id").param("id",course).update();
    }
    @Transactional
    public void assignInstructor(String actor,UUID id,long version,String username){
        accounts.require(actor,Role.ADMIN);Course c=load(id,true);editable(c,version);
        check(c.publicState().equals("DRAFT"),HttpStatus.CONFLICT,"Instructor assignment requires an unpublished course");
        UUID teacher=accounts.require(username,Role.TEACHER).id();
        db.sql("UPDATE course SET owner_id=:t,version=version+1,draft_state='EDITING' WHERE id=:id").param("id",id).param("t",teacher).update();
        db.sql("""
            UPDATE course_import_context SET owner_missing=FALSE,availability=CASE
              WHEN availability='MISSING_BOTH' THEN 'MISSING_CONTENT' WHEN availability='MISSING_OWNER' THEN 'DRAFT' ELSE availability END,
                availability_reason=CASE WHEN availability_reason='NO_INSTRUCTOR_OR_CURRICULUM' THEN 'NO_CURRICULUM' WHEN availability_reason='NO_ACTIVE_INSTRUCTOR' THEN 'ORIGINAL_DRAFT' ELSE availability_reason END
              WHERE course_id=:id
            """).param("id",id).update();
    }
}
