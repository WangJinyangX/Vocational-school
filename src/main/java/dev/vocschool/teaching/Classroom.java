package dev.vocschool.teaching;
import dev.vocschool.identity.Accounts;
import dev.vocschool.identity.Accounts.Role;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;
import java.util.*;
import java.time.OffsetDateTime;

@Service
public class Classroom {
    public record Cohort(UUID id,UUID course,UUID teacher,String title){}
    public record Member(UUID id,UUID cohort,UUID course,UUID learner,OffsetDateTime joined,OffsetDateTime left){}
    public record Task(UUID id,UUID cohort,String title,String instructions,OffsetDateTime due,String state,boolean allowRevision,String kind){}
    public record Submission(UUID id,UUID task,UUID learner,String body,long revision,String state,Integer score,String feedback){}
    public record QuestionInput(String prompt,String a,String b,String c,String d,String correct){}
    public record Question(UUID id,int ordinal,String prompt,String a,String b,String c,String d){}
    public record Answer(UUID question,String chosen){}
    private final JdbcClient db;
    private final Accounts accounts;
    private final dev.vocschool.operations.Operations operations;
    public Classroom(JdbcClient db,Accounts accounts,dev.vocschool.operations.Operations operations){this.db=db;this.accounts=accounts;this.operations=operations;}
    private static ResponseStatusException fail(HttpStatus status,String msg){return new ResponseStatusException(status,msg);}
    private static void check(boolean ok,HttpStatus status,String msg){if(!ok)throw fail(status,msg);}
    private static boolean text(String s,int max){return s!=null&&!s.isBlank()&&s.length()<=max;}
    private static Cohort cohortRow(java.sql.ResultSet r,int n)throws java.sql.SQLException{
        return new Cohort(r.getObject(1,UUID.class),r.getObject(2,UUID.class),r.getObject(3,UUID.class),r.getString(4));
    }
    private static Member memberRow(java.sql.ResultSet r,int n)throws java.sql.SQLException{
        return new Member(r.getObject(1,UUID.class),r.getObject(2,UUID.class),r.getObject(3,UUID.class),r.getObject(4,UUID.class),
            r.getObject(5,OffsetDateTime.class),r.getObject(6,OffsetDateTime.class));
    }
    private static Task taskRow(java.sql.ResultSet r,int n)throws java.sql.SQLException{
        return new Task(r.getObject(1,UUID.class),r.getObject(2,UUID.class),r.getString(3),r.getString(4),r.getObject(5,OffsetDateTime.class),
            r.getString(6),r.getBoolean(7),r.getString(8));
    }
    private static Submission subRow(java.sql.ResultSet r,int n)throws java.sql.SQLException{
        return new Submission(r.getObject(1,UUID.class),r.getObject(2,UUID.class),r.getObject(3,UUID.class),
            r.getString(4),r.getLong(5),r.getString(6),r.getObject(7,Integer.class),r.getString(8));
    }
    private static final String COHORT="SELECT id,course_id,teacher_id,title FROM cohort ";
    private static final String MEMBER="SELECT id,cohort_id,course_id,learner_id,joined_at,left_at FROM membership ";
    private static final String TASK="SELECT id,cohort_id,title,instructions,due_at,state,allow_revision,kind FROM teaching_task ";
    private static final String SUB="SELECT id,task_id,learner_id,body,revision,state,score,feedback FROM task_submission ";
    private Cohort cohort(UUID id){
        return db.sql(COHORT+"WHERE id=:id").param("id",id).query(Classroom::cohortRow).optional()
            .orElseThrow(()->fail(HttpStatus.NOT_FOUND,"Class not found"));
    }
    private Cohort responsible(String actor,UUID id){
        var a=accounts.require(actor,Role.TEACHER,Role.ADMIN); Cohort cl=cohort(id);
        check(a.role()==Role.ADMIN||a.id().equals(cl.teacher()),HttpStatus.FORBIDDEN,"Class not assigned");
        return cl;
    }
    private Member current(UUID learner,UUID cohort){
        return db.sql(MEMBER+"WHERE learner_id=:u AND cohort_id=:c AND left_at IS NULL").param("u",learner).param("c",cohort)
            .query(Classroom::memberRow).optional().orElseThrow(()->fail(HttpStatus.FORBIDDEN,"No active membership"));
    }
    @Transactional
    public UUID createClass(String actor,UUID course,String teacher,String title){
        accounts.require(actor,Role.ADMIN);
        UUID t=accounts.require(teacher,Role.TEACHER).id();
        check(text(title,160),HttpStatus.BAD_REQUEST,"Invalid class title");
        check(db.sql("SELECT EXISTS(SELECT 1 FROM course WHERE id=:c AND public_state='PUBLISHED' AND owner_id=:t)")
            .param("c",course).param("t",t).query(Boolean.class).single(),HttpStatus.BAD_REQUEST,"Published course must be assigned to teacher");
        UUID id=UUID.randomUUID();
        db.sql("INSERT INTO cohort(id,course_id,teacher_id,title) VALUES(:id,:c,:t,:title)")
            .param("id",id).param("c",course).param("t",t).param("title",title.strip()).update();
        return id;
    }
    @Transactional
    public Member place(String actor,UUID cohortId,String username){
        accounts.require(actor,Role.ADMIN); Cohort cl=cohort(cohortId);UUID learner=accounts.require(username,Role.STUDENT).id();
        db.sql("SELECT id FROM account WHERE id=:u FOR UPDATE").param("u",learner).query(UUID.class).single();
        var old=db.sql(MEMBER+"WHERE learner_id=:u AND course_id=:c AND left_at IS NULL")
            .param("u",learner).param("c",cl.course()).query(Classroom::memberRow).optional();
        if(old.isPresent()){
            if(old.get().cohort().equals(cohortId))return old.get();
            db.sql("UPDATE membership SET left_at=CURRENT_TIMESTAMP WHERE id=:id").param("id",old.get().id()).update();
            db.sql("UPDATE entitlement SET revoked_at=CURRENT_TIMESTAMP WHERE source_kind='CLASS' AND source_id=:id AND revoked_at IS NULL")
                .param("id",old.get().id()).update();
        }
        UUID id=UUID.randomUUID();
        db.sql("INSERT INTO membership(id,cohort_id,course_id,learner_id) VALUES(:id,:c,:course,:u)")
            .param("id",id).param("c",cohortId).param("course",cl.course()).param("u",learner).update();
        db.sql("INSERT INTO entitlement(id,learner_id,course_id,source_kind,source_id) VALUES(:id,:u,:c,'CLASS',:m)")
            .param("id",UUID.randomUUID()).param("u",learner).param("c",cl.course()).param("m",id).update();
        return current(learner,cohortId);
    }
    public List<Cohort> classes(String actor){
        var a=accounts.require(actor,Role.ADMIN,Role.TEACHER,Role.STUDENT);
        return switch(a.role()){
            case ADMIN-> db.sql(COHORT+"ORDER BY title,id").query(Classroom::cohortRow).list();
            case TEACHER->db.sql(COHORT+"WHERE teacher_id=:u ORDER BY title,id").param("u",a.id()).query(Classroom::cohortRow).list();
            case STUDENT->db.sql(COHORT+"WHERE id IN (SELECT cohort_id FROM membership WHERE learner_id=:u AND left_at IS NULL) ORDER BY title,id")
                .param("u",a.id()).query(Classroom::cohortRow).list();
        };
    }
    public List<Member> members(String actor,UUID id){
        responsible(actor,id);
        return db.sql(MEMBER+"WHERE cohort_id=:id ORDER BY joined_at,id").param("id",id).query(Classroom::memberRow).list();
    }
    @Transactional
    public UUID createTask(String actor,UUID cohort,String title,String instructions,OffsetDateTime due,boolean revision,List<QuestionInput> questions){
        responsible(actor,cohort);
        check(text(title,160)&&text(instructions,20000)&&due!=null&&due.isAfter(OffsetDateTime.now()),HttpStatus.BAD_REQUEST,"Invalid task");
        check(questions==null||questions.size()<=100,HttpStatus.BAD_REQUEST,"Too many questions");
        boolean exam=questions!=null&&!questions.isEmpty();
        UUID id=UUID.randomUUID();
        db.sql("""
            INSERT INTO teaching_task(id,cohort_id,title,instructions,due_at,state,allow_revision,kind)
            VALUES(:id,:c,:t,:i,:d,'OPEN',:r,:k)
            """).param("id",id).param("c",cohort).param("t",title).param("i",instructions).param("d",due)
            .param("r",!exam&&revision).param("k",exam?"EXAM":"ASSIGNMENT").update();
        if(exam){int ordinal=0;for(var q:questions){
            check(q!=null&&text(q.prompt(),5000)&&text(q.a(),1000)&&text(q.b(),1000)&&text(q.c(),1000)&&text(q.d(),1000)
              &&q.correct()!=null&&q.correct().matches("[ABCD]"),HttpStatus.BAD_REQUEST,"Invalid question");
            db.sql("""
              INSERT INTO exam_question(id,task_id,ordinal,prompt,option_a,option_b,option_c,option_d,correct_option)
              VALUES(:id,:task,:o,:p,:a,:b,:c,:d,:correct)
              """).param("id",UUID.randomUUID()).param("task",id).param("o",++ordinal).param("p",q.prompt()).param("a",q.a())
              .param("b",q.b()).param("c",q.c()).param("d",q.d()).param("correct",q.correct()).update();
        }}
        return id;
    }
    private Task task(UUID id,boolean lock){
        return db.sql(TASK+"WHERE id=:id"+(lock?" FOR UPDATE":"")).param("id",id).query(Classroom::taskRow).optional()
            .orElseThrow(()->fail(HttpStatus.NOT_FOUND,"Task not found"));
    }
    public List<Task> tasks(String actor,UUID cohort){
        var a=accounts.require(actor,Role.ADMIN,Role.TEACHER,Role.STUDENT);
        if(a.role()==Role.STUDENT)current(a.id(),cohort);else responsible(actor,cohort);
        return db.sql(TASK+"WHERE cohort_id=:c"+(a.role()==Role.STUDENT?" AND state='OPEN'":"")+" ORDER BY due_at,id")
            .param("c",cohort).query(Classroom::taskRow).list();
    }
    public List<Question> questions(String actor,UUID id){
        Task t=task(id,false);var a=accounts.require(actor,Role.STUDENT,Role.TEACHER,Role.ADMIN);
        if(a.role()==Role.STUDENT){current(a.id(),t.cohort());check(t.state().equals("OPEN"),HttpStatus.FORBIDDEN,"Task withdrawn");}
        else responsible(actor,t.cohort());
        return db.sql("SELECT id,ordinal,prompt,option_a,option_b,option_c,option_d FROM exam_question WHERE task_id=:id ORDER BY ordinal")
            .param("id",id).query((r,n)->new Question(r.getObject(1,UUID.class),r.getInt(2),r.getString(3),r.getString(4),r.getString(5),r.getString(6),r.getString(7))).list();
    }
    @Transactional
    public Submission save(String actor,UUID taskId,String body,long version,boolean submit,List<Answer> answers){
        UUID learner=accounts.require(actor,Role.STUDENT).id();
        db.sql("SELECT id FROM account WHERE id=:u FOR UPDATE").param("u",learner).query(UUID.class).single();
        Task t=task(taskId,true); Member m=current(learner,t.cohort());
        check(t.state().equals("OPEN")&&t.due().isAfter(OffsetDateTime.now()),HttpStatus.CONFLICT,"Task closed");
        boolean exam=t.kind().equals("EXAM");
        check(body!=null&&body.length()<=40000,HttpStatus.BAD_REQUEST,"Invalid submission");
        if(!exam)check(!submit||!body.isBlank(),HttpStatus.BAD_REQUEST,"Assignment response required");
        var prior=db.sql(SUB+"WHERE task_id=:t AND learner_id=:u FOR UPDATE").param("t",taskId).param("u",learner).query(Classroom::subRow).optional();
        UUID id;long next;
        if(prior.isEmpty()){
            check(version==-1,HttpStatus.CONFLICT,"Submission does not exist");
            id=UUID.randomUUID();next=0;
            db.sql("""
              INSERT INTO task_submission(id,task_id,membership_id,learner_id,body,state) VALUES(:id,:t,:m,:u,:b,:s)
              """).param("id",id).param("t",taskId).param("m",m.id()).param("u",learner).param("b",body)
                .param("s",submit?"SUBMITTED":"DRAFT").update();
        }else{
            var old=prior.get();
            if(!exam&&submit&&old.state().equals("SUBMITTED")&&old.body().equals(body)&&version+1==old.revision())return old;
            check(old.revision()==version&&(old.state().equals("DRAFT")||(t.allowRevision()&&old.state().equals("SUBMITTED"))),
                HttpStatus.CONFLICT,"Submission revision or state changed");
            id=old.id();next=version+1;
            db.sql("UPDATE task_submission SET body=:b,state=:s,revision=:r,updated_at=CURRENT_TIMESTAMP WHERE id=:id")
                .param("b",body).param("s",submit?"SUBMITTED":"DRAFT").param("r",next).param("id",id).update();
        }
        if(exam){
            check(answers!=null&&answers.size()<=100,HttpStatus.BAD_REQUEST,"Invalid answers");
            var all=db.sql("SELECT id FROM exam_question WHERE task_id=:t").param("t",taskId).query(UUID.class).list();
            Set<UUID> seen=new HashSet<>();
            for(var a:answers){
                check(a!=null&&all.contains(a.question())&&seen.add(a.question())&&a.chosen()!=null&&a.chosen().matches("[ABCD]"),
                    HttpStatus.BAD_REQUEST,"Invalid answer");
            }
            check(!submit||seen.size()==all.size(),HttpStatus.BAD_REQUEST,"Answer all questions");
            db.sql("DELETE FROM exam_answer WHERE submission_id=:id").param("id",id).update();
            for(var a:answers)db.sql("INSERT INTO exam_answer(submission_id,question_id,chosen) VALUES(:id,:q,:a)")
                .param("id",id).param("q",a.question()).param("a",a.chosen()).update();
            if(submit){
                long correct=db.sql("""
                    SELECT count(*) FROM exam_answer a JOIN exam_question q ON q.id=a.question_id
                    WHERE a.submission_id=:id AND a.chosen=q.correct_option
                    """).param("id",id).query(Long.class).single();
                db.sql("UPDATE task_submission SET state='GRADED',score=:score WHERE id=:id")
                    .param("id",id).param("score",(int)(100*correct/all.size())).update();
            }
        }
        return own(actor,taskId);
    }
    public Submission own(String actor,UUID taskId){
        UUID u=accounts.require(actor,Role.STUDENT).id();
        var sub=db.sql(SUB+"WHERE task_id=:t AND learner_id=:u").param("t",taskId).param("u",u).query(Classroom::subRow).optional()
            .orElseThrow(()->fail(HttpStatus.NOT_FOUND,"No submission"));
        return sub.state().equals("RELEASED")?sub:new Submission(sub.id(),sub.task(),sub.learner(),sub.body(),sub.revision(),
            sub.state().equals("GRADED")?"SUBMITTED":sub.state(),null,null);
    }
    @Transactional
    public void grade(String actor,UUID taskId,UUID submission,int score,String feedback,boolean release){
        Task t=task(taskId,true);responsible(actor,t.cohort());
        var sub=db.sql(SUB+"WHERE id=:id AND task_id=:t FOR UPDATE").param("id",submission).param("t",taskId).query(Classroom::subRow).optional()
            .orElseThrow(()->fail(HttpStatus.NOT_FOUND,"Submission not found"));
        check(sub.state().equals("SUBMITTED")||sub.state().equals("GRADED"),HttpStatus.CONFLICT,"Submission cannot be graded");
        check(score>=0&&score<=100&&feedback!=null&&feedback.length()<=20000,HttpStatus.BAD_REQUEST,"Invalid feedback");
        int actual=t.kind().equals("EXAM")?Objects.requireNonNull(sub.score()):score;
        db.sql("UPDATE task_submission SET state=:s,score=:score,feedback=:f,revision=revision+1 WHERE id=:id")
            .param("id",submission).param("s",release?"RELEASED":"GRADED").param("score",actual).param("f",feedback).update();
        if(release)operations.enqueue(sub.learner(),"RESULT",submission,"A teaching result has been released");
    }
    public List<Submission> submissions(String actor,UUID taskId){
        Task t=task(taskId,false);responsible(actor,t.cohort());
        return db.sql(SUB+"WHERE task_id=:t AND state<>'DRAFT' ORDER BY id").param("t",taskId).query(Classroom::subRow).list();
    }
    public List<Answer> answers(String actor,UUID taskId){
        Submission submission=own(actor,taskId);
        return db.sql("SELECT question_id,chosen FROM exam_answer WHERE submission_id=:id ORDER BY question_id")
            .param("id",submission.id()).query((r,n)->new Answer(r.getObject(1,UUID.class),r.getString(2))).list();
    }
    @Transactional
    public void withdrawTask(String actor,UUID id){
        Task t=task(id,true);responsible(actor,t.cohort());
        db.sql("UPDATE teaching_task SET state='WITHDRAWN' WHERE id=:id").param("id",id).update();
    }
    @Transactional
    public void extendTask(String actor,UUID id,OffsetDateTime until){
        Task t=task(id,true);responsible(actor,t.cohort());
        check(until!=null&&until.isAfter(OffsetDateTime.now())&&until.isAfter(t.due())&&t.state().equals("OPEN"),HttpStatus.BAD_REQUEST,"New deadline must extend open task");
        db.sql("UPDATE teaching_task SET due_at=:d WHERE id=:id").param("d",until).param("id",id).update();
    }
    public record ExamReview(UUID question,String prompt,String chosen,String correct,boolean correctAnswer){}
    public List<ExamReview> examReview(String actor,UUID id){
        Submission s=own(actor,id);
        check(s.state().equals("RELEASED"),HttpStatus.FORBIDDEN,"Results have not been released");
        return db.sql("""
            SELECT q.id,q.prompt,a.chosen,q.correct_option,a.chosen=q.correct_option
            FROM exam_answer a JOIN exam_question q ON a.question_id=q.id
            WHERE a.submission_id=:s ORDER BY q.ordinal
            """).param("s",s.id()).query((r,n)->new ExamReview(r.getObject(1,UUID.class),r.getString(2),r.getString(3),r.getString(4),r.getBoolean(5))).list();
    }
    public record History(UUID task,String taskTitle,String classTitle,String kind,int score,String feedback){}
    public List<History> history(String actor){
        UUID learner=accounts.require(actor,Role.STUDENT).id();
        return db.sql("""
            SELECT s.task_id,t.title,c.title,t.kind,s.score,s.feedback
            FROM task_submission s JOIN teaching_task t ON t.id=s.task_id JOIN cohort c ON c.id=t.cohort_id
            WHERE s.learner_id=:u AND s.state='RELEASED' ORDER BY s.updated_at DESC,s.id LIMIT 200
            """).param("u",learner).query((r,n)->new History(r.getObject(1,UUID.class),r.getString(2),r.getString(3),r.getString(4),r.getInt(5),r.getString(6))).list();
    }
}
