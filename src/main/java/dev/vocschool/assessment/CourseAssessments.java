package dev.vocschool.assessment;

import dev.vocschool.identity.Accounts;
import dev.vocschool.identity.Accounts.Account;
import dev.vocschool.identity.Accounts.Role;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.jdbc.support.SqlArrayValue;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.OffsetDateTime;
import java.util.*;

@Service
public class CourseAssessments {
    public record Paper(UUID id,UUID course,UUID lesson,String title,int total,int passPercent,String state,int revision){}
    public record Attempt(UUID id,UUID assessment,UUID learner,String state,long revision,Integer score,Boolean passed,String blocked,OffsetDateTime createdAt){}
    public record Question(UUID id,int ordinal,String prompt,String kind,int maxScore,List<String> options){}
    public record Response(UUID question,String draft,String submitted,List<Integer> selected,Integer score,String feedback){}
    public record View(Paper paper,Attempt attempt,List<Question> questions,List<Response> responses,boolean canContinue){}
    public record NewQuestion(String prompt,String kind,int maxScore,List<String> options,List<Integer> correct){}
    public record NewPaper(UUID lesson,String title,int passPercent,List<NewQuestion> questions){}
    public record Answer(UUID question,String text,List<Integer> selected){}
    public record Grade(UUID question,int score,String feedback){}
    private final JdbcClient db; private final Accounts accounts;
    public CourseAssessments(JdbcClient db,Accounts accounts){this.db=db;this.accounts=accounts;}
    static ResponseStatusException fail(HttpStatus s,String detail){return new ResponseStatusException(s,detail);}
    static void check(boolean ok,HttpStatus s,String m){if(!ok)throw fail(s,m);}
    static boolean text(String v,int max){return v!=null&&!v.isBlank()&&v.length()<=max;}
    boolean entitled(UUID learner,UUID course){
        return db.sql("""
          SELECT EXISTS(SELECT 1 FROM entitlement e JOIN course c ON c.id=e.course_id
            WHERE e.learner_id=:u AND e.course_id=:c AND e.revoked_at IS NULL AND
              (e.expires_at IS NULL OR e.expires_at>CURRENT_TIMESTAMP) AND (e.source_kind<>'ORDER' OR EXISTS(SELECT 1 FROM learning_order o
                    WHERE o.id=e.source_id AND o.learner_id=e.learner_id AND o.course_id=e.course_id AND o.state='PAID')) AND c.public_state='PUBLISHED')
          """).param("u",learner).param("c",course).query(Boolean.class).single();
    }
    void teacher(Account actor,UUID course){
        check(actor.role()==Role.ADMIN||actor.role()==Role.TEACHER,HttpStatus.FORBIDDEN,"Teaching role required");
        check(db.sql("SELECT EXISTS(SELECT 1 FROM course WHERE id=:c AND (:admin OR owner_id=:u))")
            .param("c",course).param("u",actor.id()).param("admin",actor.role()==Role.ADMIN).query(Boolean.class).single(),
            HttpStatus.FORBIDDEN,"Course not assigned to actor");
    }
    private static Paper paper(ResultSet r,int n)throws SQLException{return new Paper(r.getObject(1,UUID.class),r.getObject(2,UUID.class),
        r.getObject(3,UUID.class),r.getString(4),r.getInt(5),r.getInt(6),r.getString(7),r.getInt(8));}
    private static Attempt attempt(ResultSet r,int n)throws SQLException{return new Attempt(r.getObject(1,UUID.class),r.getObject(2,UUID.class),
        r.getObject(3,UUID.class),r.getString(4),r.getLong(5),r.getObject(6,Integer.class),r.getObject(7,Boolean.class),r.getString(8),r.getObject(9,OffsetDateTime.class));}
    private static final String PAPERS="SELECT id,course_id,lesson_id,title,total_score,pass_percent,state,revision FROM course_assessment";
    private static final String ATTEMPTS="SELECT id,assessment_id,learner_id,state,revision,score,passed,continuation_block,created_at FROM course_assessment_attempt";
    private Paper paper(UUID id){return db.sql(PAPERS+" WHERE id=:id").param("id",id).query(CourseAssessments::paper).optional()
        .orElseThrow(()->fail(HttpStatus.NOT_FOUND,"Assessment not found"));}
    private Attempt attempt(UUID id,boolean lock){return db.sql(ATTEMPTS+" WHERE id=:id"+(lock?" FOR UPDATE":""))
        .param("id",id).query(CourseAssessments::attempt).optional().orElseThrow(()->fail(HttpStatus.NOT_FOUND,"Attempt not found"));}
    private static <T> List<T> array(ResultSet r,int index,Class<T> type)throws SQLException{
        var a=r.getArray(index);if(a==null)return List.of();
        try{return Arrays.stream((Object[])a.getArray()).map(type::cast).toList();}finally{a.free();}
    }
    private List<Question> questions(UUID paper){return db.sql("""
        SELECT id,ordinal,prompt,kind,max_score,options FROM course_assessment_question WHERE assessment_id=:p ORDER BY ordinal
        """).param("p",paper).query((r,n)->new Question(r.getObject(1,UUID.class),r.getInt(2),r.getString(3),r.getString(4),r.getInt(5),array(r,6,String.class))).list();}
    private List<Response> responses(UUID attempt){return db.sql("""
        SELECT question_id,draft_text,submitted_text,selected_indices,score,feedback FROM course_assessment_response WHERE attempt_id=:a ORDER BY question_id
        """).param("a",attempt).query((r,n)->new Response(r.getObject(1,UUID.class),r.getString(2),r.getString(3),array(r,4,Integer.class),
            r.getObject(5,Integer.class),r.getString(6))).list();}
    public List<Paper> list(String principal,UUID course){
        Account a=accounts.require(principal,Role.STUDENT,Role.TEACHER,Role.ADMIN);
        if(a.role()==Role.STUDENT){
            check(entitled(a.id(),course),HttpStatus.FORBIDDEN,"Current learning entitlement required");
            return db.sql(PAPERS+" WHERE course_id=:c AND state='AVAILABLE' ORDER BY revision DESC,id").param("c",course).query(CourseAssessments::paper).list();
        }
        teacher(a,course);return db.sql(PAPERS+" WHERE course_id=:c ORDER BY revision DESC,id").param("c",course).query(CourseAssessments::paper).list();
    }
    public List<Attempt> mine(String principal){UUID learner=accounts.require(principal,Role.STUDENT).id();
        return db.sql(ATTEMPTS+" WHERE learner_id=:u ORDER BY created_at DESC,id LIMIT 1000").param("u",learner).query(CourseAssessments::attempt).list();}
    public record ArchiveQuestion(UUID id,UUID lesson,String prompt,String sourceKind,List<String> options,String answer,String analysis,Integer maxScore){}
    public record HistoricalGrader(UUID id,String username){}
    public List<ArchiveQuestion> archivedQuestions(String principal,UUID course){
        Account a=accounts.require(principal,Role.TEACHER,Role.ADMIN);teacher(a,course);
        return db.sql("""
          SELECT id,lesson_id,prompt,source_kind,options,original_answer,original_analysis,max_score
          FROM course_question_archive WHERE course_id=:c ORDER BY id LIMIT 1000
          """).param("c",course).query((r,n)->new ArchiveQuestion(r.getObject(1,UUID.class),r.getObject(2,UUID.class),r.getString(3),r.getString(4),
             array(r,5,String.class),r.getString(6),r.getString(7),r.getObject(8,Integer.class))).list();
    }
    public List<HistoricalGrader> historicalGraders(String principal,UUID paperId){
        Account a=accounts.require(principal,Role.TEACHER,Role.ADMIN);teacher(a,paper(paperId).course());
        return db.sql("""
           SELECT a.id,a.username FROM course_assessment_grader_history g JOIN account a ON a.id=g.grader_id
           WHERE g.assessment_id=:p ORDER BY a.id
           """).param("p",paperId).query((r,n)->new HistoricalGrader(r.getObject(1,UUID.class),r.getString(2))).list();
    }
    public List<Attempt> teachingAttempts(String principal,UUID paperId){
        Account a=accounts.require(principal,Role.TEACHER,Role.ADMIN);teacher(a,paper(paperId).course());
        return db.sql(ATTEMPTS+" WHERE assessment_id=:p ORDER BY created_at DESC,id LIMIT 1000").param("p",paperId).query(CourseAssessments::attempt).list();
    }
    public View view(String principal,UUID id){
        Account a=accounts.require(principal,Role.STUDENT,Role.TEACHER,Role.ADMIN);Attempt t=attempt(id,false);Paper p=paper(t.assessment());
        if(a.role()==Role.STUDENT)check(a.id().equals(t.learner()),HttpStatus.FORBIDDEN,"Attempt belongs to another learner");else teacher(a,p.course());
        List<Question> q=questions(p.id());
        boolean can=a.role()==Role.STUDENT&&t.state().equals("IN_PROGRESS")&&t.blocked()==null&&p.state().equals("AVAILABLE")
            &&entitled(a.id(),p.course())&&q.stream().noneMatch(x->x.kind().equals("UNSUPPORTED"));
        return new View(p,t,q,a.role()!=Role.STUDENT&&t.state().equals("IN_PROGRESS")?List.of():responses(id),can);
    }
    @Transactional
    public UUID create(String principal,UUID course,NewPaper input){
        Account a=accounts.require(principal,Role.TEACHER,Role.ADMIN);teacher(a,course);
        check(input!=null&&text(input.title(),240)&&input.passPercent()>=0&&input.passPercent()<=100&&input.questions()!=null&&
            !input.questions().isEmpty()&&input.questions().size()<=100,HttpStatus.BAD_REQUEST,"Invalid assessment");
        db.sql("SELECT id FROM course WHERE id=:c FOR UPDATE").param("c",course).query(UUID.class).single();
        check(input.lesson()==null||db.sql("SELECT EXISTS(SELECT 1 FROM released_lesson WHERE course_id=:c AND lesson_id=:l)")
            .param("c",course).param("l",input.lesson()).query(Boolean.class).single(),HttpStatus.BAD_REQUEST,"Lesson not in course release");
        int total=0;for(var q:input.questions()){
            check(q!=null&&text(q.prompt(),20000)&&q.maxScore()>0&&q.maxScore()<=10000&&q.kind()!=null&&Set.of("SINGLE_CHOICE","MULTI_CHOICE","TEXT").contains(q.kind()),
                HttpStatus.BAD_REQUEST,"Invalid question");
            var opts=q.options()==null?List.<String>of():q.options();var key=q.correct()==null?List.<Integer>of():q.correct();
            if(q.kind().equals("TEXT"))check(opts.isEmpty()&&key.isEmpty(),HttpStatus.BAD_REQUEST,"Text questions cannot have an objective key");
            else check(opts.size()>=2&&opts.size()<=20&&opts.stream().allMatch(s->text(s,2000))&&!key.isEmpty()&&
                new HashSet<>(key).size()==key.size()&&key.stream().allMatch(i->i!=null&&i>=0&&i<opts.size())&&
                (!q.kind().equals("SINGLE_CHOICE")||key.size()==1),HttpStatus.BAD_REQUEST,"Invalid choice question");
            total=Math.addExact(total,q.maxScore());
        }
        UUID id=UUID.randomUUID();int rev=db.sql("SELECT coalesce(max(revision),0)+1 FROM course_assessment WHERE course_id=:c AND lesson_id IS NOT DISTINCT FROM CAST(:l AS uuid)")
            .param("c",course).param("l",input.lesson()).query(Integer.class).single();
        db.sql("INSERT INTO course_assessment(id,course_id,lesson_id,revision,title,total_score,pass_percent,state) VALUES(:id,:c,:l,:r,:t,:s,:pass,'AVAILABLE')")
            .param("id",id).param("c",course).param("l",input.lesson()).param("r",rev).param("t",input.title()).param("s",total).param("pass",input.passPercent()).update();
        int ord=0;for(var q:input.questions())db.sql("""
            INSERT INTO course_assessment_question(id,assessment_id,ordinal,prompt,kind,max_score,options,correct_indices)
            VALUES(:id,:p,:o,:t,:k,:m,:opts,:key)
            """).param("id",UUID.randomUUID()).param("p",id).param("o",++ord).param("t",q.prompt()).param("k",q.kind()).param("m",q.maxScore())
            .param("opts",new SqlArrayValue("text",(Object[])(q.options()==null?new String[0]:q.options().toArray(String[]::new))))
            .param("key",q.kind().equals("TEXT")?null:new SqlArrayValue("integer",(Object[])q.correct().toArray(Integer[]::new))).update();
        return id;
    }
    @Transactional
    public UUID start(String principal,UUID paperId){
        UUID learner=accounts.require(principal,Role.STUDENT).id();Paper p=paper(paperId);
        check(p.state().equals("AVAILABLE")&&entitled(learner,p.course()),HttpStatus.FORBIDDEN,"Current learning entitlement required");
        check(questions(p.id()).stream().noneMatch(q->q.kind().equals("UNSUPPORTED")),HttpStatus.CONFLICT,"Assessment requires teacher confirmation");
        db.sql("SELECT id FROM course_assessment WHERE id=:p FOR UPDATE").param("p",paperId).query(UUID.class).single();
        var existing=db.sql("SELECT id FROM course_assessment_attempt WHERE assessment_id=:p AND learner_id=:u AND state IN ('IN_PROGRESS','SUBMITTED')")
            .param("p",paperId).param("u",learner).query(UUID.class).optional();if(existing.isPresent())return existing.get();
        UUID id=UUID.randomUUID();db.sql("INSERT INTO course_assessment_attempt(id,assessment_id,learner_id,state) VALUES(:id,:p,:u,'IN_PROGRESS')")
            .param("id",id).param("p",paperId).param("u",learner).update();return id;
    }
    @Transactional
    public View save(String principal,UUID id,long revision,List<Answer> answers,boolean submit){
        UUID learner=accounts.require(principal,Role.STUDENT).id();Attempt t=attempt(id,true);Paper p=paper(t.assessment());
        check(learner.equals(t.learner()),HttpStatus.FORBIDDEN,"Attempt belongs to another learner");
        check(t.state().equals("IN_PROGRESS")&&t.revision()==revision&&t.blocked()==null&&p.state().equals("AVAILABLE"),HttpStatus.CONFLICT,"Attempt not editable");
        check(entitled(learner,p.course()),HttpStatus.FORBIDDEN,"Current learning entitlement required");
        List<Question> qs=questions(p.id());Map<UUID,Question> lookup=new HashMap<>();qs.forEach(q->lookup.put(q.id(),q));
        check(answers!=null&&answers.size()<=qs.size()&&qs.stream().noneMatch(q->q.kind().equals("UNSUPPORTED")),HttpStatus.BAD_REQUEST,"Invalid responses");
        Set<UUID> seen=new HashSet<>();
        for(var a:answers){
            check(a!=null&&seen.add(a.question())&&lookup.containsKey(a.question()),HttpStatus.BAD_REQUEST,"Unknown or duplicate response");
            Question q=lookup.get(a.question());List<Integer> indices=a.selected()==null?List.of():a.selected();
            if(q.kind().equals("TEXT"))check(a.text()!=null&&a.text().length()<=20000&&indices.isEmpty(),HttpStatus.BAD_REQUEST,"Invalid text response");
            else check((a.text()==null||a.text().isBlank())&&new HashSet<>(indices).size()==indices.size()&&indices.stream().allMatch(i->i!=null&&i>=0&&i<q.options().size())&&
                (!q.kind().equals("SINGLE_CHOICE")||indices.size()<=1),HttpStatus.BAD_REQUEST,"Invalid selected options");
            db.sql("""
              INSERT INTO course_assessment_response(assessment_id,attempt_id,question_id,draft_text,selected_indices)
              VALUES(:p,:t,:q,:draft,:idx) ON CONFLICT(attempt_id,question_id) DO UPDATE SET draft_text=EXCLUDED.draft_text,selected_indices=EXCLUDED.selected_indices
              """).param("p",p.id()).param("t",id).param("q",q.id()).param("draft",a.text())
                .param("idx",new SqlArrayValue("integer",(Object[])indices.toArray(Integer[]::new))).update();
        }
        if(submit){
            var current=responses(id);check(current.size()==qs.size(),HttpStatus.BAD_REQUEST,"Every question requires a response");
            for(var r:current){Question q=lookup.get(r.question());check(q.kind().equals("TEXT")?text(r.draft(),20000):!r.selected().isEmpty(),
                HttpStatus.BAD_REQUEST,"Every question requires a response");}
            db.sql("UPDATE course_assessment_response SET submitted_text=draft_text WHERE attempt_id=:t").param("t",id).update();
            db.sql("""
              UPDATE course_assessment_response r SET score=CASE WHEN
                 ARRAY(SELECT unnest(r.selected_indices) ORDER BY 1)=ARRAY(SELECT unnest(q.correct_indices) ORDER BY 1)
                 THEN q.max_score ELSE 0 END FROM course_assessment_question q
              WHERE r.attempt_id=:t AND q.id=r.question_id AND q.kind IN ('SINGLE_CHOICE','MULTI_CHOICE')
              """).param("t",id).update();
            db.sql("UPDATE course_assessment_attempt SET state='SUBMITTED',submitted_at=CURRENT_TIMESTAMP,revision=revision+1 WHERE id=:t").param("t",id).update();
            finishIfGraded(id,p);
        }else db.sql("UPDATE course_assessment_attempt SET revision=revision+1 WHERE id=:t").param("t",id).update();
        return view(principal,id);
    }
    private void finishIfGraded(UUID id,Paper p){
        if(db.sql("SELECT EXISTS(SELECT 1 FROM course_assessment_response WHERE attempt_id=:id AND score IS NULL)").param("id",id).query(Boolean.class).single())return;
        int score=db.sql("SELECT coalesce(sum(score),0)::int FROM course_assessment_response WHERE attempt_id=:id").param("id",id).query(Integer.class).single();
        db.sql("UPDATE course_assessment_attempt SET state='FINISHED',score=:s,passed=:pass,graded_at=CURRENT_TIMESTAMP WHERE id=:id")
            .param("s",score).param("pass",(long)score*100>=(long)p.total()*p.passPercent()).param("id",id).update();
    }
    @Transactional
    public View grade(String principal,UUID id,long revision,List<Grade> grades){
        Account teacher=accounts.require(principal,Role.TEACHER,Role.ADMIN);Attempt t=attempt(id,true);Paper p=paper(t.assessment());teacher(teacher,p.course());
        check(t.state().equals("SUBMITTED")&&t.revision()==revision&&t.blocked()==null&&p.state().equals("AVAILABLE"),HttpStatus.CONFLICT,"Attempt not gradeable");
        Map<UUID,Question> lookup=new HashMap<>();questions(p.id()).forEach(q->lookup.put(q.id(),q));Set<UUID> seen=new HashSet<>();
        check(grades!=null&&!grades.isEmpty()&&grades.size()<=lookup.size(),HttpStatus.BAD_REQUEST,"Invalid grades");
        for(var g:grades){check(g!=null&&seen.add(g.question())&&lookup.containsKey(g.question()),HttpStatus.BAD_REQUEST,"Invalid question");
            Question q=lookup.get(g.question());check(q.kind().equals("TEXT")&&g.score()>=0&&g.score()<=q.maxScore()&&g.feedback()!=null&&g.feedback().length()<=20000,
                HttpStatus.BAD_REQUEST,"Invalid manual grade");
            check(db.sql("UPDATE course_assessment_response SET score=:s,feedback=:f,grader_id=:u WHERE attempt_id=:t AND question_id=:q AND score IS NULL")
                .param("s",g.score()).param("f",g.feedback()).param("u",teacher.id()).param("t",id).param("q",q.id()).update()==1,HttpStatus.CONFLICT,"Response already graded");
        }
        db.sql("UPDATE course_assessment_attempt SET revision=revision+1 WHERE id=:t").param("t",id).update();finishIfGraded(id,p);return view(principal,id);
    }
}
