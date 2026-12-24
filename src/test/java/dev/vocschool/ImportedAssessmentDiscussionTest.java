package dev.vocschool;
import dev.vocschool.assessment.CourseAssessments;
import dev.vocschool.assessment.CourseDiscussions;
import dev.vocschool.catalog.*;
import dev.vocschool.identity.Accounts;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.web.server.ResponseStatusException;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;
@SpringBootTest
@AutoConfigureMockMvc
@EnabledIfEnvironmentVariable(named="VOC_INTEGRATION_DATABASE",matches="true")
class ImportedAssessmentDiscussionTest {
    @Autowired Accounts accounts; @Autowired CatalogService catalog; @Autowired JdbcClient db;
    @Autowired dev.vocschool.commerce.Orders orders; @Autowired CourseAssessments assessments; @Autowired CourseDiscussions discussions; @Autowired MockMvc http;
    private static final String PASSWORD="Synthetic-pass-123";
    record Context(String admin,String teacher,String strangerTeacher,String student,String other,UUID learner,UUID course,UUID lesson){}
    private Context setup(){
        String s=UUID.randomUUID().toString().substring(0,8),a="admin-"+s,t="teacher-"+s,z="stranger-"+s,u="student-"+s,v="other-"+s;
        accounts.create(a,PASSWORD,Accounts.Role.ADMIN);accounts.create(t,PASSWORD,Accounts.Role.TEACHER);accounts.create(z,PASSWORD,Accounts.Role.TEACHER);
        UUID learner=accounts.create(u,PASSWORD,Accounts.Role.STUDENT);accounts.create(v,PASSWORD,Accounts.Role.STUDENT);
        UUID cat=catalog.createCategory(a,null,"Synthetic "+s),c=catalog.create(t,new CourseInput("Synthetic course "+s,"Synthetic content",cat,CourseInput.Difficulty.FOUNDATION,4,0));
        UUID l=catalog.addLesson(t,c,0,1,"Lesson","Synthetic lesson",false);catalog.submit(t,c,1);catalog.decide(a,c,2,true);
        db.sql("INSERT INTO entitlement(id,learner_id,course_id,source_kind,source_id,expires_at) VALUES(:x,:u,:c,'MIGRATION',:x,CURRENT_TIMESTAMP+INTERVAL '1 hour')")
            .param("x",UUID.randomUUID()).param("u",learner).param("c",c).update();return new Context(a,t,z,u,v,learner,c,l);
    }
    private MockHttpSession login(String name)throws Exception{
        return (MockHttpSession)http.perform(post("/api/session").with(csrf()).param("username",name).param("password",PASSWORD))
            .andExpect(status().isNoContent()).andReturn().getRequest().getSession(false);
    }
    private static void expectStatus(int code,org.junit.jupiter.api.function.Executable action){assertEquals(code,assertThrows(ResponseStatusException.class,action).getStatusCode().value());}
    @Test void unsupportedImportedDraftAndFinishedScoreRemainOwnReadableWithoutNewGrades()throws Exception{
        var c=setup();UUID p=UUID.randomUUID(),q=UUID.randomUUID(),t=UUID.randomUUID(),f=UUID.randomUUID();
        db.sql("INSERT INTO course_assessment(id,course_id,lesson_id,revision,title,total_score,pass_percent,state) VALUES(:p,:c,:l,1,'Historical synthetic exam',10,60,'HISTORICAL')")
            .param("p",p).param("c",c.course()).param("l",c.lesson()).update();
        db.sql("INSERT INTO course_assessment_question(id,assessment_id,ordinal,prompt,kind,max_score,original_answer) VALUES(:q,:p,1,'Synthetic historical prompt','UNSUPPORTED',10,'Private synthetic key')")
            .param("q",q).param("p",p).update();
        db.sql("INSERT INTO course_assessment_attempt(id,assessment_id,learner_id,state,continuation_block) VALUES(:t,:p,:u,'IN_PROGRESS','Teacher confirmation required')")
            .param("t",t).param("p",p).param("u",c.learner()).update();
        db.sql("INSERT INTO course_assessment_attempt(id,assessment_id,learner_id,state,score,passed) VALUES(:t,:p,:u,'FINISHED',7,TRUE)")
            .param("t",f).param("p",p).param("u",c.learner()).update();
        db.sql("INSERT INTO course_assessment_response(assessment_id,attempt_id,question_id,draft_text) VALUES(:p,:t,:q,'Own synthetic historical draft')")
            .param("p",p).param("t",t).param("q",q).update();
        db.sql("INSERT INTO course_assessment_response(assessment_id,attempt_id,question_id,submitted_text,score,feedback) VALUES(:p,:t,:q,'Own original submitted answer',7,'Original feedback')")
            .param("p",p).param("t",f).param("q",q).update();
        db.sql("UPDATE entitlement SET expires_at=CURRENT_TIMESTAMP-INTERVAL '1 hour' WHERE learner_id=:u").param("u",c.learner()).update();
        var mine=login(c.student());
        http.perform(get("/api/course-assessments/attempt/"+t).session(mine)).andExpect(status().isOk())
            .andExpect(jsonPath("$.canContinue").value(false)).andExpect(jsonPath("$.responses[0].draft").value("Own synthetic historical draft"))
            .andExpect(jsonPath("$.questions[0].originalAnswer").doesNotExist()).andExpect(jsonPath("$.attempt.score").doesNotExist());
        http.perform(get("/api/course-assessments/attempt/"+f).session(mine)).andExpect(status().isOk())
            .andExpect(jsonPath("$.attempt.score").value(7)).andExpect(jsonPath("$.responses[0].feedback").value("Original feedback"));
        assertTrue(assessments.view(c.teacher(),t).responses().isEmpty());expectStatus(403,()->assessments.view(c.other(),t));
        expectStatus(403,()->assessments.view(c.strangerTeacher(),f));expectStatus(409,()->assessments.save(c.student(),t,0,List.of(),true));
        expectStatus(409,()->assessments.grade(c.teacher(),f,0,List.of(new CourseAssessments.Grade(q,10,"No rewrite"))));
        assertEquals(7,assessments.view(c.student(),f).attempt().score());
    }
    @Test void explicitNewAssessmentSupportsDraftVersionObjectiveAndManualGrading(){
        var c=setup();
        var paper=new CourseAssessments.NewPaper(c.lesson(),"Synthetic explicit exam",60,List.of(
            new CourseAssessments.NewQuestion("Choose both","MULTI_CHOICE",10,List.of("one","two","three"),List.of(0,2)),
            new CourseAssessments.NewQuestion("Explain","TEXT",10,List.of(),List.of())));
        UUID p=assessments.create(c.teacher(),c.course(),paper);expectStatus(403,()->assessments.start(c.other(),p));expectStatus(403,()->assessments.create(c.strangerTeacher(),c.course(),paper));
        UUID t=assessments.start(c.student(),p);assertEquals(t,assessments.start(c.student(),p));var view=assessments.view(c.student(),t);
        UUID choice=view.questions().get(0).id(),text=view.questions().get(1).id();
        var answers=List.of(new CourseAssessments.Answer(choice,null,List.of(2,0)),new CourseAssessments.Answer(text,"Synthetic explanation",List.of()));
        assertEquals(1,assessments.save(c.student(),t,0,answers,false).attempt().revision());
        assertTrue(assessments.view(c.teacher(),t).responses().isEmpty());
        expectStatus(409,()->assessments.save(c.student(),t,0,answers,true));
        var submitted=assessments.save(c.student(),t,1,List.of(),true);assertEquals("SUBMITTED",submitted.attempt().state());
        assertEquals(10,submitted.responses().stream().filter(r->r.question().equals(choice)).findFirst().orElseThrow().score());
        expectStatus(403,()->assessments.grade(c.strangerTeacher(),t,2,List.of(new CourseAssessments.Grade(text,8,"Synthetic feedback"))));
        var graded=assessments.grade(c.teacher(),t,2,List.of(new CourseAssessments.Grade(text,8,"Synthetic feedback")));
        assertEquals("FINISHED",graded.attempt().state());assertEquals(18,graded.attempt().score());assertTrue(graded.attempt().passed());
        expectStatus(409,()->assessments.save(c.student(),t,3,answers,true));
    }
    @Test void historicalOrderRetainsPaidFactCannotReplayAndExpiryAllowsNewOrder(){
        var c=setup();UUID historic=UUID.randomUUID();String key="history-"+UUID.randomUUID();
        db.sql("INSERT INTO learning_order(id,learner_id,course_id,request_key,state,quoted_minor,list_minor,historical,paid_at) VALUES(:id,:u,:c,:k,'PAID',500,500,TRUE,CURRENT_TIMESTAMP-INTERVAL '1 day')")
            .param("id",historic).param("u",c.learner()).param("c",c.course()).param("k",key).update();
        db.sql("UPDATE entitlement SET source_kind='ORDER',source_id=:o WHERE learner_id=:u").param("o",historic).param("u",c.learner()).update();
        assertTrue(orders.mine(c.student()).getFirst().historical());
        expectStatus(409,()->orders.quote(c.student(),c.course(),"new-order-"+UUID.randomUUID()));
        for(String kind:List.of("PAY","REFUND","CANCEL"))expectStatus(409,()->orders.transition(c.student(),historic,UUID.randomUUID(),kind));
        expectStatus(409,()->orders.transition(c.admin(),historic,UUID.randomUUID(),"REFUND"));
        assertEquals(0,db.sql("SELECT count(*) FROM synthetic_notice WHERE source_id=:o").param("o",historic).query(Integer.class).single());
        db.sql("UPDATE entitlement SET expires_at=CURRENT_TIMESTAMP-INTERVAL '1 minute' WHERE learner_id=:u").param("u",c.learner()).update();
        var fresh=orders.quote(c.student(),c.course(),"new-order-"+UUID.randomUUID());
        assertFalse(fresh.historical());assertEquals("PENDING",fresh.state());
        assertEquals("PAID",orders.transition(c.student(),fresh.id(),UUID.randomUUID(),"PAY").state());
        assertEquals("PAID",db.sql("SELECT state FROM learning_order WHERE id=:o").param("o",historic).query(String.class).single());
        expectStatus(409,()->orders.quote(c.student(),c.course(),key));
        assertEquals(0,db.sql("SELECT count(*) FROM simulation_event WHERE order_id=:o").param("o",historic).query(Integer.class).single());
    }
    @Test void originalQuestionBankAndGraderAreTeachingOnlyEvenWithoutPaperSnapshot()throws Exception{
        var c=setup();UUID bank=UUID.randomUUID(),paper=UUID.randomUUID(),teacherId=accounts.find(c.teacher()).id();
        db.sql("INSERT INTO course_question_archive(id,course_id,lesson_id,source_reference,prompt,source_kind,original_answer,original_analysis,max_score) VALUES(:id,:c,:l,:ref,'Archived original synthetic prompt','OLD_UNKNOWN','Private preserved answer','Private preserved analysis',10)")
            .param("id",bank).param("c",c.course()).param("l",c.lesson()).param("ref",UUID.randomUUID().toString()).update();
        db.sql("INSERT INTO course_assessment(id,course_id,lesson_id,revision,title,total_score,pass_percent,state) VALUES(:p,:c,:l,1,'Original synthetic paper',10,60,'HISTORICAL')")
            .param("p",paper).param("c",c.course()).param("l",c.lesson()).update();
        db.sql("INSERT INTO course_assessment_grader_history(assessment_id,grader_id) VALUES(:p,:g)").param("p",paper).param("g",teacherId).update();
        http.perform(get("/api/course-assessments/course/"+c.course()+"/archive").session(login(c.teacher()))).andExpect(status().isOk())
            .andExpect(jsonPath("$[0].answer").value("Private preserved answer"));
        http.perform(get("/api/course-assessments/course/"+c.course()+"/archive").session(login(c.student()))).andExpect(status().isForbidden());
        expectStatus(403,()->assessments.archivedQuestions(c.strangerTeacher(),c.course()));
        assertEquals(teacherId,assessments.historicalGraders(c.teacher(),paper).getFirst().id());
        expectStatus(403,()->assessments.historicalGraders(c.student(),paper));
    }
    @Test void courseDiscussionUsesEntitlementAnonymityAndOwnHistory(){
        var c=setup();UUID id=discussions.create(c.student(),c.course(),new CourseDiscussions.NewThread(c.lesson(),"Synthetic question","Synthetic body",true));
        expectStatus(403,()->discussions.detail(c.other(),id));expectStatus(403,()->discussions.detail(c.strangerTeacher(),id));
        UUID reply=discussions.reply(c.teacher(),id,new CourseDiscussions.NewReply(null,"Synthetic answer",false));
        assertNull(discussions.detail(c.student(),id).question().author());assertEquals(reply,discussions.accept(c.student(),id,reply).question().accepted());
        db.sql("UPDATE course_discussion_reply SET hidden=TRUE WHERE id=:r").param("r",reply).update();
        assertTrue(discussions.detail(c.student(),id).replies().isEmpty());assertEquals(1,discussions.detail(c.teacher(),id).replies().size());
        db.sql("UPDATE entitlement SET expires_at=CURRENT_TIMESTAMP-INTERVAL '1 hour' WHERE learner_id=:u").param("u",c.learner()).update();
        // A proven earlier reply remains visible, a newly added one does not.
        db.sql("UPDATE entitlement SET granted_at=CURRENT_TIMESTAMP-INTERVAL '2 hour',expires_at=CURRENT_TIMESTAMP-INTERVAL '10 minute' WHERE learner_id=:u").param("u",c.learner()).update();
        db.sql("UPDATE course_discussion_reply SET hidden=FALSE,created_at=CURRENT_TIMESTAMP-INTERVAL '30 minute',historical_likes=0,historical_likes_version=2 WHERE id=:r").param("r",reply).update();
        UUID later=discussions.reply(c.teacher(),id,new CourseDiscussions.NewReply(null,"Later private course reply",false));
        assertEquals(1,discussions.mine(c.student()).size());var historical=discussions.detail(c.student(),id);
        assertFalse(historical.canReply());assertEquals(1,historical.replies().size());assertEquals(reply,historical.replies().getFirst().id());
        assertEquals(0L,historical.replies().getFirst().historicalLikes());assertEquals(2L,historical.replies().getFirst().historicalLikesVersion());
        assertTrue(historical.replies().stream().noneMatch(r->r.id().equals(later)));
        expectStatus(403,()->discussions.course(c.student(),c.course()));expectStatus(403,()->discussions.reply(c.student(),id,new CourseDiscussions.NewReply(null,"No access",false)));
    }
}
