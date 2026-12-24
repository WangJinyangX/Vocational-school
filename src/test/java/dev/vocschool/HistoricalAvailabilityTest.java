package dev.vocschool;
import dev.vocschool.catalog.*;
import dev.vocschool.commerce.Orders;
import dev.vocschool.identity.Accounts;
import dev.vocschool.learning.Studies;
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
class HistoricalAvailabilityTest {
    @Autowired Accounts accounts;@Autowired CatalogService catalog;@Autowired Orders orders;@Autowired Studies studies;
    @Autowired JdbcClient db;@Autowired MockMvc http;
    private static final String PASSWORD="Synthetic-pass-123";
    record Fixture(String admin,String teacher,String learner,String other,UUID learnerId,UUID category){}
    private Fixture setup(){
        String s=UUID.randomUUID().toString().substring(0,8),a="admin-"+s,t="teacher-"+s,u="student-"+s,v="other-"+s;
        accounts.create(a,PASSWORD,Accounts.Role.ADMIN);accounts.create(t,PASSWORD,Accounts.Role.TEACHER);
        UUID id=accounts.create(u,PASSWORD,Accounts.Role.STUDENT);accounts.create(v,PASSWORD,Accounts.Role.STUDENT);
        return new Fixture(a,t,u,v,id,catalog.createCategory(a,null,"Synthetic historical "+s));
    }
    private MockHttpSession login(String user)throws Exception{
        return (MockHttpSession)http.perform(post("/api/session").with(csrf()).param("username",user).param("password",PASSWORD))
            .andExpect(status().isNoContent()).andReturn().getRequest().getSession(false);
    }
    private static void expect(int s,org.junit.jupiter.api.function.Executable f){assertEquals(s,assertThrows(ResponseStatusException.class,f).getStatusCode().value());}
    @Test void currentImportedUnavailableRightIsListedOnlyToOwnerWithoutGrantingContentOrPurchase()throws Exception{
        var f=setup();
        UUID course=catalog.create(f.teacher(),new CourseInput("Synthetic unavailable course","",f.category(),CourseInput.Difficulty.FOUNDATION,1,100));
        db.sql("UPDATE course SET imported=TRUE WHERE id=:c").param("c",course).update();
        db.sql("INSERT INTO course_import_context(course_id,source_state,availability,availability_reason) VALUES(:c,'PUBLISHED','MISSING_CONTENT','NO_CURRICULUM')")
            .param("c",course).update();
        UUID grant=UUID.randomUUID();db.sql("INSERT INTO entitlement(id,learner_id,course_id,source_kind,source_id,expires_at) VALUES(:x,:u,:c,'MIGRATION',:x,CURRENT_TIMESTAMP+INTERVAL '1 hour')")
            .param("x",grant).param("u",f.learnerId()).param("c",course).update();
        var original=db.sql("SELECT expires_at FROM entitlement WHERE id=:x").param("x",grant).query(java.time.OffsetDateTime.class).single();
        var entry=studies.center(f.learner()).getFirst();assertEquals(course,entry.course());assertFalse(entry.canStudy());
        assertEquals("PUBLISHED",entry.originalState());assertEquals("NO_CURRICULUM",entry.availabilityReason());
        assertEquals(original.toInstant(),entry.expiresAt().toInstant());
        assertTrue(studies.center(f.other()).isEmpty());expect(403,()->studies.center(f.teacher()));
        http.perform(get("/api/study").session(login(f.learner()))).andExpect(status().isOk()).andExpect(jsonPath("$[0].canStudy").value(false))
            .andExpect(jsonPath("$[0].availabilityReason").value("NO_CURRICULUM"));
        http.perform(get("/api/study").session(login(f.other()))).andExpect(status().isOk()).andExpect(jsonPath("$.length()").value(0));
        http.perform(get("/api/catalog/"+course)).andExpect(status().isNotFound());
        expect(403,()->studies.lesson(f.learner(),course,UUID.randomUUID()));
        expect(409,()->orders.quote(f.learner(),course,"synthetic-key-"+UUID.randomUUID()));
        db.sql("UPDATE entitlement SET expires_at=CURRENT_TIMESTAMP-INTERVAL '1 minute' WHERE id=:x").param("x",grant).update();
        assertTrue(studies.center(f.learner()).isEmpty());
        expect(404,()->orders.quote(f.learner(),course,"synthetic-key-"+UUID.randomUUID()));
        expect(404,()->orders.quote(f.other(),course,"synthetic-key-"+UUID.randomUUID()));
    }
    @Test void exactHistoricalOrderAssociationAndEffectiveMaximumExpiryAreRequiredForOwnLibraryAndAccess()throws Exception{
        var f=setup();UUID other=accounts.find(f.other()).id();
        UUID oldUnavailable=catalog.create(f.teacher(),new CourseInput("Synthetic historical unavailable","",f.category(),CourseInput.Difficulty.FOUNDATION,1,100));
        UUID oldOther=catalog.create(f.teacher(),new CourseInput("Synthetic different historical course","Original text",f.category(),CourseInput.Difficulty.FOUNDATION,1,100));
        UUID lesson=catalog.addLesson(f.teacher(),oldOther,0,1,"Synthetic lesson","Only proper rights permit access",false);
        catalog.submit(f.teacher(),oldOther,1);catalog.decide(f.admin(),oldOther,2,true);
        db.sql("UPDATE course SET imported=TRUE WHERE id IN (:a,:b)").param("a",oldUnavailable).param("b",oldOther).update();
        db.sql("INSERT INTO course_import_context(course_id,source_state,availability,availability_reason) VALUES(:a,'PUBLISHED','MISSING_CONTENT','NO_CURRICULUM'),(:b,'PUBLISHED','READY',NULL)")
            .param("a",oldUnavailable).param("b",oldOther).update();
        UUID historic=UUID.randomUUID();
        db.sql("INSERT INTO learning_order(id,learner_id,course_id,request_key,state,quoted_minor,list_minor,historical) VALUES(:x,:u,:c,:k,'PAID',100,100,TRUE)")
            .param("x",historic).param("u",f.learnerId()).param("c",oldUnavailable).param("k","historical-"+UUID.randomUUID()).update();
        UUID match=grant(f.learnerId(),oldUnavailable,"ORDER",historic,"1 hour",false);
        grant(other,oldUnavailable,"ORDER",historic,"8 hour",false); // wrong learner
        grant(f.learnerId(),oldOther,"ORDER",historic,"8 hour",false); // wrong course
        assertEquals(1,studies.center(f.learner()).size());assertEquals(oldUnavailable,studies.center(f.learner()).getFirst().course());
        assertTrue(studies.center(f.other()).isEmpty());
        expect(403,()->studies.lesson(f.learner(),oldOther,lesson));
        expect(403,()->catalog.learningSupplements(f.learner(),oldOther));
        expect(403,()->getAssessments().list(f.learner(),oldOther));
        expect(409,()->orders.quote(f.learner(),oldUnavailable,"old-valid-"+UUID.randomUUID()));
        UUID later=grant(f.learnerId(),oldUnavailable,"MIGRATION",UUID.randomUUID(),"3 hour",false);
        grant(f.learnerId(),oldUnavailable,"MIGRATION",UUID.randomUUID(),"-2 hour",false);
        grant(f.learnerId(),oldUnavailable,"MIGRATION",UUID.randomUUID(),"9 hour",true);
        var expected=db.sql("SELECT expires_at FROM entitlement WHERE id=:id").param("id",later).query(java.time.OffsetDateTime.class).single();
        var effective=studies.center(f.learner()).getFirst();assertEquals(expected.toInstant(),effective.expiresAt().toInstant());assertFalse(effective.canStudy());
        db.sql("UPDATE entitlement SET revoked_at=CURRENT_TIMESTAMP WHERE id IN (:m,:l)").param("m",match).param("l",later).update();
        assertTrue(studies.center(f.learner()).isEmpty());
        // Current ordinary new orders are unchanged by historical-source checks.
        UUID normal=catalog.create(f.teacher(),new CourseInput("Synthetic normal course","New content",f.category(),CourseInput.Difficulty.FOUNDATION,1,10));
        UUID normalLesson=catalog.addLesson(f.teacher(),normal,0,1,"New lesson","New normal text",false);
        catalog.submit(f.teacher(),normal,1);catalog.decide(f.admin(),normal,2,true);
        var order=orders.quote(f.learner(),normal,"new-normal-"+UUID.randomUUID());orders.transition(f.learner(),order.id(),UUID.randomUUID(),"PAY");
        var entry=studies.center(f.learner()).getFirst();assertEquals(normal,entry.course());assertTrue(entry.canStudy());assertNull(entry.expiresAt());
        assertEquals("New normal text",studies.lesson(f.learner(),normal,normalLesson).text());
    }
    @Autowired dev.vocschool.assessment.CourseAssessments assessments;
    private dev.vocschool.assessment.CourseAssessments getAssessments(){return assessments;}
    private UUID grant(UUID learner,UUID course,String kind,UUID source,String interval,boolean revoked){
        UUID id=UUID.randomUUID();db.sql("""
          INSERT INTO entitlement(id,learner_id,course_id,source_kind,source_id,expires_at,revoked_at)
          VALUES(:id,:u,:c,:kind,:s,CURRENT_TIMESTAMP+CAST(:interval AS interval),CASE WHEN :revoked THEN CURRENT_TIMESTAMP ELSE NULL END)
          """).param("id",id).param("u",learner).param("c",course).param("kind",kind).param("s",source).param("interval",interval)
            .param("revoked",revoked).update();return id;
    }
    @Test void importedSaleWindowsAreEnforcedAtQuoteAndPaymentWithoutChangingRecordedRights(){
        var f=setup();UUID course=catalog.create(f.teacher(),new CourseInput("Synthetic timed original course","Synthetic content",f.category(),CourseInput.Difficulty.FOUNDATION,2,100));
        UUID lesson=catalog.addLesson(f.teacher(),course,0,1,"Synthetic","Original synthetic lesson",false);
        catalog.submit(f.teacher(),course,1);catalog.decide(f.admin(),course,2,true);
        db.sql("UPDATE course SET imported=TRUE WHERE id=:c").param("c",course).update();
        db.sql("""
            INSERT INTO course_import_context(course_id,source_state,availability,purchase_available_from,purchase_available_until)
            VALUES(:c,'PUBLISHED','READY',CURRENT_TIMESTAMP+INTERVAL '1 hour',CURRENT_TIMESTAMP+INTERVAL '2 hour')
            """).param("c",course).update();
        assertFalse(catalog.detail(course).saleOpen());
        expect(409,()->orders.quote(f.learner(),course,"synthetic-key-"+UUID.randomUUID()));
        db.sql("UPDATE course_import_context SET purchase_available_from=CURRENT_TIMESTAMP-INTERVAL '1 hour' WHERE course_id=:c").param("c",course).update();
        assertTrue(catalog.detail(course).saleOpen());
        var order=orders.quote(f.learner(),course,"synthetic-key-"+UUID.randomUUID());assertEquals("PENDING",order.state());
        db.sql("UPDATE course_import_context SET purchase_available_until=CURRENT_TIMESTAMP-INTERVAL '1 minute' WHERE course_id=:c").param("c",course).update();
        assertFalse(catalog.detail(course).saleOpen());
        expect(409,()->orders.transition(f.learner(),order.id(),UUID.randomUUID(),"PAY"));
        assertTrue(studies.center(f.learner()).isEmpty());assertEquals("PENDING",orders.mine(f.learner()).getFirst().state());
        db.sql("UPDATE course_import_context SET purchase_available_until=CURRENT_TIMESTAMP+INTERVAL '1 hour' WHERE course_id=:c").param("c",course).update();
        assertEquals("PAID",orders.transition(f.learner(),order.id(),UUID.randomUUID(),"PAY").state());
        assertTrue(studies.center(f.learner()).getFirst().canStudy());
        assertEquals("Original synthetic lesson",studies.lesson(f.learner(),course,lesson).text());
    }
}
