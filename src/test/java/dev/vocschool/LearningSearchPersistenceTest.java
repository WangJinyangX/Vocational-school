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
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.web.servlet.MockMvc;
import java.util.UUID;
import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@EnabledIfEnvironmentVariable(named="VOC_INTEGRATION_DATABASE",matches="true")
class LearningSearchPersistenceTest {
    @Autowired Accounts accounts;
    @Autowired CatalogService catalog;
    @Autowired Orders orders;
    @Autowired Studies studies;
    @Autowired MockMvc http;
    @Autowired JdbcClient db;
    private static final String PASSWORD="Synthetic-pass-123";

    private MockHttpSession login(String username) throws Exception {
        var r=http.perform(post("/api/session").with(csrf()).param("username",username).param("password",PASSWORD))
            .andExpect(status().isNoContent()).andReturn();
        return (MockHttpSession)r.getRequest().getSession(false);
    }
    private record Published(UUID course,UUID lesson,long revision){}
    private Published publish(String admin,String teacher,CourseInput input,String content){
        UUID c=catalog.create(teacher,input);
        UUID l=catalog.addLesson(teacher,c,0,1,"同名小节",content,false);
        catalog.submit(teacher,c,1);
        catalog.decide(admin,c,2,true);
        return new Published(c,l,catalog.detail(c).revision());
    }
    private UUID grant(UUID student,UUID course){
        UUID id=UUID.randomUUID();
        db.sql("INSERT INTO entitlement(id,learner_id,course_id,source_kind,source_id) VALUES(:id,:u,:c,'CLASS',:source)")
            .param("id",id).param("u",student).param("c",course).param("source",UUID.randomUUID()).update();
        return id;
    }
    private String ref(Published p){return "/api/study/"+p.course()+"/"+p.lesson()+"/reference";}
    @Test void currentCourseTextSearchRespectsRightsAndStableReferences() throws Exception {
        String s=UUID.randomUUID().toString().substring(0,8);
        String admin="admin-"+s,teacher="teacher-"+s,student="student-"+s,other="other-"+s;
        accounts.create(admin,PASSWORD,Accounts.Role.ADMIN);accounts.create(teacher,PASSWORD,Accounts.Role.TEACHER);
        UUID learner=accounts.create(student,PASSWORD,Accounts.Role.STUDENT);accounts.create(other,PASSWORD,Accounts.Role.STUDENT);
        var session=login(student);
        UUID category=catalog.createCategory(admin,null,"合成分类 "+s);
        var input=new CourseInput("同名课程","原创合成资料",category,CourseInput.Difficulty.FOUNDATION,10,1200);
        String term="校准"+s;
        Published first=publish(admin,teacher,input,"前文 ".repeat(100)+term+"：工序甲，保留 100% 原始记录。"+" 后文".repeat(100));
        Published second=publish(admin,teacher,input,term+"：工序乙。");
        grant(learner,second.course());
        var search="/api/study/search";
        // Public catalogue deliberately searches metadata only, not an entitled lesson's body.
        http.perform(get("/api/catalog").param("q",term)).andExpect(status().isOk()).andExpect(jsonPath("$.length()").value(0));
        http.perform(get(search).session(session).param("q",term)).andExpect(status().isOk())
            .andExpect(jsonPath("$.length()").value(1)).andExpect(jsonPath("$[0].courseId").value(second.course().toString()));
        http.perform(get(ref(first)).session(session).param("revision",Long.toString(first.revision()))).andExpect(status().isForbidden());
        var order=orders.quote(student,first.course(),"quote-"+s);
        orders.transition(student,order.id(),UUID.randomUUID(),"PAY");
        var rows=http.perform(get(search).session(session).param("q",term)).andExpect(status().isOk())
            .andExpect(header().string("Cache-Control","no-store"))
            .andExpect(jsonPath("$.length()").value(2)).andReturn();
        java.util.List<java.util.Map<String,Object>> hits=com.jayway.jsonpath.JsonPath.parse(
            rows.getResponse().getContentAsString(java.nio.charset.StandardCharsets.UTF_8)).read("$");
        var hit=hits.stream().filter(n->first.course().toString().equals(n.get("courseId"))).findFirst().orElseThrow();
        assertEquals(first.lesson().toString(),hit.get("lessonId"));
        assertEquals(first.revision(),((Number)hit.get("revision")).longValue());
        String excerpt=(String)hit.get("excerpt");
        assertTrue(excerpt.contains(term));
        assertTrue(excerpt.length()<450);
        http.perform(get(search).session(session).param("q","100%")).andExpect(status().isOk())
            .andExpect(jsonPath("$.length()").value(1));
        http.perform(get(search).session(login(other)).param("q",term)).andExpect(status().isOk())
            .andExpect(jsonPath("$.length()").value(0));
        http.perform(get(search).session(login(admin)).param("q",term)).andExpect(status().isForbidden());
        http.perform(get(search).session(login(teacher)).param("q",term)).andExpect(status().isForbidden());
        http.perform(get(search).param("q",term)).andExpect(status().isUnauthorized());
        http.perform(get(search).session(session).param("q"," ")).andExpect(status().isBadRequest());
        http.perform(get(search).session(session).param("q","甲".repeat(161))).andExpect(status().isBadRequest());

        var current=http.perform(get(ref(first)).session(session).param("revision",Long.toString(first.revision())))
            .andExpect(status().isOk()).andExpect(jsonPath("$.id").value(first.lesson().toString())).andReturn();
        assertTrue(current.getResponse().getContentAsString(java.nio.charset.StandardCharsets.UTF_8).contains("工序甲"));
        UUID classGrant=grant(learner,first.course());
        orders.transition(student,order.id(),UUID.randomUUID(),"REFUND");
        http.perform(get(search).session(session).param("q",term)).andExpect(status().isOk()).andExpect(jsonPath("$.length()").value(2));
        http.perform(get(ref(first)).session(session).param("revision",Long.toString(first.revision()))).andExpect(status().isOk());
        db.sql("UPDATE entitlement SET revoked_at=CURRENT_TIMESTAMP WHERE id=:id").param("id",classGrant).update();
        http.perform(get(ref(first)).session(session).param("revision",Long.toString(first.revision()))).andExpect(status().isForbidden());
        http.perform(get(search).session(session).param("q",term)).andExpect(status().isOk()).andExpect(jsonPath("$.length()").value(1));
        UUID expiring=grant(learner,first.course());
        db.sql("UPDATE entitlement SET expires_at=CURRENT_TIMESTAMP - INTERVAL '1 second' WHERE id=:id").param("id",expiring).update();
        http.perform(get(ref(first)).session(session).param("revision",Long.toString(first.revision()))).andExpect(status().isForbidden());

        grant(learner,first.course());
        studies.saveNote(student,first.course(),first.lesson(),"私人笔记独有"+s,-1);
        http.perform(get(search).session(session).param("q","私人笔记独有"+s)).andExpect(status().isOk()).andExpect(jsonPath("$.length()").value(0));
        catalog.editLesson(teacher,first.course(),first.lesson(),3,"同名小节","新版独有"+s,false);
        http.perform(get(search).session(session).param("q","新版独有"+s)).andExpect(status().isOk()).andExpect(jsonPath("$.length()").value(0));
        http.perform(get(ref(first)).session(session).param("revision",Long.toString(first.revision()))).andExpect(status().isOk());
        catalog.submit(teacher,first.course(),4);catalog.decide(admin,first.course(),5,true);
        http.perform(get(ref(first)).session(session).param("revision",Long.toString(first.revision()))).andExpect(status().isConflict());
        http.perform(get(search).session(session).param("q",term)).andExpect(status().isOk()).andExpect(jsonPath("$.length()").value(1));
        long updated=catalog.detail(first.course()).revision();
        http.perform(get(search).session(session).param("q","新版独有"+s)).andExpect(status().isOk())
            .andExpect(jsonPath("$.length()").value(1)).andExpect(jsonPath("$[0].lessonId").value(first.lesson().toString()))
            .andExpect(jsonPath("$[0].revision").value(updated));
        // Synthetic released rows of non-TEXT kinds, not real exam/media content.
        db.sql("UPDATE released_lesson SET lesson_kind='ASSESSMENT' WHERE course_id=:c").param("c",first.course()).update();
        http.perform(get(search).session(session).param("q","新版独有"+s)).andExpect(status().isOk()).andExpect(jsonPath("$.length()").value(0));
        db.sql("UPDATE released_lesson SET lesson_kind='MEDIA' WHERE course_id=:c").param("c",first.course()).update();
        http.perform(get(search).session(session).param("q","新版独有"+s)).andExpect(status().isOk()).andExpect(jsonPath("$.length()").value(0));
        http.perform(get(ref(first)).session(session).param("revision",Long.toString(updated))).andExpect(status().isConflict());
        catalog.withdraw(admin,second.course(),3);
        http.perform(get(search).session(session).param("q",term)).andExpect(status().isOk()).andExpect(jsonPath("$.length()").value(0));
    }
}
