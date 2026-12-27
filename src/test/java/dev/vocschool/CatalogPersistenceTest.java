package dev.vocschool;
import dev.vocschool.catalog.*;
import dev.vocschool.identity.Accounts;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.server.ResponseStatusException;
import java.util.UUID;
import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@EnabledIfEnvironmentVariable(named="VOC_INTEGRATION_DATABASE",matches="true")
class CatalogPersistenceTest {
    @Autowired Accounts accounts;
    @Autowired CatalogService catalog;
    @Autowired MockMvc http;
    @Test void publishScopeAndVersionPersistInPostgres() throws Exception {
        String s=UUID.randomUUID().toString().substring(0,8);
        String admin="admin-"+s, teacher="teacher-"+s, other="other-"+s;
        accounts.create(admin,"Synthetic-pass-123",Accounts.Role.ADMIN);
        accounts.create(teacher,"Synthetic-pass-123",Accounts.Role.TEACHER);
        accounts.create(other,"Synthetic-pass-123",Accounts.Role.TEACHER);
        UUID category=catalog.createCategory(admin,null,"Category "+s);
        var input=new CourseInput("Course "+s,"Original synthetic learning module",category,CourseInput.Difficulty.FOUNDATION,10,0);
        UUID course=catalog.create(teacher,input);
        assertThrows(ResponseStatusException.class,()->catalog.detail(course));
        UUID adminDraft=catalog.create(admin,input);
        assertEquals(java.util.List.of(course),catalog.drafts(teacher).stream().map(CatalogService.Course::id).toList());
        assertTrue(catalog.drafts(admin).stream().map(CatalogService.Course::id).toList().containsAll(java.util.List.of(course,adminDraft)));
        catalog.assignInstructor(admin,adminDraft,0,teacher);
        assertEquals(2,catalog.drafts(teacher).size());
        assertTrue(catalog.drafts(other).isEmpty());
        UUID unfinished=catalog.create(teacher,new CourseInput("Incomplete"," ",category,CourseInput.Difficulty.FOUNDATION,10,0));
        catalog.addLesson(teacher,unfinished,0,1,"Introduction","Content",true);
        assertEquals(400,assertThrows(ResponseStatusException.class,()->catalog.submit(teacher,unfinished,1)).getStatusCode().value());
        assertEquals(1,catalog.draft(teacher,adminDraft).version());
        assertThrows(ResponseStatusException.class,()->catalog.draft(other,course));
        assertThrows(ResponseStatusException.class,()->catalog.submit(teacher,course,0));
        UUID l=catalog.addLesson(teacher,course,0,1,"Introduction","Synthetic teaching text",true);
        assertThrows(ResponseStatusException.class,()->catalog.addLesson(teacher,course,0,2,"Second","x",false));
        UUID blank=catalog.addLesson(teacher,course,1,2,"Empty lesson"," ",false);
        assertThrows(ResponseStatusException.class,()->catalog.submit(teacher,course,2));
        catalog.editLesson(teacher,course,blank,2,"Second lesson","Additional synthetic content",false);
        catalog.submit(teacher,course,3);
        assertThrows(ResponseStatusException.class,()->catalog.decide(teacher,course,4,true));
        catalog.decide(admin,course,4,true);
        assertEquals(course,catalog.detail(course).id());
        assertEquals(l,catalog.preview(course,l).id());
        assertEquals(course,catalog.search(s,category,null,null,true,0,20).getFirst().id());
        catalog.update(teacher,course,5,new CourseInput("Future title","New draft content",category,CourseInput.Difficulty.FOUNDATION,10,0));
        assertEquals(input.title(),catalog.detail(course).title());
        catalog.withdraw(admin,course,6);
        assertThrows(ResponseStatusException.class,()->catalog.preview(course,l));
        http.perform(get("/api/catalog/"+course)).andExpect(status().isNotFound());
    }
    @Test void registrationRejectsUnknownRoleAndSessionRequiresCsrf() throws Exception {
        String name="student-"+UUID.randomUUID().toString().substring(0,8);
        String body="{\"username\":\""+name+"\",\"password\":\"Synthetic-pass-123\"}";
        http.perform(post("/api/register").contentType("application/json").content(body)).andExpect(status().isForbidden());
        http.perform(post("/api/register").with(csrf()).contentType("application/json")
            .content(body.replace("}",",\"role\":\"ADMIN\"}"))).andExpect(status().isBadRequest());
        http.perform(post("/api/register").with(csrf()).contentType("application/json").content(body)).andExpect(status().isCreated());
        var result=http.perform(post("/api/session").with(csrf()).param("username",name).param("password","Synthetic-pass-123"))
            .andExpect(status().isNoContent()).andReturn();
        var session=(org.springframework.mock.web.MockHttpSession)result.getRequest().getSession(false);
        assertNotNull(session);
        http.perform(get("/api/me").session(session)).andExpect(status().isOk()).andExpect(jsonPath("$.role").value("STUDENT"));
        http.perform(post("/api/admin/teachers").session(session).with(csrf()).contentType("application/json").content(body))
            .andExpect(status().isForbidden());
    }
}
