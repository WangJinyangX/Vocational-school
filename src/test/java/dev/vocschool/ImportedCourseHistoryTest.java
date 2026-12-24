package dev.vocschool;
import dev.vocschool.catalog.*;
import dev.vocschool.identity.Accounts;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.server.ResponseStatusException;
import javax.imageio.ImageIO;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@EnabledIfEnvironmentVariable(named="VOC_INTEGRATION_DATABASE",matches="true")
class ImportedCourseHistoryTest {
    @Autowired Accounts accounts;
    @Autowired CatalogService catalog;
    @Autowired JdbcClient db;
    @Autowired MockMvc http;
    @Value("${MEDIA_ROOT:.local/media-store}") String mediaRoot;
    private static final String PASSWORD="Synthetic-pass-123";
    private MockHttpSession login(String name)throws Exception{
        var result=http.perform(post("/api/session").with(csrf()).param("username",name).param("password",PASSWORD))
            .andExpect(status().isNoContent()).andReturn();
        return (MockHttpSession)result.getRequest().getSession(false);
    }
    @Test void coverAndChapterSnapshotPreserveScopeAndRetiredCourseCannotRepublish()throws Exception{
        String suffix=UUID.randomUUID().toString().substring(0,8),admin="admin-"+suffix,teacher="teacher-"+suffix,other="other-"+suffix;
        accounts.create(admin,PASSWORD,Accounts.Role.ADMIN);accounts.create(teacher,PASSWORD,Accounts.Role.TEACHER);accounts.create(other,PASSWORD,Accounts.Role.TEACHER);
        UUID cat=catalog.createCategory(admin,null,"Synthetic context "+suffix);
        UUID course=catalog.create(teacher,new CourseInput("Synthetic course "+suffix,"Original visual material",cat,CourseInput.Difficulty.FOUNDATION,4,0));
        UUID lesson=catalog.addLesson(teacher,course,0,1,"Own lesson","Synthetic learning content",false);
        db.sql("UPDATE draft_lesson SET chapter_heading=:chapter WHERE id=:id").param("chapter","Original synthetic chapter").param("id",lesson).update();
        var image=new BufferedImage(3,3,BufferedImage.TYPE_INT_RGB);
        var out=new ByteArrayOutputStream();assertTrue(ImageIO.write(image,"PNG",out));byte[] png=out.toByteArray();
        UUID cover=UUID.randomUUID();Path dir=Path.of(mediaRoot).toAbsolutePath().normalize().resolve("covers");
        Files.createDirectories(dir);Files.write(dir.resolve(cover+".png"),png,StandardOpenOption.CREATE_NEW);
        db.sql("INSERT INTO course_cover_asset(id,sha256,bytes) VALUES(:id,:sha,:bytes)").param("id",cover)
            .param("sha",HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(png)))
            .param("bytes",png.length).update();
        db.sql("UPDATE course SET draft_cover_id=:cover WHERE id=:id").param("cover",cover).param("id",course).update();
        db.sql("INSERT INTO course_supplement(course_id,phase,kind,body) VALUES(:c,'DRAFT','HANDOUT','Original synthetic handout')")
            .param("c",course).update();
        http.perform(get("/api/catalog/"+course+"/cover")).andExpect(status().isNotFound());
        http.perform(get("/api/teaching/courses/"+course+"/cover").session(login(teacher))).andExpect(status().isOk())
            .andExpect(content().contentType("image/png")).andExpect(content().bytes(png));
        http.perform(get("/api/teaching/courses/"+course+"/cover").session(login(other))).andExpect(status().isNotFound());
        catalog.submit(teacher,course,1);catalog.decide(admin,course,2,true);
        assertTrue(catalog.detail(course).hasCover());
        assertEquals("Original synthetic chapter",catalog.outline(course).getFirst().chapter());
        http.perform(get("/api/catalog/"+course+"/cover")).andExpect(status().isOk()).andExpect(content().bytes(png));
        db.sql("UPDATE course_supplement SET body='Changed draft only' WHERE course_id=:c AND phase='DRAFT'").param("c",course).update();
        assertTrue(catalog.publicSupplements(course).isEmpty());
        http.perform(get("/api/catalog/"+course+"/supplements")).andExpect(status().isOk()).andExpect(jsonPath("$.length()").value(0));
        String learner="learner-"+suffix;UUID learnerId=accounts.create(learner,PASSWORD,Accounts.Role.STUDENT);
        MockHttpSession learnerSession=login(learner);
        http.perform(get("/api/study/"+course+"/supplements").session(learnerSession)).andExpect(status().isForbidden());
        db.sql("INSERT INTO entitlement(id,learner_id,course_id,source_kind,source_id,expires_at) VALUES(:id,:u,:c,'MIGRATION',:id,CURRENT_TIMESTAMP+INTERVAL '1 hour')")
            .param("id",UUID.randomUUID()).param("u",learnerId).param("c",course).update();
        http.perform(get("/api/study/"+course+"/supplements").session(learnerSession)).andExpect(status().isOk())
            .andExpect(jsonPath("$[0].body").value("Original synthetic handout"));
        db.sql("UPDATE entitlement SET expires_at=CURRENT_TIMESTAMP-INTERVAL '1 hour' WHERE learner_id=:u AND course_id=:c")
            .param("u",learnerId).param("c",course).update();
        http.perform(get("/api/study/"+course+"/supplements").session(learnerSession)).andExpect(status().isForbidden());

        UUID incomplete=catalog.create(admin,new CourseInput("Incomplete "+suffix,"",cat,CourseInput.Difficulty.FOUNDATION,1,0));
        db.sql("UPDATE course SET imported=TRUE,difficulty='UNSPECIFIED',duration_minutes=0 WHERE id=:c").param("c",incomplete).update();
        db.sql("""
          INSERT INTO course_import_context(course_id,source_state,availability,owner_missing,description_missing)
          VALUES(:c,'PUBLISHED','MISSING_BOTH',TRUE,TRUE)
          """).param("c",incomplete).update();
        assertThrows(ResponseStatusException.class,()->catalog.detail(incomplete));
        assertEquals("MISSING_BOTH",catalog.importContext(admin,incomplete).availability());
        assertThrows(ResponseStatusException.class,()->catalog.importContext(other,incomplete));
        assertThrows(IllegalArgumentException.class,()->new CourseInput("No inferred difficulty","",cat,CourseInput.Difficulty.UNSPECIFIED,1,0));
        assertEquals(409,assertThrows(ResponseStatusException.class,()->catalog.submit(admin,incomplete,0)).getStatusCode().value());
        db.sql("UPDATE course SET draft_state='REVIEW' WHERE id=:c").param("c",incomplete).update();
        assertEquals(409,assertThrows(ResponseStatusException.class,()->catalog.decide(admin,incomplete,0,true)).getStatusCode().value());
        db.sql("UPDATE course SET draft_state='EDITING' WHERE id=:c").param("c",incomplete).update();
        catalog.assignInstructor(admin,incomplete,0,teacher);
        assertFalse(catalog.importContext(teacher,incomplete).ownerMissing());
        assertEquals("MISSING_CONTENT",catalog.importContext(teacher,incomplete).availability());
        UUID retired=catalog.create(admin,new CourseInput("Retired "+suffix,"Retained historical context",cat,CourseInput.Difficulty.FOUNDATION,1,0));
        catalog.addLesson(admin,retired,0,1,"Old lesson","Original synthetic text",false);
        db.sql("INSERT INTO course_import_context(course_id,source_state,availability) VALUES(:c,'DELETED','RETIRED')")
            .param("c",retired).update();
        assertEquals(409,assertThrows(ResponseStatusException.class,()->catalog.submit(admin,retired,1)).getStatusCode().value());
    }
    @Test void visibleHistoryIsScopedAndMultipleOrphanNotesAreNotLostOrGrantedMediaRights()throws Exception{
        String suffix=UUID.randomUUID().toString().substring(0,8),admin="admin-"+suffix,teacher="teacher-"+suffix,
            otherTeacher="otherteacher-"+suffix,student="student-"+suffix,other="other-"+suffix;
        UUID adminId=accounts.create(admin,PASSWORD,Accounts.Role.ADMIN);
        UUID teacherId=accounts.create(teacher,PASSWORD,Accounts.Role.TEACHER);
        accounts.create(otherTeacher,PASSWORD,Accounts.Role.TEACHER);
        UUID studentId=accounts.create(student,PASSWORD,Accounts.Role.STUDENT),otherId=accounts.create(other,PASSWORD,Accounts.Role.STUDENT);
        UUID cat=catalog.createCategory(admin,null,"Synthetic history "+suffix);
        UUID course=catalog.create(teacher,new CourseInput("History course "+suffix,"Original synthetic history",cat,CourseInput.Difficulty.FOUNDATION,3,0));
        UUID lesson=catalog.addLesson(teacher,course,0,1,"Known lesson","Synthetic learning content",false);
        catalog.submit(teacher,course,1);catalog.decide(admin,course,2,true);
        for(int i=0;i<3;i++)db.sql("""
            INSERT INTO historical_note(id,learner_id,course_id,lesson_id,source_reference,original_section_reference,moment_second,body)
            VALUES(:id,:u,:c,:l,:ref,:section,:moment,:body)
            """).param("id",UUID.randomUUID()).param("u",studentId).param("c",course).param("l",i==2?null:lesson)
            .param("ref",UUID.randomUUID().toString()).param("section",i==2?"synthetic-unmapped":null).param("moment",i)
            .param("body","Synthetic history note "+i).update();
        db.sql("""
            INSERT INTO historical_note(id,learner_id,course_id,lesson_id,source_reference,body)
            VALUES(:id,:u,:c,:l,:ref,'Other synthetic note')
            """).param("id",UUID.randomUUID()).param("u",otherId).param("c",course).param("l",lesson).param("ref",UUID.randomUUID().toString()).update();
        addHistory("SELF",studentId,course,"PROGRESS","Own historical completion");
        addHistory("COURSE",teacherId,course,"ASSESSMENT","Course grading history");
        addHistory("ADMIN",adminId,course,"RECONCILIATION","Administrative reconciliation");
        MockHttpSession s=login(student);
        http.perform(get("/api/history/notes").session(s)).andExpect(status().isOk()).andExpect(jsonPath("$.length()").value(3))
            .andExpect(jsonPath("$[?(@.lesson == null)]",org.hamcrest.Matchers.hasSize(1)));
        http.perform(get("/api/study/"+course+"/"+lesson).session(s)).andExpect(status().isForbidden());
        http.perform(get("/api/history/notes").session(login(other))).andExpect(status().isOk()).andExpect(jsonPath("$.length()").value(1));
        http.perform(get("/api/history/notes").session(login(admin))).andExpect(status().isForbidden());
        http.perform(get("/api/history/mine").session(s)).andExpect(status().isOk()).andExpect(jsonPath("$.length()").value(1))
            .andExpect(jsonPath("$[0].title").value("Own historical completion")).andExpect(jsonPath("$[0].sourceReference").doesNotExist());
        http.perform(get("/api/history/course/"+course).session(s)).andExpect(status().isForbidden());
        http.perform(get("/api/history/course/"+course).session(login(teacher))).andExpect(status().isOk())
            .andExpect(jsonPath("$.length()").value(1)).andExpect(jsonPath("$[0].title").value("Course grading history"));
        http.perform(get("/api/history/course/"+course).session(login(otherTeacher))).andExpect(status().isForbidden());
        http.perform(get("/api/history/admin").session(login(teacher))).andExpect(status().isForbidden());
        http.perform(get("/api/history/admin").session(login(admin))).andExpect(status().isOk()).andExpect(jsonPath("$[?(@.title == 'Administrative reconciliation')]",org.hamcrest.Matchers.hasSize(1)));
        http.perform(get("/api/history/mine?kind=INVALID").session(s)).andExpect(status().isBadRequest());
    }
    private void addHistory(String scope,UUID owner,UUID course,String kind,String title){
        db.sql("""
          INSERT INTO history_entry(id,source_reference,scope,owner_id,course_id,kind,title,body)
          VALUES(:id,:ref,:scope,:owner,:course,:kind,:title,'Synthetic read-only historical context')
          """).param("id",UUID.randomUUID()).param("ref",UUID.randomUUID().toString()).param("scope",scope)
          .param("owner",owner).param("course",course).param("kind",kind).param("title",title).update();
    }
}
