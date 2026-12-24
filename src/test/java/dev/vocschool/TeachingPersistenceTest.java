package dev.vocschool;
import dev.vocschool.catalog.*;
import dev.vocschool.identity.Accounts;
import dev.vocschool.teaching.Classroom;
import dev.vocschool.learning.Studies;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.web.server.ResponseStatusException;
import java.time.OffsetDateTime;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest
@EnabledIfEnvironmentVariable(named="VOC_INTEGRATION_DATABASE",matches="true")
class TeachingPersistenceTest {
    @Autowired Accounts accounts;
    @Autowired CatalogService catalog;
    @Autowired Classroom classroom;
    @Autowired Studies studies;
    @Autowired org.springframework.jdbc.core.simple.JdbcClient db;
    @Test void transferPreservesHistoricalFeedbackAndExamDraftRequiresMembership(){
        String s=UUID.randomUUID().toString().substring(0,8);
        String admin="admin-"+s,teacher="teacher-"+s,otherTeacher="other-"+s,student="student-"+s,outsider="outsider-"+s;
        accounts.create(admin,"Synthetic-pass-123",Accounts.Role.ADMIN);
        accounts.create(teacher,"Synthetic-pass-123",Accounts.Role.TEACHER);
        accounts.create(otherTeacher,"Synthetic-pass-123",Accounts.Role.TEACHER);
        accounts.create(student,"Synthetic-pass-123",Accounts.Role.STUDENT);
        accounts.create(outsider,"Synthetic-pass-123",Accounts.Role.STUDENT);
        UUID category=catalog.createCategory(admin,null,"Teaching "+s);
        UUID course=catalog.create(teacher,new CourseInput("Course "+s,"Synthetic",category,CourseInput.Difficulty.FOUNDATION,30,0));
        UUID lesson=catalog.addLesson(teacher,course,0,1,"Study","Synthetic lesson",false);
        catalog.submit(teacher,course,1);catalog.decide(admin,course,2,true);
        UUID first=classroom.createClass(admin,course,teacher,"Morning");
        UUID second=classroom.createClass(admin,course,teacher,"Evening");
        var member=classroom.place(admin,first,student);
        assertEquals(member.id(),classroom.place(admin,first,student).id());
        assertEquals(lesson,studies.lesson(student,course,lesson).id());
        assertThrows(ResponseStatusException.class,()->classroom.members(otherTeacher,first));
        UUID assignment=classroom.createTask(teacher,first,"Practice","Original assignment",OffsetDateTime.now().plusHours(1),true,List.of());
        assertThrows(ResponseStatusException.class,()->classroom.save(outsider,assignment,"work",-1,true,List.of()));
        var sub=classroom.save(student,assignment,"my work",-1,true,List.of());
        assertEquals(sub.id(),classroom.save(student,assignment,"my work",-1,true,List.of()).id());
        classroom.grade(teacher,assignment,sub.id(),90,"feedback",false);
        assertNull(classroom.own(student,assignment).score());
        classroom.grade(teacher,assignment,sub.id(),90,"feedback",true);
        assertEquals(90,classroom.own(student,assignment).score());
        assertEquals("Morning",classroom.history(student).getFirst().classTitle());
        assertTrue(classroom.history(outsider).isEmpty());
        classroom.place(admin,second,student);
        assertThrows(ResponseStatusException.class,()->classroom.tasks(student,first));
        assertEquals(90,classroom.own(student,assignment).score());
        assertEquals("Morning",classroom.history(student).getFirst().classTitle());
        assertTrue(classroom.history(outsider).isEmpty());
        assertEquals(lesson,studies.lesson(student,course,lesson).id());
        UUID exam=classroom.createTask(teacher,second,"Quiz","Pick one",OffsetDateTime.now().plusHours(1),false,
            List.of(new Classroom.QuestionInput("Two plus two?","Three","Four","Five","Six","B")));
        UUID question=classroom.questions(student,exam).getFirst().id();
        var draft=classroom.save(student,exam,"",-1,false,List.of(new Classroom.Answer(question,"A")));
        assertEquals("A",classroom.answers(student,exam).getFirst().chosen());
        var result=classroom.save(student,exam,"",draft.revision(),true,List.of(new Classroom.Answer(question,"B")));
        assertNull(result.score());
        assertThrows(ResponseStatusException.class,()->classroom.examReview(student,exam));
        classroom.grade(teacher,exam,result.id(),0,"reviewed",true);
        assertEquals(100,classroom.own(student,exam).score());
        assertTrue(classroom.examReview(student,exam).getFirst().correctAnswer());
        assertThrows(ResponseStatusException.class,()->classroom.save(student,exam,"",result.revision(),true,List.of(new Classroom.Answer(question,"A"))));
        assertThrows(ResponseStatusException.class,()->classroom.answers(outsider,exam));
        String invalidTitle="Rollback " +s;
        assertThrows(ResponseStatusException.class,()->classroom.createTask(teacher,second,invalidTitle,"Synthetic invalid exam",OffsetDateTime.now().plusHours(1),false,
            List.of(new Classroom.QuestionInput("Valid","A","B","C","D","A"),new Classroom.QuestionInput("Invalid","","B","C","D","A"))));
        assertFalse(db.sql("SELECT EXISTS(SELECT 1 FROM teaching_task WHERE cohort_id=:c AND title=:t)").param("c",second).param("t",invalidTitle).query(Boolean.class).single());
        UUID expiring=classroom.createTask(teacher,second,"Expiring task","Synthetic deadline",OffsetDateTime.now().plusHours(1),true,List.of());
        db.sql("UPDATE teaching_task SET due_at=CURRENT_TIMESTAMP-INTERVAL '1 minute' WHERE id=:id").param("id",expiring).update();
        assertThrows(ResponseStatusException.class,()->classroom.save(student,expiring,"Late",-1,true,List.of()));
        classroom.extendTask(teacher,expiring,OffsetDateTime.now().plusHours(2));
        var late=classroom.save(student,expiring,"Allowed late submission",-1,true,List.of());
        classroom.withdrawTask(teacher,expiring);
        assertThrows(ResponseStatusException.class,()->classroom.save(student,expiring,"No longer allowed",late.revision(),true,List.of()));
        assertEquals("Allowed late submission",classroom.own(student,expiring).body());
    }
}
