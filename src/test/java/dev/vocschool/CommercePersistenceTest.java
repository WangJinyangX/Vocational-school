package dev.vocschool;
import dev.vocschool.catalog.*;
import dev.vocschool.commerce.Orders;
import dev.vocschool.identity.Accounts;
import dev.vocschool.learning.Studies;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.web.server.ResponseStatusException;
import java.util.UUID;
import java.util.concurrent.*;
import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest
@EnabledIfEnvironmentVariable(named="VOC_INTEGRATION_DATABASE",matches="true")
class CommercePersistenceTest {
    @Autowired Accounts accounts;
    @Autowired CatalogService catalog;
    @Autowired Orders orders;
    @Autowired dev.vocschool.commerce.Offers offers;
    @Autowired Studies studies;
    @Autowired JdbcClient db;
    @Test void concurrentPaymentAndRefundPreserveDistinctEntitlements() throws Exception {
        String suffix=UUID.randomUUID().toString().substring(0,8);
        String admin="admin-"+suffix,teacher="teacher-"+suffix,student="student-"+suffix,other="other-"+suffix;
        accounts.create(admin,"Synthetic-pass-123",Accounts.Role.ADMIN);
        accounts.create(teacher,"Synthetic-pass-123",Accounts.Role.TEACHER);
        UUID studentId=accounts.create(student,"Synthetic-pass-123",Accounts.Role.STUDENT);
        accounts.create(other,"Synthetic-pass-123",Accounts.Role.STUDENT);
        UUID category=catalog.createCategory(admin,null,"Synthetic "+suffix);
        UUID c=catalog.create(teacher,new CourseInput("Test course "+suffix,"Synthetic",category,CourseInput.Difficulty.FOUNDATION,15,8900));
        UUID lesson=catalog.addLesson(teacher,c,0,1,"Introduction","Synthetic instructional content",false);
        catalog.submit(teacher,c,1);catalog.decide(admin,c,2,true);
        assertThrows(ResponseStatusException.class,()->studies.lesson(student,c,lesson));
        var order=orders.quote(student,c,"quote-"+suffix);assertEquals(8900,order.quotedMinor());
        String discountCode="OFF-"+suffix.toUpperCase(java.util.Locale.ROOT);
        offers.create(admin,new dev.vocschool.commerce.Offers.Offer(discountCode,c,500,java.time.OffsetDateTime.now().plusHours(1),true));
        var discounted=orders.quote(other,c,"discount-"+suffix,discountCode);
        assertEquals(8400,discounted.quotedMinor());assertEquals(8900,discounted.listMinor());assertEquals(500,discounted.discountMinor());
        offers.disable(admin,discountCode);
        assertEquals(8400,orders.quote(other,c,"discount-"+suffix,discountCode).quotedMinor());
        assertThrows(ResponseStatusException.class,()->orders.quote(other,c,"discount-"+suffix,null));
        assertEquals(order.id(),orders.quote(student,c,"quote-"+suffix).id());
        assertThrows(ResponseStatusException.class,()->orders.quote(student,c,"other-"+suffix));
        UUID payment=UUID.randomUUID();
        try(var pool=Executors.newFixedThreadPool(2)){
            var a=pool.submit(()->orders.transition(student,order.id(),payment,"PAY"));
            var b=pool.submit(()->orders.transition(student,order.id(),payment,"PAY"));
            assertEquals("PAID",a.get(15,TimeUnit.SECONDS).state());
            assertEquals("PAID",b.get(15,TimeUnit.SECONDS).state());
        }
        assertEquals(1L,db.sql("SELECT count(*) FROM entitlement WHERE source_kind='ORDER' AND source_id=:o")
            .param("o",order.id()).query(Long.class).single());
        assertEquals(1L,db.sql("SELECT count(*) FROM simulation_event WHERE order_id=:o").param("o",order.id()).query(Long.class).single());
        assertEquals(lesson,studies.lesson(student,c,lesson).id());
        assertEquals(1,studies.center(student).size());
        assertEquals(15,studies.center(student).getFirst().durationMinutes());
        assertThrows(ResponseStatusException.class,()->studies.lesson(other,c,lesson));
        assertEquals(0,studies.saveNote(student,c,lesson,"private", -1).revision());
        assertThrows(ResponseStatusException.class,()->studies.saveNote(student,c,lesson,"stale",-1));
        UUID heartbeat=UUID.randomUUID();
        assertEquals(0,studies.heartbeat(student,c,lesson,heartbeat,800,true).observedSeconds());
        assertEquals(800,studies.heartbeat(student,c,lesson,heartbeat,810,true).resumeSecond());
        // An independent synthetic class grant must survive refund of the order grant.
        db.sql("INSERT INTO entitlement(id,learner_id,course_id,source_kind,source_id) VALUES(:id,:u,:c,'CLASS',:s)")
            .param("id",UUID.randomUUID()).param("u",studentId).param("c",c).param("s",UUID.randomUUID()).update();
        UUID refund=UUID.randomUUID();
        assertEquals("REFUNDED",orders.transition(student,order.id(),refund,"REFUND").state());
        assertEquals("REFUNDED",orders.transition(student,order.id(),refund,"REFUND").state());
        assertEquals(lesson,studies.lesson(student,c,lesson).id());
        assertEquals(1,studies.center(student).size());
        assertEquals(15,studies.center(student).getFirst().durationMinutes());
        db.sql("UPDATE entitlement SET revoked_at=CURRENT_TIMESTAMP WHERE learner_id=:u AND source_kind='CLASS'")
            .param("u",studentId).update();
        assertThrows(ResponseStatusException.class,()->studies.lesson(student,c,lesson));
        assertThrows(ResponseStatusException.class,()->studies.note(student,c,lesson));
        UUID otherId=accounts.find(other).id(),conflictingGrant=UUID.randomUUID(),failedEvent=UUID.randomUUID();
        // Deliberately introduce a synthetic inconsistent preexisting grant to force failure after event/state writes.
        db.sql("INSERT INTO entitlement(id,learner_id,course_id,source_kind,source_id) VALUES(:id,:u,:c,'ORDER',:o)")
            .param("id",conflictingGrant).param("u",otherId).param("c",c).param("o",discounted.id()).update();
        assertThrows(org.springframework.dao.DataIntegrityViolationException.class,()->orders.transition(other,discounted.id(),failedEvent,"PAY"));
        assertEquals("PENDING",orders.mine(other).getFirst().state());
        assertEquals(0L,db.sql("SELECT count(*) FROM simulation_event WHERE id=:id").param("id",failedEvent).query(Long.class).single());
        db.sql("DELETE FROM entitlement WHERE id=:id").param("id",conflictingGrant).update();
    }
}
