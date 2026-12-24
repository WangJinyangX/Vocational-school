package dev.vocschool;
import dev.vocschool.identity.Accounts;
import dev.vocschool.operations.Operations;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.test.web.servlet.MockMvc;
import java.util.UUID;
import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@EnabledIfEnvironmentVariable(named="VOC_INTEGRATION_DATABASE",matches="true")
class OperationsPersistenceTest {
    @Autowired Accounts accounts;
    @Autowired Operations operations;
    @Autowired MockMvc http;
    @Test void sessionInvalidationRewardsAndSyntheticRetry()throws Exception{
        String suffix=UUID.randomUUID().toString().substring(0,8);
        String admin="admin-"+suffix,student="student-"+suffix;
        accounts.create(admin,"Synthetic-pass-123",Accounts.Role.ADMIN);
        UUID u=accounts.create(student,"Synthetic-pass-123",Accounts.Role.STUDENT);
        assertEquals(5,operations.checkIn(student).points());
        assertEquals(5,operations.checkIn(student).points());
        UUID source=UUID.randomUUID();
        operations.enqueue(u,"TEST",source,"Synthetic test notice");
        operations.enqueue(u,"TEST",source,"Synthetic duplicate");
        assertTrue(operations.inbox(student).isEmpty());
        assertTrue(operations.dispatch(admin,true)>0);
        assertTrue(operations.inbox(student).isEmpty());
        assertTrue(operations.dispatch(admin,false)>0);
        var inbox=operations.inbox(student);
        assertEquals(1,inbox.size());assertEquals(2,inbox.getFirst().attempts());
        var result=http.perform(post("/api/session").with(csrf()).param("username",student).param("password","Synthetic-pass-123"))
            .andExpect(status().isNoContent()).andReturn();
        var session=(org.springframework.mock.web.MockHttpSession)result.getRequest().getSession(false);
        assertNotNull(session);
        http.perform(get("/api/me").session(session)).andExpect(status().isOk());
        accounts.setActive(admin,u,false);
        http.perform(get("/api/me").session(session)).andExpect(status().isUnauthorized());
        accounts.setActive(admin,u,true);
        assertTrue(accounts.find(student).active());
    }
}
