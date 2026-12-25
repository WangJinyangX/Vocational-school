package dev.vocschool;

import com.jayway.jsonpath.JsonPath;
import dev.vocschool.identity.Accounts;
import dev.vocschool.identity.PasswordRecovery;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.server.ResponseStatusException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.UUID;
import java.util.concurrent.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@EnabledIfEnvironmentVariable(named="VOC_INTEGRATION_DATABASE",matches="true")
class PasswordRecoveryPersistenceTest {
    @Autowired Accounts accounts;
    @Autowired PasswordRecovery recovery;
    @Autowired JdbcClient db;
    @Autowired MockMvc http;
    private static final String ORIGINAL="Synthetic-pass-123", NEXT="Synthetic-next-456";
    record Users(String admin,String student,String teacher,UUID adminId,UUID studentId,UUID teacherId){}
    private Users users(){
        var suffix=UUID.randomUUID().toString().substring(0,8);
        String admin="recover-admin-"+suffix,student="recover-student-"+suffix,teacher="recover-teacher-"+suffix;
        return new Users(admin,student,teacher,accounts.create(admin,ORIGINAL,Accounts.Role.ADMIN),
            accounts.create(student,ORIGINAL,Accounts.Role.STUDENT),accounts.create(teacher,ORIGINAL,Accounts.Role.TEACHER));
    }
    private MockHttpSession login(String username,String password)throws Exception{
        var r=http.perform(post("/api/session").with(csrf()).param("username",username).param("password",password))
            .andExpect(status().isNoContent()).andReturn();
        var session=(MockHttpSession)r.getRequest().getSession(false);assertNotNull(session);return session;
    }
    private String path(UUID id){return "/api/admin/accounts/"+id+"/password-recovery";}
    private String issueBody(String current,boolean verified){return "{\"current\":\""+current+"\",\"identityVerified\":"+verified+"}";}
    private String completeBody(String code,String next){return "{\"code\":\""+code+"\",\"next\":\""+next+"\"}";}
    private String issue(MockHttpSession session,UUID id)throws Exception{
        String response=http.perform(post(path(id)).session(session).with(csrf()).contentType(MediaType.APPLICATION_JSON)
            .content(issueBody(ORIGINAL,true))).andExpect(status().isOk())
            .andExpect(header().string("Cache-Control",org.hamcrest.Matchers.containsString("no-store")))
            .andExpect(jsonPath("$.expiresAt").exists()).andReturn().getResponse().getContentAsString();
        String code=JsonPath.read(response,"$.code");assertEquals(43,code.length());return code;
    }
    private void complete(String code,String next,int expected)throws Exception{
        http.perform(post("/api/password-recovery/complete").with(csrf()).contentType(MediaType.APPLICATION_JSON)
            .content(completeBody(code,next))).andExpect(status().is(expected));
    }
    private String digest(String code)throws Exception{
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(code.getBytes(StandardCharsets.UTF_8)));
    }
    @Test void verifiedAdministratorIssuesAndOwnerRecoversWithSessionInvalidation()throws Exception{
        Users u=users();MockHttpSession admin=login(u.admin(),ORIGINAL),prior=login(u.student(),ORIGINAL);
        String code=issue(admin,u.studentId());
        assertEquals(1,db.sql("SELECT count(*) FROM password_recovery WHERE account_id=:id AND code_digest=:d AND issued_by=:admin AND expires_at>issued_at")
            .param("id",u.studentId()).param("d",digest(code)).param("admin",u.adminId()).query(Integer.class).single());
        complete(code,NEXT,204);
        http.perform(get("/api/me").session(prior)).andExpect(status().isUnauthorized());
        http.perform(post("/api/session").with(csrf()).param("username",u.student()).param("password",ORIGINAL)).andExpect(status().isUnauthorized());
        http.perform(get("/api/me").session(login(u.student(),NEXT))).andExpect(status().isOk());
        assertEquals(1L,accounts.find(u.student()).authVersion());
        complete(code,"Another-synthetic-pass",400);
    }
    @Test void issuanceRequiresAdminCurrentPasswordAttestationAndActiveNonAdminTarget()throws Exception{
        Users u=users();MockHttpSession admin=login(u.admin(),ORIGINAL),student=login(u.student(),ORIGINAL),teacher=login(u.teacher(),ORIGINAL);
        for(MockHttpSession session:new MockHttpSession[]{student,teacher}){
            http.perform(post(path(u.studentId())).session(session).with(csrf()).contentType(MediaType.APPLICATION_JSON)
                .content(issueBody(ORIGINAL,true))).andExpect(status().isForbidden());
        }
        http.perform(post(path(u.studentId())).with(csrf()).contentType(MediaType.APPLICATION_JSON)
            .content(issueBody(ORIGINAL,true))).andExpect(status().isUnauthorized());
        http.perform(post(path(u.studentId())).session(admin).with(csrf()).contentType(MediaType.APPLICATION_JSON)
            .content(issueBody("wrong-synthetic",true))).andExpect(status().isForbidden());
        http.perform(post(path(u.studentId())).session(admin).with(csrf()).contentType(MediaType.APPLICATION_JSON)
            .content(issueBody(ORIGINAL,false))).andExpect(status().isForbidden());
        http.perform(post(path(u.adminId())).session(admin).with(csrf()).contentType(MediaType.APPLICATION_JSON)
            .content(issueBody(ORIGINAL,true))).andExpect(status().isForbidden());
        accounts.setActive(u.admin(),u.teacherId(),false);
        http.perform(post(path(u.teacherId())).session(admin).with(csrf()).contentType(MediaType.APPLICATION_JSON)
            .content(issueBody(ORIGINAL,true))).andExpect(status().isForbidden());
        assertEquals(0,db.sql("SELECT count(*) FROM password_recovery WHERE issued_by=:id").param("id",u.adminId()).query(Integer.class).single());
    }
    @Test void expiredRevokedAndVersionChangedCodesCannotChangeCredentials()throws Exception{
        Users u=users();MockHttpSession admin=login(u.admin(),ORIGINAL);
        String expired=issue(admin,u.studentId());
        db.sql("UPDATE password_recovery SET issued_at=CURRENT_TIMESTAMP-INTERVAL '20 minutes',expires_at=CURRENT_TIMESTAMP-INTERVAL '5 minutes' WHERE code_digest=:d")
            .param("d",digest(expired)).update();
        complete(expired,NEXT,400);
        String prior=issue(admin,u.studentId()), latest=issue(admin,u.studentId());
        complete(prior,NEXT,400);
        complete(latest,"short",400);
        accounts.changePassword(u.student(),ORIGINAL,NEXT);
        complete(latest,"Other-synthetic-123",400);
        String disabled=issue(admin,u.studentId());accounts.setActive(u.admin(),u.studentId(),false);
        complete(disabled,"Other-synthetic-123",400);
        accounts.setActive(u.admin(),u.studentId(),true);
        complete(disabled,"Other-synthetic-123",400);
        http.perform(get("/api/me").session(login(u.student(),NEXT))).andExpect(status().isOk());
    }
    @Test void concurrentRedemptionConsumesExactlyOneCodeAndCsrfStillRequired()throws Exception{
        Users u=users();String code=issue(login(u.admin(),ORIGINAL),u.studentId());
        http.perform(post("/api/password-recovery/complete").contentType(MediaType.APPLICATION_JSON)
            .content(completeBody(code,NEXT))).andExpect(status().isForbidden());
        CountDownLatch start=new CountDownLatch(1);
        try(var pool=Executors.newFixedThreadPool(2)){
            Callable<Boolean> task=()->{start.await();try{recovery.complete(code,NEXT);return true;}
                catch(ResponseStatusException e){assertEquals(400,e.getStatusCode().value());return false;}};
            var a=pool.submit(task);var b=pool.submit(task);start.countDown();
            assertNotEquals(a.get(20,TimeUnit.SECONDS),b.get(20,TimeUnit.SECONDS));
        }
        assertEquals(1L,accounts.find(u.student()).authVersion());
        http.perform(get("/api/me").session(login(u.student(),NEXT))).andExpect(status().isOk());
    }
}
