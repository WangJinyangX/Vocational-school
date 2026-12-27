package dev.vocschool;
import dev.vocschool.catalog.*;
import dev.vocschool.identity.Accounts;
import dev.vocschool.learning.Studies;
import dev.vocschool.media.MediaStore;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.server.ResponseStatusException;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.*;
import java.util.concurrent.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@EnabledIfEnvironmentVariable(named="VOC_INTEGRATION_DATABASE",matches="true")
class ImportedIdentityMediaTest {
    @Autowired Accounts accounts;
    @Autowired CatalogService catalog;
    @Autowired MediaStore media;
    @Autowired Studies studies;
    @Autowired JdbcClient db;
    @Autowired MockMvc http;
    @Autowired PasswordEncoder encoder;
    @Value("${MEDIA_ROOT:.local/media-store}") String mediaRoot;
    private static final String PASSWORD="Synthetic-pass-123";
    private MockHttpSession login(String identity) throws Exception {
        var result=http.perform(post("/api/session").with(csrf()).param("username",identity).param("password",PASSWORD))
            .andExpect(status().isNoContent()).andReturn();
        var session=(MockHttpSession)result.getRequest().getSession(false);
        assertNotNull(session);return session;
    }
    @Test void importedPhoneAliasUsesCanonicalPrincipalAndRetainsCredentialAndDisablement()throws Exception{
        String suffix=UUID.randomUUID().toString().substring(0,8),admin="admin-"+suffix,learner="learner-"+suffix,other="other-"+suffix;
        accounts.create(admin,PASSWORD,Accounts.Role.ADMIN);
        UUID user=accounts.create(learner,PASSWORD,Accounts.Role.STUDENT);
        UUID another=accounts.create(other,PASSWORD,Accounts.Role.STUDENT);
        String phone="199"+String.format(Locale.ROOT,"%08d",Math.floorMod(suffix.hashCode(),100_000_000));
        // Synthetic samples of each valid BCrypt version; no historical user hash or password is used.
        for(var version:BCryptPasswordEncoder.BCryptVersion.values())
            assertTrue(encoder.matches(PASSWORD,new BCryptPasswordEncoder(version,4).encode(PASSWORD)));
        db.sql("INSERT INTO account_profile(account_id,display_name,phone) VALUES(:id,:name,:phone)")
          .param("id",user).param("name","Synthetic user").param("phone",phone).update();
        assertEquals(409,assertThrows(ResponseStatusException.class,
            ()->accounts.create(phone,PASSWORD,Accounts.Role.STUDENT)).getStatusCode().value());
        assertThrows(DataIntegrityViolationException.class,()->db.sql("INSERT INTO account_profile(account_id,phone) VALUES(:id,:phone)")
            .param("id",another).param("phone",phone).update());
        MockHttpSession session=login(phone);
        http.perform(get("/api/me").session(session)).andExpect(status().isOk()).andExpect(jsonPath("$.username").value(learner));
        http.perform(get("/api/me/profile").session(session)).andExpect(status().isOk()).andExpect(jsonPath("$.phone").value(phone));
        http.perform(get("/api/admin/accounts/"+user+"/profile").session(session)).andExpect(status().isForbidden());
        http.perform(get("/api/admin/accounts/"+user+"/profile").session(login(admin))).andExpect(status().isOk())
            .andExpect(jsonPath("$.phone").value(phone.substring(0,3)+"****"+phone.substring(7)));
        accounts.setActive(admin,user,false);
        http.perform(get("/api/me").session(session)).andExpect(status().isUnauthorized());
        http.perform(post("/api/session").with(csrf()).param("username",phone).param("password",PASSWORD)).andExpect(status().isUnauthorized());
    }
    @Test void sameUsernamePhoneAndConcurrentCrossAccountClaimsAreUnambiguous()throws Exception{
        String suffix=UUID.randomUUID().toString().substring(0,8);
        String same="198"+String.format(Locale.ROOT,"%08d",Math.floorMod(suffix.hashCode(),100_000_000));
        UUID id=accounts.create(same,PASSWORD,Accounts.Role.STUDENT);
        db.sql("INSERT INTO account_profile(account_id,phone) VALUES(:id,:phone)").param("id",id).param("phone",same).update();
        http.perform(get("/api/me").session(login(same))).andExpect(status().isOk()).andExpect(jsonPath("$.username").value(same));
        assertThrows(DataIntegrityViolationException.class,()->db.sql("UPDATE account SET username=:next WHERE id=:id")
            .param("next","renamed-"+suffix).param("id",id).update());
        UUID claimant=accounts.create("claimant-"+suffix,PASSWORD,Accounts.Role.STUDENT);
        String shared="197"+String.format(Locale.ROOT,"%08d",Math.floorMod(suffix.hashCode(),100_000_000));
        var start=new CountDownLatch(1);
        try(var pool=Executors.newFixedThreadPool(2)){
            var username=pool.submit(()->{start.await();try{accounts.create(shared,PASSWORD,Accounts.Role.STUDENT);return true;}
                catch(ResponseStatusException e){assertEquals(409,e.getStatusCode().value());return false;}});
            var phone=pool.submit(()->{start.await();try{db.sql("INSERT INTO account_profile(account_id,phone) VALUES(:id,:phone)")
                .param("id",claimant).param("phone",shared).update();return true;}
                catch(DataIntegrityViolationException e){return false;}});
            start.countDown();
            assertNotEquals(username.get(20,TimeUnit.SECONDS),phone.get(20,TimeUnit.SECONDS));
        }
        assertEquals(1,db.sql("SELECT count(*) FROM account_login_identifier WHERE identifier=:i").param("i",shared).query(Integer.class).single());
    }
    @org.junit.jupiter.api.io.TempDir Path fixtures;
    private Path fixture(String generator,String format)throws Exception{
        Path path=Files.createTempFile(fixtures,"vocschool-import-visual-",format.equals("MP4")?".mp4":".webm");
        var command=new ArrayList<>(List.of(generator,"-nostdin","-v","error","-y","-f","lavfi","-i",
            "color=c=blue:s=160x120:r=10:d=4","-an","-c:v",format.equals("MP4")?"libx264":"libvpx",
            "-threads","1","-pix_fmt","yuv420p",path.toString()));
        var proc=new ProcessBuilder(command).redirectErrorStream(true).start();
        try{assertTrue(proc.waitFor(30,TimeUnit.SECONDS));assertEquals(0,proc.exitValue());}
        finally{if(proc.isAlive())proc.destroyForcibly();}
        return path;
    }
    private UUID imported(UUID owner,UUID course,UUID lesson,byte[] bytes,String format)throws Exception{
        UUID id=UUID.randomUUID();
        String sha=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        Path dir=Path.of(mediaRoot).toAbsolutePath().normalize().resolve(id.toString());
        Files.createDirectories(dir);
        Files.write(dir.resolve(format.equals("MP4")?"complete.mp4":"complete.webm"),bytes,StandardOpenOption.CREATE_NEW);
        db.sql("""
          INSERT INTO media_asset(id,course_id,created_by,duration_seconds,full_sha256,full_bytes,full_format,imported)
          VALUES(:id,:course,:owner,4,:sha,:bytes,:format,TRUE)
          """).param("id",id).param("course",course).param("owner",owner).param("sha",sha)
            .param("bytes",bytes.length).param("format",format).update();
        db.sql("UPDATE draft_lesson SET media_id=:id WHERE course_id=:c AND id=:l")
            .param("id",id).param("c",course).param("l",lesson).update();return id;
    }
    @Test void importedOriginalTypesRangePrivacyAndExpiryAreEnforcedWithoutPreviewFallback()throws Exception{
        String generator=System.getenv("VOC_TEST_FIXTURE_FFMPEG");
        assumeTrue(generator!=null&&!generator.isBlank(),"Verified host-only fixture generator required");
        Path mp4=fixture(generator,"MP4"),webm=fixture(generator,"WEBM");
        try{
            String suffix=UUID.randomUUID().toString().substring(0,8),admin="admin-"+suffix,teacher="teacher-"+suffix,
                student="student-"+suffix,other="other-"+suffix;
            accounts.create(admin,PASSWORD,Accounts.Role.ADMIN);
            UUID owner=accounts.create(teacher,PASSWORD,Accounts.Role.TEACHER),learner=accounts.create(student,PASSWORD,Accounts.Role.STUDENT);
            accounts.create(other,PASSWORD,Accounts.Role.STUDENT);
            UUID category=catalog.createCategory(admin,null,"Synthetic imported media "+suffix);
            UUID course=catalog.create(teacher,new CourseInput("Original owned media "+suffix,"Synthetic visual fixtures",category,CourseInput.Difficulty.FOUNDATION,2,0));
            UUID l1=catalog.addLesson(teacher,course,0,1,"MP4","Original synthetic fixture",true);
            UUID l2=catalog.addLesson(teacher,course,1,2,"WebM","Original synthetic fixture",false);
            byte[] a=Files.readAllBytes(mp4),b=Files.readAllBytes(webm);
            UUID asset1=imported(owner,course,l1,a,"MP4"),asset2=imported(owner,course,l2,b,"WEBM");
            assertThrows(DataIntegrityViolationException.class,()->db.sql("UPDATE media_asset SET full_format='BAD' WHERE id=:id")
                .param("id",asset1).update());
            assertThrows(DataIntegrityViolationException.class,()->db.sql("UPDATE media_asset SET preview_bytes=1 WHERE id=:id")
                .param("id",asset2).update());
            catalog.submit(teacher,course,2);catalog.decide(admin,course,3,true);
            db.sql("""
              INSERT INTO entitlement(id,learner_id,course_id,source_kind,source_id,expires_at)
              VALUES(:id,:u,:c,'MIGRATION',:src,CURRENT_TIMESTAMP + interval '1 day')
              """).param("id",UUID.randomUUID()).param("u",learner).param("c",course).param("src",UUID.randomUUID()).update();
            MockHttpSession session=login(student),otherSession=login(other);
            String base="/api/study/"+course+"/";
            http.perform(get(base+l1+"/media").session(session)).andExpect(status().isOk())
                .andExpect(content().contentType("video/mp4")).andExpect(content().bytes(a));
            http.perform(get(base+l2+"/media").session(session)).andExpect(status().isOk())
                .andExpect(content().contentType("video/webm")).andExpect(content().bytes(b));
            http.perform(get(base+l2+"/media").session(session).header("Range","bytes=0-31"))
                .andExpect(status().isPartialContent()).andExpect(header().string("Content-Range","bytes 0-31/"+b.length))
                .andExpect(content().bytes(Arrays.copyOf(b,32)));
            http.perform(get("/api/catalog/"+course+"/preview/"+l1+"/media")).andExpect(status().isNotFound());
            http.perform(get("/api/catalog/"+course+"/preview/"+l2+"/media")).andExpect(status().isNotFound());
            http.perform(get(base+l1+"/media").session(otherSession)).andExpect(status().isNotFound());
            assertTrue(studies.center(student).stream().anyMatch(x->x.course().equals(course)));
            Path full=media.resource(student,course,l1,false).getFile().toPath();
            Files.write(full,new byte[]{1,2,3},StandardOpenOption.TRUNCATE_EXISTING);
            try{http.perform(get(base+l1+"/media").session(session)).andExpect(status().isGone());}
            finally{Files.write(full,a,StandardOpenOption.TRUNCATE_EXISTING);}
            // Actual directory-symlink negative case on Linux. Windows may restrict
            // symlink creation for a normal test user; final container acceptance
            // independently exercises the no-follow boundary.
            if(!System.getProperty("os.name","").toLowerCase(Locale.ROOT).contains("windows")){
                Path directory=full.getParent(),held=directory.resolveSibling(directory.getFileName()+"-held");
                Files.move(directory,held);
                try{
                    Files.createSymbolicLink(directory,held);
                    http.perform(get(base+l1+"/media").session(session)).andExpect(status().isGone());
                }finally{
                    if(Files.isSymbolicLink(directory))Files.delete(directory);
                    Files.move(held,directory);
                }
            }
            db.sql("UPDATE entitlement SET expires_at=CURRENT_TIMESTAMP - interval '1 second' WHERE learner_id=:u AND course_id=:c")
                .param("u",learner).param("c",course).update();
            assertFalse(studies.center(student).stream().anyMatch(x->x.course().equals(course)));
            assertThrows(ResponseStatusException.class,()->studies.lesson(student,course,l1));
            http.perform(get(base+l2+"/media").session(session)).andExpect(status().isNotFound());
            assertThrows(DataIntegrityViolationException.class,()->db.sql("""
                INSERT INTO entitlement(id,learner_id,course_id,source_kind,source_id)
                VALUES(:id,:u,:c,'MIGRATION',:s)
                """).param("id",UUID.randomUUID()).param("u",learner).param("c",course).param("s",UUID.randomUUID()).update());
        }finally{Files.deleteIfExists(mp4);Files.deleteIfExists(webm);}
    }
}
