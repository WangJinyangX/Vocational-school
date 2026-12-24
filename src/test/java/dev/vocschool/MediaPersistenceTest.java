package dev.vocschool;
import dev.vocschool.catalog.*;
import dev.vocschool.identity.Accounts;
import dev.vocschool.commerce.Orders;
import dev.vocschool.media.MediaStore;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.web.server.ResponseStatusException;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.TimeUnit;
import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

@SpringBootTest
@EnabledIfEnvironmentVariable(named="VOC_INTEGRATION_DATABASE",matches="true")
class MediaPersistenceTest {
    @Autowired Accounts accounts;
    @Autowired CatalogService catalog;
    @Autowired Orders orders;
    @Autowired MediaStore media;
    @Test void syntheticSilentVideoDerivativeAndRefundAccess() throws Exception{
        String ffmpeg=System.getenv("FFMPEG_PATH"),probe=System.getenv("FFPROBE_PATH");
        assumeTrue(ffmpeg!=null&&!ffmpeg.isBlank()&&probe!=null&&!probe.isBlank(),"Separately verified external media executables required");
        Path fixture=Files.createTempFile("vocschool-synthetic-", ".mp4");
        try{
            Process p=new ProcessBuilder(ffmpeg,"-nostdin","-v","error","-y","-f","lavfi","-i","color=c=green:s=320x240:r=10:d=8",
                "-an","-c:v","libx264","-threads","1","-pix_fmt","yuv420p",fixture.toString()).redirectErrorStream(true).start();
            assertTrue(p.waitFor(30,TimeUnit.SECONDS));assertEquals(0,p.exitValue());
            String suffix=UUID.randomUUID().toString().substring(0,8);
            String admin="admin-"+suffix,teacher="teacher-"+suffix,student="student-"+suffix;
            accounts.create(admin,"Synthetic-pass-123",Accounts.Role.ADMIN);
            accounts.create(teacher,"Synthetic-pass-123",Accounts.Role.TEACHER);
            accounts.create(student,"Synthetic-pass-123",Accounts.Role.STUDENT);
            UUID cat=catalog.createCategory(admin,null,"Synthetic media "+suffix);
            UUID c=catalog.create(teacher,new CourseInput("Media "+suffix,"Synthetic visual fixture",cat,CourseInput.Difficulty.FOUNDATION,2,0));
            UUID l=catalog.addLesson(teacher,c,0,1,"Preview","Synthetic explanation",true);
            assertThrows(ResponseStatusException.class,()->media.upload(student,c,l,1,new MockMultipartFile("file","x.mp4","video/mp4",new byte[]{1,2,3})));
            assertThrows(ResponseStatusException.class,()->media.upload(teacher,c,l,1,new MockMultipartFile("file","x.mp4","video/mp4",new byte[]{1,2,3})));
            var asset=media.upload(teacher,c,l,1,new MockMultipartFile("file","synthetic.mp4","video/mp4",Files.readAllBytes(fixture)));
            assertEquals(8,asset.durationSeconds());
            assertTrue(asset.fullBytes()>0);assertTrue(asset.previewBytes()>0);
            catalog.submit(teacher,c,2);catalog.decide(admin,c,3,true);
            var preview=media.resource(null,c,l,true);assertTrue(preview.exists());assertTrue(preview.contentLength()>0);
            Path previewPath=preview.getFile().toPath(),held=previewPath.resolveSibling("preview-test-hold.mp4");
            Files.move(previewPath,held);
            try{assertThrows(ResponseStatusException.class,()->media.resource(null,c,l,true));}
            finally{Files.move(held,previewPath);}
            assertTrue(media.resource(null,c,l,true).exists());
            assertThrows(ResponseStatusException.class,()->media.resource(student,c,l,false));
            var order=orders.quote(student,c,"media-"+suffix);
            orders.transition(student,order.id(),UUID.randomUUID(),"PAY");
            var complete=media.resource(student,c,l,false);assertTrue(complete.exists());
            Process duration=new ProcessBuilder(probe,"-v","error","-show_entries","format=duration","-of","default=noprint_wrappers=1:nokey=1",preview.getFile().getAbsolutePath()).redirectErrorStream(true).start();
            String output=new String(duration.getInputStream().readAllBytes(),java.nio.charset.StandardCharsets.UTF_8).strip();
            assertTrue(duration.waitFor(10,TimeUnit.SECONDS));assertEquals(0,duration.exitValue());assertTrue(Double.parseDouble(output)<asset.durationSeconds());
            orders.transition(student,order.id(),UUID.randomUUID(),"REFUND");
            assertThrows(ResponseStatusException.class,()->media.resource(student,c,l,false));
        }finally{Files.deleteIfExists(fixture);}
    }
}
