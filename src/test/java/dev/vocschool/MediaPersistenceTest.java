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
    private static String probe(String ffprobe,Path file,String... options)throws Exception{
        List<String> args=new ArrayList<>(List.of(ffprobe,"-v","error"));
        args.addAll(List.of(options));args.add(file.toString());
        Process p=new ProcessBuilder(args).redirectErrorStream(true).start();
        try{assertTrue(p.waitFor(10,TimeUnit.SECONDS));assertEquals(0,p.exitValue());
            return new String(p.getInputStream().readAllBytes(),java.nio.charset.StandardCharsets.UTF_8).strip();}
        finally{if(p.isAlive())p.destroyForcibly();}
    }
    @Test void syntheticSilentVideoDerivativeAndRefundAccess() throws Exception{
        String ffmpeg=System.getenv("FFMPEG_PATH"),probe=System.getenv("FFPROBE_PATH"),fixtureFfmpeg=System.getenv("VOC_TEST_FIXTURE_FFMPEG");
        assumeTrue(ffmpeg!=null&&!ffmpeg.isBlank()&&probe!=null&&!probe.isBlank()&&fixtureFfmpeg!=null&&!fixtureFfmpeg.isBlank(),
            "Separately verified application media tools and host-only fixture generator required");
        Path fixture=Files.createTempFile("vocschool-synthetic-", ".mp4");
        try{
            Process p=new ProcessBuilder(fixtureFfmpeg,"-nostdin","-v","error","-y","-f","lavfi","-i","color=c=green:s=320x240:r=10:d=8",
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
            for(Path video:List.of(complete.getFile().toPath(),preview.getFile().toPath())){
                assertEquals("h264",probe(probe,video,"-select_streams","v","-show_entries","stream=codec_name","-of","default=noprint_wrappers=1:nokey=1"));
                assertEquals("",probe(probe,video,"-select_streams","a","-show_entries","stream=codec_name","-of","default=noprint_wrappers=1:nokey=1"));
            }
            Process duration=new ProcessBuilder(probe,"-v","error","-show_entries","format=duration","-of","default=noprint_wrappers=1:nokey=1",preview.getFile().getAbsolutePath()).redirectErrorStream(true).start();
            String output=new String(duration.getInputStream().readAllBytes(),java.nio.charset.StandardCharsets.UTF_8).strip();
            assertTrue(duration.waitFor(10,TimeUnit.SECONDS));assertEquals(0,duration.exitValue());assertTrue(Double.parseDouble(output)<asset.durationSeconds());
            orders.transition(student,order.id(),UUID.randomUUID(),"REFUND");
            assertThrows(ResponseStatusException.class,()->media.resource(student,c,l,false));
        }finally{Files.deleteIfExists(fixture);}
    }
    @Test void optionalSilentAudioRespectsVideoDurationAndMetadata()throws Exception{
        String ffmpeg=System.getenv("FFMPEG_PATH"),ffprobe=System.getenv("FFPROBE_PATH"),fixtureFfmpeg=System.getenv("VOC_TEST_FIXTURE_FFMPEG");
        assumeTrue(ffmpeg!=null&&!ffmpeg.isBlank()&&ffprobe!=null&&!ffprobe.isBlank()&&fixtureFfmpeg!=null&&!fixtureFfmpeg.isBlank(),
            "Separately verified application media tools and host-only fixture generator required");
        for(int audioSeconds:List.of(2,12)){
            Path fixture=Files.createTempFile("vocschool-silent-track-", ".mp4");
            String marker="合成中文课程标记"+audioSeconds;
            try{
                // Zero-valued audio samples, no speech or music; a shorter or longer audio stream than the picture.
                Process p=new ProcessBuilder(fixtureFfmpeg,"-nostdin","-v","error","-y","-f","lavfi","-i","color=c=green:s=320x240:r=10:d=8",
                    "-f","lavfi","-i","anullsrc=r=48000:cl=stereo:d="+audioSeconds,"-c:v",audioSeconds==2?"libx264":"mpeg4",
                    "-threads","1","-pix_fmt","yuv420p","-c:a","aac","-metadata","title="+marker,"-metadata:s:a:0","title="+marker,fixture.toString())
                    .redirectErrorStream(true).start();
                try{assertTrue(p.waitFor(30,TimeUnit.SECONDS));assertEquals(0,p.exitValue());}finally{if(p.isAlive())p.destroyForcibly();}
                assertTrue(probe(ffprobe,fixture,"-show_entries","format_tags=title","-of","default=noprint_wrappers=1:nokey=1").contains(marker));
                String suffix=UUID.randomUUID().toString().substring(0,8),admin="admin-"+suffix,teacher="teacher-"+suffix,student="student-"+suffix;
                accounts.create(admin,"Synthetic-pass-123",Accounts.Role.ADMIN);
                accounts.create(teacher,"Synthetic-pass-123",Accounts.Role.TEACHER);
                accounts.create(student,"Synthetic-pass-123",Accounts.Role.STUDENT);
                UUID cat=catalog.createCategory(admin,null,"Synthetic audio "+suffix);
                UUID course=catalog.create(teacher,new CourseInput("Media "+suffix,"Synthetic silent-track fixture",cat,CourseInput.Difficulty.FOUNDATION,2,0));
                UUID lesson=catalog.addLesson(teacher,course,0,1,"Preview","Synthetic explanation",true);
                var asset=media.upload(teacher,course,lesson,1,new MockMultipartFile("file","synthetic.mp4","video/mp4",Files.readAllBytes(fixture)));
                assertEquals(8,asset.durationSeconds());
                catalog.submit(teacher,course,2);catalog.decide(admin,course,3,true);
                var order=orders.quote(student,course,"media-"+suffix);orders.transition(student,order.id(),UUID.randomUUID(),"PAY");
                Path full=media.resource(student,course,lesson,false).getFile().toPath(),preview=media.resource(null,course,lesson,true).getFile().toPath();
                for(Path output:List.of(full,preview)){
                    assertEquals("h264",probe(ffprobe,output,"-select_streams","v","-show_entries","stream=codec_name","-of","default=noprint_wrappers=1:nokey=1"));
                    assertEquals("aac",probe(ffprobe,output,"-select_streams","a","-show_entries","stream=codec_name","-of","default=noprint_wrappers=1:nokey=1"));
                    assertFalse(probe(ffprobe,output,"-show_entries","format_tags:stream_tags","-of","json").contains(marker));
                }
                double fullDuration=Double.parseDouble(probe(ffprobe,full,"-show_entries","format=duration","-of","default=noprint_wrappers=1:nokey=1"));
                double previewDuration=Double.parseDouble(probe(ffprobe,preview,"-show_entries","format=duration","-of","default=noprint_wrappers=1:nokey=1"));
                assertTrue(Math.abs(fullDuration-8)<=0.5);assertTrue(previewDuration<=2.5&&previewDuration<fullDuration);
            }finally{Files.deleteIfExists(fixture);}
        }
    }
}
