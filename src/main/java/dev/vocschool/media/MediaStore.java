package dev.vocschool.media;

import dev.vocschool.identity.Accounts;
import dev.vocschool.identity.Accounts.Role;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.FileSystemResource;
import org.springframework.core.io.Resource;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;
import java.io.*;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.locks.ReentrantLock;

@Service
public class MediaStore {
    public record Asset(UUID id,int durationSeconds,long fullBytes,long previewBytes){}
    private record FileInfo(long bytes,String sha){}
    public record Delivery(Resource resource,MediaType contentType){}
    private enum FullFormat {
        MP4("complete.mp4","video/mp4"), WEBM("complete.webm","video/webm");
        final String file; final MediaType type;
        FullFormat(String file,String type){this.file=file;this.type=MediaType.parseMediaType(type);}
    }
    private record StoredMedia(UUID id,FileInfo file,FullFormat format){}
    private final JdbcClient db;
    private final TransactionTemplate tx;
    private final Accounts accounts;
    private final Path root;
    private final String ffmpeg,probe;
    private final ReentrantLock transcodeSlot=new ReentrantLock();
    public MediaStore(JdbcClient db,TransactionTemplate tx,Accounts accounts,
        @Value("${MEDIA_ROOT:.local/media-store}")String root,
        @Value("${FFMPEG_PATH:}")String ffmpeg,@Value("${FFPROBE_PATH:}")String probe){
        this.db=db;this.tx=tx;this.accounts=accounts;this.root=Path.of(root).toAbsolutePath().normalize();this.ffmpeg=ffmpeg;this.probe=probe;
    }
    private static ResponseStatusException fail(HttpStatus s,String message){return new ResponseStatusException(s,message);}
    private Path file(UUID id,String name){return root.resolve(id.toString()).resolve(name);}
    private static FileInfo info(Path p)throws IOException{
        try{
            var digest=MessageDigest.getInstance("SHA-256");
            try(var input=Files.newInputStream(p)){byte[] buf=new byte[65536];for(int n;(n=input.read(buf))!=-1;)digest.update(buf,0,n);}
            return new FileInfo(Files.size(p),HexFormat.of().formatHex(digest.digest()));
        }catch(java.security.NoSuchAlgorithmException e){throw new IllegalStateException(e);}
    }
    private String command(List<String> args)throws IOException{
        try(var executor=Executors.newVirtualThreadPerTaskExecutor()){
            Process process=new ProcessBuilder(args).redirectErrorStream(true).start();
            try{
                Future<byte[]> read=executor.submit(()->{
                    try(var stream=process.getInputStream()){return stream.readNBytes(32768);}
                });
                if(!process.waitFor(90,TimeUnit.SECONDS))throw fail(HttpStatus.UNPROCESSABLE_ENTITY,"Media processing timed out");
                if(process.exitValue()!=0)throw fail(HttpStatus.UNPROCESSABLE_ENTITY,"Media could not be decoded");
                return new String(read.get(5,TimeUnit.SECONDS),java.nio.charset.StandardCharsets.UTF_8).strip();
            }finally{
                // End the writer before closing the executor, which waits for the pipe reader.
                if(process.isAlive())process.destroyForcibly();
            }
        }catch(InterruptedException e){
            Thread.currentThread().interrupt();
            throw fail(HttpStatus.SERVICE_UNAVAILABLE,"Media processing interrupted");
        }catch(ExecutionException|TimeoutException e){
            throw fail(HttpStatus.UNPROCESSABLE_ENTITY,"Media processing output invalid");
        }
    }
    private double duration(Path p)throws IOException{
        String result=command(List.of(probe,"-v","error","-protocol_whitelist","file","-f","mov","-select_streams","v:0",
            "-show_entries","stream=duration","-of","default=noprint_wrappers=1:nokey=1",p.toString()));
        return validDuration(result);
    }
    private double containerDuration(Path p)throws IOException{
        String result=command(List.of(probe,"-v","error","-protocol_whitelist","file","-f","mov",
            "-show_entries","format=duration","-of","default=noprint_wrappers=1:nokey=1",p.toString()));
        return validDuration(result);
    }
    private double validDuration(String result){
        try{double d=Double.parseDouble(result);if(!Double.isFinite(d)||d<1||d>7200)throw new NumberFormatException();return d;}
        catch(NumberFormatException e){throw fail(HttpStatus.UNPROCESSABLE_ENTITY,"Invalid media duration");}
    }
    private UUID editor(String actor,UUID course,UUID lesson,long version){
        var a=accounts.require(actor,Role.ADMIN,Role.TEACHER);
        boolean allowed=db.sql("""
            SELECT EXISTS(SELECT 1 FROM course c JOIN draft_lesson l ON l.course_id=c.id
            WHERE c.id=:c AND l.id=:l AND c.version=:v AND c.draft_state<>'REVIEW' AND (:admin OR c.owner_id=:u))
            """).param("c",course).param("l",lesson).param("u",a.id()).param("v",version).param("admin",a.role()==Role.ADMIN)
            .query(Boolean.class).single();
        if(!allowed)throw fail(HttpStatus.CONFLICT,"Course not editable at this revision");
        return a.id();
    }
    public Asset upload(String actor,UUID course,UUID lesson,long version,MultipartFile upload){
        editor(actor,course,lesson,version);
        if(ffmpeg.isBlank()||probe.isBlank())throw fail(HttpStatus.SERVICE_UNAVAILABLE,"Media processor not configured");
        if(upload==null||upload.isEmpty()||upload.getSize()>50L*1024*1024)throw fail(HttpStatus.BAD_REQUEST,"Upload must be a nonempty MP4 under 50 MiB");
        if(!transcodeSlot.tryLock())throw fail(HttpStatus.SERVICE_UNAVAILABLE,"Media processing busy");
        UUID id=UUID.randomUUID();Path dir=root.resolve(id.toString()),original=file(id,"source.mp4"),full=file(id,"complete.mp4"),preview=file(id,"preview.mp4");
        boolean committed=false;
        try{
            Files.createDirectories(root);Files.createDirectory(dir);
            try(InputStream in=upload.getInputStream()){
                long bytes=Files.copy(in,original);
                if(bytes<=0||bytes>50L*1024*1024)throw fail(HttpStatus.BAD_REQUEST,"Invalid upload size");
            }
            double inputDuration=duration(original),inputContainerDuration=containerDuration(original);
            if(inputDuration<4)throw fail(HttpStatus.UNPROCESSABLE_ENTITY,"Media must be at least four seconds for a separate preview");
            if(inputContainerDuration+0.5<inputDuration)throw fail(HttpStatus.UNPROCESSABLE_ENTITY,"Invalid media duration");
            // One video and optional first input audio stream only; discard source metadata, chapters, attachments and other streams.
            // No shell, arbitrary URL or options from the user; outputs remain private.
            command(List.of(ffmpeg,"-nostdin","-v","error","-protocol_whitelist","file","-f","mov","-i",original.toString(),
                "-t",Double.toString(inputDuration),"-map","0:v:0","-map","0:a:0?","-map_metadata","-1","-map_metadata:s","-1","-map_chapters","-1",
                "-sn","-dn","-c:v","libx264","-threads","1","-pix_fmt","yuv420p","-c:a","aac","-b:a","128k",
                "-vf","scale=w=1280:h=720:force_original_aspect_ratio=decrease:force_divisible_by=2","-movflags","+faststart",full.toString()));
            double d=duration(full);
            if(Math.abs(d-inputDuration)>0.5||containerDuration(full)>inputDuration+0.5)
                throw fail(HttpStatus.UNPROCESSABLE_ENTITY,"Encoded media duration invalid");
            double clip=Math.min(15,Math.max(1,d/4));
            command(List.of(ffmpeg,"-nostdin","-v","error","-protocol_whitelist","file","-f","mov","-i",full.toString(),
                "-t",Double.toString(clip),"-map","0:v:0","-map","0:a:0?","-map_metadata","-1","-map_metadata:s","-1","-map_chapters","-1",
                "-sn","-dn","-c:v","libx264","-threads","1","-c:a","aac","-b:a","128k","-movflags","+faststart",preview.toString()));
            double previewDuration=duration(preview),previewContainerDuration=containerDuration(preview);
            if(previewDuration>clip+0.5||previewDuration>=d||previewContainerDuration>clip+0.5||previewContainerDuration>=d)
                throw fail(HttpStatus.UNPROCESSABLE_ENTITY,"Preview duration invalid");
            FileInfo f=info(full),p=info(preview);
            if(f.bytes()>100L*1024*1024||p.bytes()>20L*1024*1024)throw fail(HttpStatus.UNPROCESSABLE_ENTITY,"Encoded media exceeds limits");
            int seconds=(int)Math.ceil(d);
            Asset result=tx.execute(status->{
                db.sql("SELECT id FROM course WHERE id=:id FOR UPDATE").param("id",course).query(UUID.class).single();
                UUID owner=editor(actor,course,lesson,version);
                db.sql("""
                    INSERT INTO media_asset(id,course_id,created_by,duration_seconds,full_sha256,preview_sha256,full_bytes,preview_bytes)
                    VALUES(:id,:c,:u,:d,:h,:p,:fb,:pb)
                    """).param("id",id).param("c",course).param("u",owner).param("d",seconds).param("h",f.sha())
                    .param("p",p.sha()).param("fb",f.bytes()).param("pb",p.bytes()).update();
                db.sql("UPDATE draft_lesson SET media_id=:id,lesson_kind='MEDIA' WHERE course_id=:c AND id=:l").param("id",id).param("c",course).param("l",lesson).update();
                db.sql("UPDATE course SET version=version+1,draft_state='EDITING' WHERE id=:id").param("id",course).update();
                return new Asset(id,seconds,f.bytes(),p.bytes());
            });
            committed=true;return result;
        }catch(IOException e){throw fail(HttpStatus.SERVICE_UNAVAILABLE,"Media storage or processor unavailable");}
        finally{
            try{
                for(Path target:committed?List.of(original):List.of(original,full,preview,dir)){
                    try{Files.deleteIfExists(target);}
                    catch(IOException e){
                        System.getLogger(MediaStore.class.getName()).log(System.Logger.Level.WARNING,
                            "Media cleanup failed for asset {0}: {1}",id,e.getClass().getSimpleName());
                    }
                }
            }finally{transcodeSlot.unlock();}
        }
    }
    public Delivery cover(String actor,UUID course,boolean publicCover){
        var account=publicCover?null:accounts.require(actor,Role.TEACHER,Role.ADMIN);
        UUID owner=publicCover?null:account.id();
        boolean admin=!publicCover&&account.role()==Role.ADMIN;
        var item=(publicCover?db.sql("""
            SELECT x.id,x.bytes,x.sha256 FROM course_release r JOIN course c ON c.id=r.course_id JOIN course_cover_asset x ON x.id=r.cover_id
            WHERE c.id=:c AND c.public_state='PUBLISHED'
            """).param("c",course):db.sql("""
            SELECT x.id,x.bytes,x.sha256 FROM course c JOIN course_cover_asset x ON x.id=c.draft_cover_id
            WHERE c.id=:c AND (:admin OR c.owner_id=:u)
            """).param("c",course).param("admin",admin).param("u",owner))
            .query((r,n)->Map.entry(r.getObject(1,UUID.class),new FileInfo(r.getLong(2),r.getString(3)))).optional()
            .orElseThrow(()->fail(HttpStatus.NOT_FOUND,"Cover unavailable"));
        Path directory=root.resolve("covers"),p=directory.resolve(item.getKey().toString()+".png");
        try{
            if(!Files.isDirectory(directory,LinkOption.NOFOLLOW_LINKS)||
               !directory.toRealPath().getParent().equals(root.toRealPath())||
               !Files.isRegularFile(p,LinkOption.NOFOLLOW_LINKS)||!info(p).equals(item.getValue()))
                throw fail(HttpStatus.GONE,"Cover missing or damaged");
            return new Delivery(new FileSystemResource(p),MediaType.IMAGE_PNG);
        }catch(IOException e){throw fail(HttpStatus.GONE,"Cover missing or damaged");}
    }
    public Resource resource(String actor,UUID course,UUID lesson,boolean preview){
        return delivery(actor,course,lesson,preview).resource();
    }
    public Delivery delivery(String actor,UUID course,UUID lesson,boolean preview){
        if(!preview&&actor==null)throw fail(HttpStatus.UNAUTHORIZED,"Login required");
        UUID learner=preview?null:accounts.require(actor,Role.STUDENT).id();
        var asset=db.sql("""
            SELECT a.id,CASE WHEN :preview THEN a.preview_bytes ELSE a.full_bytes END,
            CASE WHEN :preview THEN a.preview_sha256 ELSE a.full_sha256 END,
            CASE WHEN :preview THEN 'MP4' ELSE a.full_format END
            FROM released_lesson l JOIN course c ON c.id=l.course_id JOIN media_asset a ON l.media_id=a.id AND a.course_id=c.id
            WHERE c.id=:c AND l.lesson_id=:l AND c.public_state='PUBLISHED' AND
            ((:preview AND l.preview AND a.preview_sha256 IS NOT NULL AND a.preview_bytes IS NOT NULL)
              OR (NOT :preview AND EXISTS(
              SELECT 1 FROM entitlement e WHERE e.learner_id=:u AND e.course_id=c.id AND e.revoked_at IS NULL
                AND (e.expires_at IS NULL OR e.expires_at>CURRENT_TIMESTAMP) AND (e.source_kind<>'ORDER' OR EXISTS(SELECT 1 FROM learning_order o
                    WHERE o.id=e.source_id AND o.learner_id=e.learner_id AND o.course_id=e.course_id AND o.state='PAID')))))
            """).param("preview",preview).param("c",course).param("l",lesson).param("u",learner)
            .query((r,n)->new StoredMedia(r.getObject(1,UUID.class),new FileInfo(r.getLong(2),r.getString(3)),
                FullFormat.valueOf(r.getString(4)))).optional().orElseThrow(()->fail(HttpStatus.NOT_FOUND,"Media unavailable"));
        Path p=file(asset.id(),preview?"preview.mp4":asset.format().file);
        try{
            Path directory=p.getParent();
            if(!Files.isDirectory(directory,LinkOption.NOFOLLOW_LINKS)||
               !directory.toRealPath().getParent().equals(root.toRealPath())||
               !Files.isRegularFile(p,LinkOption.NOFOLLOW_LINKS)||!info(p).equals(asset.file()))
                throw fail(HttpStatus.GONE,"Media missing or damaged");
            return new Delivery(new FileSystemResource(p),asset.format().type);
        }catch(IOException e){throw fail(HttpStatus.GONE,"Media missing or damaged");}
    }
}
