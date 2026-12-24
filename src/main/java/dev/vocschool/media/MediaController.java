package dev.vocschool.media;
import java.util.UUID;
import java.security.Principal;
import org.springframework.core.io.Resource;
import org.springframework.http.*;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
@RestController
@RequestMapping("/api")
class MediaController {
    private final MediaStore media;
    MediaController(MediaStore media){this.media=media;}
    @PostMapping(path="/teaching/courses/{course}/lessons/{lesson}/media",consumes=MediaType.MULTIPART_FORM_DATA_VALUE)
    MediaStore.Asset upload(Principal p,@PathVariable UUID course,@PathVariable UUID lesson,@RequestParam long version,@RequestPart MultipartFile file){
        return media.upload(p.getName(),course,lesson,version,file);
    }
    @GetMapping("/catalog/{course}/preview/{lesson}/media")
    ResponseEntity<Resource> preview(@PathVariable UUID course,@PathVariable UUID lesson){
        return response(media.resource(null,course,lesson,true));
    }
    @GetMapping("/study/{course}/{lesson}/media")
    ResponseEntity<Resource> study(Principal p,@PathVariable UUID course,@PathVariable UUID lesson){
        return response(media.resource(p.getName(),course,lesson,false));
    }
    private ResponseEntity<Resource> response(Resource r){
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).contentType(MediaType.parseMediaType("video/mp4"))
            .header("X-Content-Type-Options","nosniff").body(r);
    }
}
