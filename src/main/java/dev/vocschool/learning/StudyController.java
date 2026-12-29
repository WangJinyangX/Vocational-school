package dev.vocschool.learning;
import java.security.Principal;
import java.util.*;
import org.springframework.web.bind.annotation.*;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
@RestController
@RequestMapping("/api/study")
class StudyController {
    record EditNote(String body,long revision){}
    record Heartbeat(UUID event,int position,boolean active){}
    private final Studies studies;
    StudyController(Studies studies){this.studies=studies;}
    @GetMapping List<Studies.Entry> center(Principal p){return studies.center(p.getName());}
    @GetMapping("/search") ResponseEntity<List<Studies.TextHit>> search(Principal p,@RequestParam String q){
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(studies.searchText(p.getName(),q));
    }
    @GetMapping("/{course}/{lesson}/reference") ResponseEntity<Studies.Lesson> reference(
            Principal p,@PathVariable UUID course,@PathVariable UUID lesson,@RequestParam long revision){
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(studies.openTextReference(p.getName(),course,lesson,revision));
    }
    @GetMapping("/{course}/{lesson}") Studies.Lesson lesson(Principal p,@PathVariable UUID course,@PathVariable UUID lesson){return studies.lesson(p.getName(),course,lesson);}
    @GetMapping("/{course}/{lesson}/note") Studies.Note note(Principal p,@PathVariable UUID course,@PathVariable UUID lesson){return studies.note(p.getName(),course,lesson);}
    @PutMapping("/{course}/{lesson}/note") Studies.Note save(Principal p,@PathVariable UUID course,@PathVariable UUID lesson,@RequestBody EditNote n){return studies.saveNote(p.getName(),course,lesson,n.body(),n.revision());}
    @GetMapping("/{course}/{lesson}/progress") Studies.Progress progress(Principal p,@PathVariable UUID course,@PathVariable UUID lesson){return studies.progress(p.getName(),course,lesson);}
    @PostMapping("/{course}/{lesson}/progress") Studies.Progress tick(Principal p,@PathVariable UUID course,@PathVariable UUID lesson,@RequestBody Heartbeat n){return studies.heartbeat(p.getName(),course,lesson,n.event(),n.position(),n.active());}
}
