package dev.vocschool.history;
import java.security.Principal;
import java.util.*;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/history")
class HistoryController {
    private final HistoryService history;
    HistoryController(HistoryService history){this.history=history;}
    @GetMapping("/mine") List<HistoryService.Entry> mine(Principal p,@RequestParam(required=false) String kind,
        @RequestParam(defaultValue="0")int page,@RequestParam(defaultValue="30")int size){return history.mine(p.getName(),kind,page,size);}
    @GetMapping("/notes") List<HistoryService.Note> notes(Principal p,@RequestParam(required=false) UUID course,
        @RequestParam(defaultValue="0")int page,@RequestParam(defaultValue="30")int size){return history.notes(p.getName(),course,page,size);}
    @GetMapping("/course/{course}") List<HistoryService.Entry> course(Principal p,@PathVariable UUID course,
        @RequestParam(required=false) String kind,@RequestParam(defaultValue="0")int page,@RequestParam(defaultValue="30")int size){
        return history.course(p.getName(),course,kind,page,size);}
    @GetMapping("/admin") List<HistoryService.Entry> admin(Principal p,@RequestParam(required=false) String kind,
        @RequestParam(defaultValue="0")int page,@RequestParam(defaultValue="30")int size){return history.admin(p.getName(),kind,page,size);}
}
