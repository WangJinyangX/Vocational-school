package dev.vocschool.assessment;
import java.security.Principal;
import java.util.*;
import org.springframework.web.bind.annotation.*;
import org.springframework.http.HttpStatus;
@RestController
@RequestMapping("/api/course-discussions")
class CourseDiscussionController {
    record Created(UUID id){} record Accepted(UUID reply){}
    private final CourseDiscussions service;
    CourseDiscussionController(CourseDiscussions service){this.service=service;}
    @GetMapping("/course/{course}") List<CourseDiscussions.Thread> course(Principal p,@PathVariable UUID course){return service.course(p.getName(),course);}
    @GetMapping("/mine") List<CourseDiscussions.Thread> mine(Principal p){return service.mine(p.getName());}
    @GetMapping("/{id}") CourseDiscussions.Detail detail(Principal p,@PathVariable UUID id){return service.detail(p.getName(),id);}
    @PostMapping("/course/{course}") @ResponseStatus(HttpStatus.CREATED) Created create(Principal p,@PathVariable UUID course,@RequestBody CourseDiscussions.NewThread data){return new Created(service.create(p.getName(),course,data));}
    @PostMapping("/{id}/reply") @ResponseStatus(HttpStatus.CREATED) Created reply(Principal p,@PathVariable UUID id,@RequestBody CourseDiscussions.NewReply data){return new Created(service.reply(p.getName(),id,data));}
    @PostMapping("/{id}/accept") CourseDiscussions.Detail accept(Principal p,@PathVariable UUID id,@RequestBody Accepted data){return service.accept(p.getName(),id,data.reply());}
}
