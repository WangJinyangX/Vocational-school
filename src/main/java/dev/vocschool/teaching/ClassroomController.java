package dev.vocschool.teaching;
import java.security.Principal;
import java.time.OffsetDateTime;
import java.util.*;
import org.springframework.web.bind.annotation.*;
import org.springframework.http.HttpStatus;

@RestController
@RequestMapping("/api/classroom")
class ClassroomController {
    record NewClass(UUID course,String teacher,String title){}
    record Place(String username){}
    record NewTask(String title,String instructions,OffsetDateTime due,boolean revision,List<Classroom.QuestionInput> questions){}
    record Save(String body,long version,boolean submit,List<Classroom.Answer> answers){}
    record Grade(int score,String feedback,boolean release){}
    record Created(UUID id){}
    private final Classroom service;
    ClassroomController(Classroom service){this.service=service;}
    @GetMapping("/classes") List<Classroom.Cohort> classes(Principal p){return service.classes(p.getName());}
    @PostMapping("/classes") @ResponseStatus(HttpStatus.CREATED) Created create(Principal p,@RequestBody NewClass n){
        return new Created(service.createClass(p.getName(),n.course(),n.teacher(),n.title()));
    }
    @GetMapping("/classes/{id}/members") List<Classroom.Member> members(Principal p,@PathVariable UUID id){return service.members(p.getName(),id);}
    @PutMapping("/classes/{id}/members") Classroom.Member place(Principal p,@PathVariable UUID id,@RequestBody Place n){return service.place(p.getName(),id,n.username());}
    @GetMapping("/classes/{id}/tasks") List<Classroom.Task> tasks(Principal p,@PathVariable UUID id){return service.tasks(p.getName(),id);}
    @PostMapping("/classes/{id}/tasks") @ResponseStatus(HttpStatus.CREATED) Created task(Principal p,@PathVariable UUID id,@RequestBody NewTask n){
        return new Created(service.createTask(p.getName(),id,n.title(),n.instructions(),n.due(),n.revision(),n.questions()));
    }
    @GetMapping("/tasks/{id}/questions") List<Classroom.Question> questions(Principal p,@PathVariable UUID id){return service.questions(p.getName(),id);}
    @PutMapping("/tasks/{id}/submission") Classroom.Submission save(Principal p,@PathVariable UUID id,@RequestBody Save n){
        return service.save(p.getName(),id,n.body(),n.version(),n.submit(),n.answers());
    }
    @GetMapping("/tasks/{id}/submission") Classroom.Submission own(Principal p,@PathVariable UUID id){return service.own(p.getName(),id);}
    @GetMapping("/tasks/{id}/answers") List<Classroom.Answer> answers(Principal p,@PathVariable UUID id){return service.answers(p.getName(),id);}
    @GetMapping("/tasks/{id}/submissions") List<Classroom.Submission> submissions(Principal p,@PathVariable UUID id){return service.submissions(p.getName(),id);}
    @PutMapping("/tasks/{id}/submissions/{submission}/grade") @ResponseStatus(HttpStatus.NO_CONTENT)
    void grade(Principal p,@PathVariable UUID id,@PathVariable UUID submission,@RequestBody Grade n){
        service.grade(p.getName(),id,submission,n.score(),n.feedback(),n.release());
    }
    record Extend(OffsetDateTime due){}
    @PostMapping("/tasks/{id}/withdraw") @ResponseStatus(HttpStatus.NO_CONTENT)
    void withdraw(Principal p,@PathVariable UUID id){service.withdrawTask(p.getName(),id);}
    @PutMapping("/tasks/{id}/deadline") @ResponseStatus(HttpStatus.NO_CONTENT)
    void extend(Principal p,@PathVariable UUID id,@RequestBody Extend n){service.extendTask(p.getName(),id,n.due());}
    @GetMapping("/tasks/{id}/review") List<Classroom.ExamReview> review(Principal p,@PathVariable UUID id){return service.examReview(p.getName(),id);}
    @GetMapping("/history") List<Classroom.History> history(Principal p){return service.history(p.getName());}
}
