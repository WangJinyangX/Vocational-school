package dev.vocschool.assessment;
import java.security.Principal;
import java.util.*;
import org.springframework.web.bind.annotation.*;
import org.springframework.http.HttpStatus;
@RestController
@RequestMapping("/api/course-assessments")
class CourseAssessmentController {
    record Created(UUID id){} record Answers(long revision,List<CourseAssessments.Answer> answers){} record Grades(long revision,List<CourseAssessments.Grade> grades){}
    private final CourseAssessments service;
    CourseAssessmentController(CourseAssessments service){this.service=service;}
    @GetMapping("/course/{course}") List<CourseAssessments.Paper> list(Principal p,@PathVariable UUID course){return service.list(p.getName(),course);}
    @PostMapping("/course/{course}") @ResponseStatus(HttpStatus.CREATED) Created create(Principal p,@PathVariable UUID course,@RequestBody CourseAssessments.NewPaper data){return new Created(service.create(p.getName(),course,data));}
    @GetMapping("/mine") List<CourseAssessments.Attempt> mine(Principal p){return service.mine(p.getName());}
    @GetMapping("/course/{course}/archive") List<CourseAssessments.ArchiveQuestion> archived(Principal p,@PathVariable UUID course){return service.archivedQuestions(p.getName(),course);}
    @GetMapping("/paper/{paper}/historical-graders") List<CourseAssessments.HistoricalGrader> historicalGraders(Principal p,@PathVariable UUID paper){return service.historicalGraders(p.getName(),paper);}
    @GetMapping("/paper/{paper}/attempts") List<CourseAssessments.Attempt> teaching(Principal p,@PathVariable UUID paper){return service.teachingAttempts(p.getName(),paper);}
    @PostMapping("/paper/{paper}/start") Created start(Principal p,@PathVariable UUID paper){return new Created(service.start(p.getName(),paper));}
    @GetMapping("/attempt/{id}") CourseAssessments.View view(Principal p,@PathVariable UUID id){return service.view(p.getName(),id);}
    @PutMapping("/attempt/{id}/draft") CourseAssessments.View draft(Principal p,@PathVariable UUID id,@RequestBody Answers a){return service.save(p.getName(),id,a.revision(),a.answers(),false);}
    @PostMapping("/attempt/{id}/submit") CourseAssessments.View submit(Principal p,@PathVariable UUID id,@RequestBody Answers a){return service.save(p.getName(),id,a.revision(),a.answers(),true);}
    @PostMapping("/attempt/{id}/grade") CourseAssessments.View grade(Principal p,@PathVariable UUID id,@RequestBody Grades g){return service.grade(p.getName(),id,g.revision(),g.grades());}
}
