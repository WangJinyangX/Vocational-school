package dev.vocschool.teaching;
import java.security.Principal;
import java.util.*;
import org.springframework.web.bind.annotation.*;
import org.springframework.http.HttpStatus;
@RestController
@RequestMapping("/api/classroom/classes/{cohort}/questions")
class QuestionController {
    record Body(String body){}
    record Created(UUID id){}
    private final Questions questions;
    QuestionController(Questions questions){this.questions=questions;}
    @GetMapping List<Questions.Question> list(Principal p,@PathVariable UUID cohort){return questions.list(p.getName(),cohort);}
    @PostMapping @ResponseStatus(HttpStatus.CREATED) Created ask(Principal p,@PathVariable UUID cohort,@RequestBody Body b){return new Created(questions.ask(p.getName(),cohort,b.body()));}
    @PutMapping("/{id}") @ResponseStatus(HttpStatus.NO_CONTENT) void answer(Principal p,@PathVariable UUID cohort,@PathVariable UUID id,@RequestBody Body b){questions.answer(p.getName(),cohort,id,b.body());}
}
