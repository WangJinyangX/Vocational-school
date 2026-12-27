package dev.vocschool.catalog;
import java.security.Principal;
import java.util.*;
import org.springframework.web.bind.annotation.*;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;

@RestController
@RequestMapping("/api")
class CatalogController {
    record Created(UUID id){}
    record NewCategory(UUID parentId,String name){}
    record Edit(long version,CourseInput input){
        Edit { if(input==null)throw new IllegalArgumentException("Missing course data"); }
    }
    record NewLesson(long version,int ordinal,String title,String text,boolean preview){}
    record Revision(long version){}
    record Review(long version,boolean publish){}
    private final CatalogService catalog;
    CatalogController(CatalogService catalog){this.catalog=catalog;}
    @GetMapping("/catalog/categories") List<CatalogService.Category> categories(){return catalog.categories();}
    @GetMapping("/catalog") List<CatalogService.PublicCourse> list(@RequestParam(defaultValue="")String q,
        @RequestParam(required=false) UUID category,@RequestParam(required=false) CourseInput.Difficulty difficulty,
        @RequestParam(required=false) Integer maxMinutes,@RequestParam(required=false) Boolean preview,
        @RequestParam(defaultValue="0")int page,@RequestParam(defaultValue="20")int size){
        return catalog.search(q,category,difficulty,maxMinutes,preview,page,size);
    }
    @GetMapping("/catalog/{id}") CatalogService.PublicCourse detail(@PathVariable UUID id){return catalog.detail(id);}
    @GetMapping("/catalog/{id}/supplements") List<CatalogService.Supplement> supplements(@PathVariable UUID id){return catalog.publicSupplements(id);}
    @GetMapping("/study/{id}/supplements") List<CatalogService.Supplement> learningSupplements(Principal p,@PathVariable UUID id){return catalog.learningSupplements(p.getName(),id);}
    @GetMapping("/catalog/{id}/outline") List<CatalogService.Outline> outline(@PathVariable UUID id){return catalog.outline(id);}
    @GetMapping("/catalog/{id}/preview/{lesson}") CatalogService.Lesson preview(@PathVariable UUID id,@PathVariable UUID lesson){return catalog.preview(id,lesson);}
    @PostMapping("/admin/categories") @ResponseStatus(HttpStatus.CREATED) Created category(Principal p,@RequestBody NewCategory n){
        return new Created(catalog.createCategory(p.getName(),n.parentId(),n.name()));
    }
    @PostMapping("/teaching/courses") @ResponseStatus(HttpStatus.CREATED) Created create(Principal p,@RequestBody CourseInput n){
        return new Created(catalog.create(p.getName(),n));
    }
    @GetMapping("/teaching/courses/{id}") CatalogService.Course draft(Principal p,@PathVariable UUID id){return catalog.draft(p.getName(),id);}
    @GetMapping("/teaching/courses/{id}/supplements") List<CatalogService.Supplement> draftSupplements(Principal p,@PathVariable UUID id){return catalog.draftSupplements(p.getName(),id);}
    @GetMapping("/teaching/courses/{id}/import-context") ResponseEntity<CatalogService.ImportContext> importContext(Principal p,@PathVariable UUID id){var ctx=catalog.importContext(p.getName(),id);return ctx==null?ResponseEntity.noContent().build():ResponseEntity.ok(ctx);}
    @GetMapping("/teaching/courses/{id}/lessons") List<CatalogService.Lesson> draftLessons(Principal p,@PathVariable UUID id){return catalog.draftLessons(p.getName(),id);}
    @PutMapping("/teaching/courses/{id}") @ResponseStatus(HttpStatus.NO_CONTENT) void update(Principal p,@PathVariable UUID id,@RequestBody Edit n){
        catalog.update(p.getName(),id,n.version(),n.input());
    }
    @PostMapping("/teaching/courses/{id}/lessons") @ResponseStatus(HttpStatus.CREATED) Created lesson(Principal p,@PathVariable UUID id,@RequestBody NewLesson n){
        return new Created(catalog.addLesson(p.getName(),id,n.version(),n.ordinal(),n.title(),n.text(),n.preview()));
    }
    @PostMapping("/teaching/courses/{id}/submit") @ResponseStatus(HttpStatus.NO_CONTENT) void submit(Principal p,@PathVariable UUID id,@RequestBody Revision r){
        catalog.submit(p.getName(),id,r.version());
    }
    @PostMapping("/admin/courses/{id}/review") @ResponseStatus(HttpStatus.NO_CONTENT) void review(Principal p,@PathVariable UUID id,@RequestBody Review r){
        catalog.decide(p.getName(),id,r.version(),r.publish());
    }
    @PostMapping("/admin/courses/{id}/withdraw") @ResponseStatus(HttpStatus.NO_CONTENT) void withdraw(Principal p,@PathVariable UUID id,@RequestBody Revision r){
        catalog.withdraw(p.getName(),id,r.version());
    }
    @GetMapping("/teaching/courses") List<CatalogService.Course> drafts(Principal p){return catalog.drafts(p.getName());}
    @PutMapping("/teaching/courses/{id}/lessons/{lesson}") @ResponseStatus(HttpStatus.NO_CONTENT)
    void editLesson(Principal p,@PathVariable UUID id,@PathVariable UUID lesson,@RequestBody NewLesson n){catalog.editLesson(p.getName(),id,lesson,n.version(),n.title(),n.text(),n.preview());}
    record Instructor(long version,String username){}
    @PutMapping("/admin/courses/{id}/instructor") @ResponseStatus(HttpStatus.NO_CONTENT)
    void instructor(Principal p,@PathVariable UUID id,@RequestBody Instructor n){catalog.assignInstructor(p.getName(),id,n.version(),n.username());}
}
