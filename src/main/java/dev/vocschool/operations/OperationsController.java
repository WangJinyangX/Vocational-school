package dev.vocschool.operations;
import java.security.Principal;
import java.util.List;
import org.springframework.web.bind.annotation.*;
@RestController
@RequestMapping("/api")
class OperationsController {
    record Dispatch(boolean simulateFailure){}
    record Dispatched(int count){}
    private final Operations operations;
    OperationsController(Operations operations){this.operations=operations;}
    @GetMapping("/notices") List<Operations.Notice> inbox(Principal p){return operations.inbox(p.getName());}
    @GetMapping("/admin/summary") Operations.Summary admin(Principal p){return operations.admin(p.getName());}
    @GetMapping("/teaching/summary") Operations.TeachingSummary teacher(Principal p){return operations.teacher(p.getName());}
    @PostMapping("/admin/notices/dispatch") Dispatched dispatch(Principal p,@RequestBody Dispatch n){return new Dispatched(operations.dispatch(p.getName(),n.simulateFailure()));}
    @GetMapping("/study/rewards") Operations.Rewards rewards(Principal p){return operations.rewards(p.getName());}
    @PostMapping("/study/check-in") Operations.Rewards checkIn(Principal p){return operations.checkIn(p.getName());}
}
