package dev.vocschool.identity;
import java.security.Principal;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api")
class IdentityController {
    record Register(String username,String password){}
    record Created(UUID id){}
    private final Accounts accounts;
    IdentityController(Accounts accounts){this.accounts=accounts;}
    @GetMapping("/csrf") CsrfToken csrf(CsrfToken token){return token;}
    @PostMapping("/register") @ResponseStatus(HttpStatus.CREATED)
    Created register(@RequestBody Register input){return new Created(accounts.create(input.username(),input.password(),Accounts.Role.STUDENT));}
    @GetMapping("/me") Accounts.Account me(Principal p){return accounts.find(p.getName());}
    @GetMapping("/me/profile") Accounts.Profile profile(Principal p){return accounts.profile(p.getName());}
    @GetMapping("/admin/accounts/{id}/profile") Accounts.Profile administrativeProfile(Principal p,@PathVariable UUID id){return accounts.administrativeProfile(p.getName(),id);}
    @PostMapping("/admin/teachers") @ResponseStatus(HttpStatus.CREATED)
    Created teacher(Principal p,@RequestBody Register input){
        accounts.require(p.getName(),Accounts.Role.ADMIN);
        return new Created(accounts.create(input.username(),input.password(),Accounts.Role.TEACHER));
    }
    record Active(boolean active){}
    record Password(String current,String next){}
    @GetMapping("/admin/accounts") java.util.List<Accounts.Account> accounts(Principal p){return accounts.list(p.getName());}
    @PutMapping("/admin/accounts/{id}/active") @ResponseStatus(HttpStatus.NO_CONTENT)
    void active(Principal p,@PathVariable UUID id,@RequestBody Active n){accounts.setActive(p.getName(),id,n.active());}
    @PutMapping("/me/password") @ResponseStatus(HttpStatus.NO_CONTENT)
    void password(Principal p,@RequestBody Password n){accounts.changePassword(p.getName(),n.current(),n.next());}
}
