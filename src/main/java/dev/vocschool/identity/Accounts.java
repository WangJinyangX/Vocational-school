package dev.vocschool.identity;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.dao.DuplicateKeyException;

@Service
public class Accounts {
    public enum Role { STUDENT, TEACHER, ADMIN }
    public record Account(UUID id,String username,Role role,boolean active,long authVersion) {}
    private final JdbcClient db;
    private final PasswordEncoder passwords;
    public Accounts(JdbcClient db,PasswordEncoder passwords){this.db=db;this.passwords=passwords;}
    public Account find(String username){
        return db.sql("SELECT id,username,role,active,auth_version FROM account WHERE username=:name")
            .param("name",username).query((rs,n)->new Account(rs.getObject("id",UUID.class),rs.getString("username"),
                Role.valueOf(rs.getString("role")),rs.getBoolean("active"),rs.getLong("auth_version")))
            .optional().orElseThrow(()->new ResponseStatusException(HttpStatus.UNAUTHORIZED));
    }
    public Account require(String username,Role... roles){
        Account a=find(username);
        if(!a.active()) throw new ResponseStatusException(HttpStatus.UNAUTHORIZED);
        for(Role role:roles) if(role==a.role()) return a;
        throw new ResponseStatusException(HttpStatus.FORBIDDEN);
    }
    public UUID create(String username,String password,Role role){
        if(username==null || !username.matches("[a-z0-9][a-z0-9_.-]{2,79}") || password==null ||
          password.length()<12 || password.getBytes(java.nio.charset.StandardCharsets.UTF_8).length>72)
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,"Invalid credentials format");
        UUID id=UUID.randomUUID();
        try{
            db.sql("INSERT INTO account(id,username,password_hash,role) VALUES(:id,:name,:hash,:role)")
              .param("id",id).param("name",username).param("hash",passwords.encode(password)).param("role",role.name()).update();
        }catch(DuplicateKeyException e){throw new ResponseStatusException(HttpStatus.CONFLICT,"Account already exists");}
        return id;
    }
}
