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
    public record Profile(UUID id,String displayName,String phone) {}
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
    public Profile profile(String actor){
        var a=require(actor,Role.STUDENT,Role.TEACHER,Role.ADMIN);
        return db.sql("SELECT a.id,p.display_name,p.phone FROM account a LEFT JOIN account_profile p ON p.account_id=a.id WHERE a.id=:id")
            .param("id",a.id()).query((r,n)->new Profile(r.getObject(1,UUID.class),r.getString(2),r.getString(3))).single();
    }
    public Profile administrativeProfile(String actor,UUID id){
        require(actor,Role.ADMIN);
        return db.sql("""
            SELECT a.id,p.display_name,CASE WHEN p.phone IS NULL THEN NULL ELSE left(p.phone,3)||'****'||right(p.phone,4) END
            FROM account a LEFT JOIN account_profile p ON p.account_id=a.id WHERE a.id=:id
            """).param("id",id).query((r,n)->new Profile(r.getObject(1,UUID.class),r.getString(2),r.getString(3)))
            .optional().orElseThrow(()->new ResponseStatusException(HttpStatus.NOT_FOUND));
    }
    public java.util.List<Account> list(String actor){
        require(actor,Role.ADMIN);
        return db.sql("SELECT id,username,role,active,auth_version FROM account ORDER BY username LIMIT 500")
            .query((r,n)->new Account(r.getObject(1,UUID.class),r.getString(2),Role.valueOf(r.getString(3)),r.getBoolean(4),r.getLong(5))).list();
    }
    @org.springframework.transaction.annotation.Transactional
    public void setActive(String actor,UUID id,boolean active){
        require(actor,Role.ADMIN);
        int updated=db.sql("UPDATE account SET active=:active,auth_version=auth_version+1 WHERE id=:id AND role<>'ADMIN' AND active<>:active")
            .param("active",active).param("id",id).update();
        if(updated==0&&!db.sql("SELECT EXISTS(SELECT 1 FROM account WHERE id=:id AND role<>'ADMIN' AND active=:active)")
            .param("id",id).param("active",active).query(Boolean.class).single())throw new ResponseStatusException(HttpStatus.NOT_FOUND,"Manageable account not found");
    }
    @org.springframework.transaction.annotation.Transactional
    public void changePassword(String actor,String current,String next){
        var a=require(actor,Role.STUDENT,Role.TEACHER,Role.ADMIN);
        if(current==null||next==null||next.length()<12||next.getBytes(java.nio.charset.StandardCharsets.UTF_8).length>72)
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,"Invalid password format");
        String hash=db.sql("SELECT password_hash FROM account WHERE id=:id FOR UPDATE").param("id",a.id()).query(String.class).single();
        if(!passwords.matches(current,hash))throw new ResponseStatusException(HttpStatus.FORBIDDEN,"Current password incorrect");
        db.sql("UPDATE account SET password_hash=:hash,auth_version=auth_version+1 WHERE id=:id")
            .param("id",a.id()).param("hash",passwords.encode(next)).update();
    }
}
