package dev.vocschool.teaching;
import dev.vocschool.identity.Accounts;
import dev.vocschool.identity.Accounts.Role;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;
import java.util.*;
import java.time.OffsetDateTime;
@Service
public class Questions {
    public record Question(UUID id,UUID learner,String body,String response,OffsetDateTime createdAt){}
    private final JdbcClient db;
    private final Accounts accounts;
    public Questions(JdbcClient db,Accounts accounts){this.db=db;this.accounts=accounts;}
    private UUID allow(String actor,UUID cohort,boolean learnerOnly){
        var a=accounts.require(actor,Role.STUDENT,Role.TEACHER,Role.ADMIN);
        boolean allowed=switch(a.role()){
            case ADMIN->!learnerOnly;
            case TEACHER->!learnerOnly&&db.sql("SELECT EXISTS(SELECT 1 FROM cohort WHERE id=:c AND teacher_id=:u)").param("c",cohort).param("u",a.id()).query(Boolean.class).single();
            case STUDENT->db.sql("SELECT EXISTS(SELECT 1 FROM membership WHERE cohort_id=:c AND learner_id=:u AND left_at IS NULL)").param("c",cohort).param("u",a.id()).query(Boolean.class).single();
        };
        if(!allowed)throw new ResponseStatusException(HttpStatus.FORBIDDEN,"Class not accessible");
        return a.id();
    }
    private static void valid(String text){if(text==null||text.isBlank()||text.length()>20000)throw new ResponseStatusException(HttpStatus.BAD_REQUEST,"Invalid message");}
    @Transactional
    public UUID ask(String actor,UUID cohort,String body){
        UUID u=allow(actor,cohort,true);valid(body);UUID id=UUID.randomUUID();
        db.sql("INSERT INTO class_question(id,cohort_id,learner_id,body) VALUES(:id,:c,:u,:b)").param("id",id).param("c",cohort).param("u",u).param("b",body).update();return id;
    }
    public List<Question> list(String actor,UUID cohort){
        allow(actor,cohort,false);
        return db.sql("SELECT id,learner_id,body,response,created_at FROM class_question WHERE cohort_id=:c ORDER BY created_at,id")
            .param("c",cohort).query((r,n)->new Question(r.getObject(1,UUID.class),r.getObject(2,UUID.class),r.getString(3),r.getString(4),r.getObject(5,OffsetDateTime.class))).list();
    }
    @Transactional
    public void answer(String actor,UUID cohort,UUID id,String response){
        accounts.require(actor,Role.ADMIN,Role.TEACHER);allow(actor,cohort,false);valid(response);
        if(db.sql("UPDATE class_question SET response=:r,answered_at=CURRENT_TIMESTAMP WHERE id=:id AND cohort_id=:c")
            .param("r",response).param("id",id).param("c",cohort).update()!=1)throw new ResponseStatusException(HttpStatus.NOT_FOUND,"Question not found");
    }
}
