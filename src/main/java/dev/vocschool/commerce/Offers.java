package dev.vocschool.commerce;
import dev.vocschool.identity.Accounts;
import dev.vocschool.identity.Accounts.Role;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;
import java.time.OffsetDateTime;
import java.util.*;
@Service
public class Offers {
    public record Offer(String code,UUID course,long minorDiscount,OffsetDateTime expires,boolean active){}
    private final JdbcClient db;
    private final Accounts accounts;
    public Offers(JdbcClient db,Accounts accounts){this.db=db;this.accounts=accounts;}
    @Transactional
    public void create(String actor,Offer offer){
        accounts.require(actor,Role.ADMIN);
        if(offer.code()==null||!offer.code().matches("[A-Z0-9_-]{3,40}")||offer.course()==null||
           offer.minorDiscount()<1||offer.minorDiscount()>100000000||offer.expires()==null||!offer.expires().isAfter(OffsetDateTime.now()))
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,"Invalid discount offer");
        db.sql("INSERT INTO discount_offer(code,course_id,minor_discount,expires_at,active) VALUES(:code,:c,:d,:expires,true)")
            .param("code",offer.code()).param("c",offer.course()).param("d",offer.minorDiscount()).param("expires",offer.expires()).update();
    }
    public List<Offer> list(String actor){
        accounts.require(actor,Role.ADMIN);
        return db.sql("SELECT code,course_id,minor_discount,expires_at,active FROM discount_offer ORDER BY code")
            .query((r,n)->new Offer(r.getString(1),r.getObject(2,UUID.class),r.getLong(3),r.getObject(4,OffsetDateTime.class),r.getBoolean(5))).list();
    }
    @Transactional
    public void disable(String actor,String code){accounts.require(actor,Role.ADMIN);db.sql("UPDATE discount_offer SET active=false WHERE code=:c").param("c",code).update();}
}
