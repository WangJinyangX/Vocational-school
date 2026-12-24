package dev.vocschool.commerce;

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
public class Orders {
    public record Order(UUID id,UUID learner,UUID course,String state,long quotedMinor,String currency,OffsetDateTime createdAt,long listMinor,long discountMinor,String discountCode,boolean historical){}
    private static final String FIELDS="SELECT id,learner_id,course_id,state,quoted_minor,currency,created_at,list_minor,discount_minor,discount_code,historical FROM learning_order ";
    private final JdbcClient db;
    private final Accounts accounts;
    private final dev.vocschool.operations.Operations operations;
    public Orders(JdbcClient db,Accounts accounts,dev.vocschool.operations.Operations operations){this.db=db;this.accounts=accounts;this.operations=operations;}
    private static ResponseStatusException fail(HttpStatus s,String detail){return new ResponseStatusException(s,detail);}
    private static Order row(java.sql.ResultSet r,int n)throws java.sql.SQLException{
        return new Order(r.getObject(1,UUID.class),r.getObject(2,UUID.class),r.getObject(3,UUID.class),r.getString(4),r.getLong(5),r.getString(6),r.getObject(7,OffsetDateTime.class),r.getLong(8),r.getLong(9),r.getString(10),r.getBoolean(11));
    }
    private Order lock(UUID id){
        return db.sql(FIELDS+"WHERE id=:id FOR UPDATE").param("id",id).query(Orders::row).optional()
            .orElseThrow(()->fail(HttpStatus.NOT_FOUND,"Order not found"));
    }
    @Transactional
    public Order quote(String actor,UUID course,String key){return quote(actor,course,key,null);}
    @Transactional
    public Order quote(String actor,UUID course,String key,String coupon){
        String code=coupon==null||coupon.isBlank()?null:coupon.strip();
        UUID learner=accounts.require(actor,Role.STUDENT).id();
        if(course==null||key==null||!key.matches("[A-Za-z0-9_-]{8,80}"))throw fail(HttpStatus.BAD_REQUEST,"Invalid request key");
        db.sql("SELECT id FROM account WHERE id=:id AND active FOR UPDATE").param("id",learner).query(UUID.class).single();
        var prior=db.sql(FIELDS+"WHERE learner_id=:u AND request_key=:k").param("u",learner).param("k",key).query(Orders::row).optional();
        if(prior.isPresent()){
            if(prior.get().historical())throw fail(HttpStatus.CONFLICT,"Historical request key cannot be reused");
            if(!prior.get().course().equals(course)||!Objects.equals(prior.get().discountCode(),code))throw fail(HttpStatus.CONFLICT,"Request key already belongs to another course");
            return prior.get();
        }
        var active=db.sql(FIELDS+"WHERE learner_id=:u AND course_id=:c AND NOT historical AND state IN ('PENDING','PAID')")
            .param("u",learner).param("c",course).query(Orders::row).optional();
        if(active.isPresent())throw fail(HttpStatus.CONFLICT,"Existing active order");
        if(db.sql("""
            SELECT EXISTS(SELECT 1 FROM entitlement e WHERE e.learner_id=:u AND e.course_id=:c
              AND e.revoked_at IS NULL AND (e.expires_at IS NULL OR e.expires_at>CURRENT_TIMESTAMP)
              AND (e.source_kind='MIGRATION' OR (e.source_kind='ORDER' AND EXISTS(
                SELECT 1 FROM learning_order o WHERE o.id=e.source_id AND o.historical AND o.learner_id=e.learner_id AND o.course_id=e.course_id AND o.state='PAID'))))
            """).param("u",learner).param("c",course).query(Boolean.class).single())
            throw fail(HttpStatus.CONFLICT,"Existing current historical learning entitlement");
        long price=db.sql("""
            SELECT r.minor_price FROM course_release r JOIN course c ON c.id=r.course_id
            WHERE c.id=:id AND c.public_state='PUBLISHED' FOR SHARE OF c
            """).param("id",course).query(Long.class).optional().orElseThrow(()->fail(HttpStatus.NOT_FOUND,"Course unavailable"));
        requireSaleWindow(course);
        long discount=0;
        if(code!=null){
            discount=Math.min(price,db.sql("SELECT minor_discount FROM discount_offer WHERE code=:code AND course_id=:c AND active AND expires_at>CURRENT_TIMESTAMP FOR SHARE")
                .param("code",code).param("c",course).query(Long.class).optional().orElseThrow(()->fail(HttpStatus.BAD_REQUEST,"Discount unavailable")));
        }
        UUID id=UUID.randomUUID();
        db.sql("""
            INSERT INTO learning_order(id,learner_id,course_id,request_key,state,quoted_minor,list_minor,discount_minor,discount_code) VALUES (:id,:u,:c,:k,'PENDING',:p,:list,:discount,:code)
            """).param("id",id).param("u",learner).param("c",course).param("k",key).param("p",price-discount).param("list",price).param("discount",discount).param("code",code).update();
        return lock(id);
    }
    private void requireSaleWindow(UUID course){
        if(db.sql("""
            SELECT EXISTS(SELECT 1 FROM course_import_context i WHERE i.course_id=:c AND
              (i.availability<>'READY' OR (i.purchase_available_from IS NOT NULL AND i.purchase_available_from>CURRENT_TIMESTAMP)
                OR (i.purchase_available_until IS NOT NULL AND i.purchase_available_until<=CURRENT_TIMESTAMP)))
            """).param("c",course).query(Boolean.class).single())throw fail(HttpStatus.CONFLICT,"Course sale not currently available");
    }
    private void record(UUID event,UUID order,String kind){
        if(event==null)throw fail(HttpStatus.BAD_REQUEST,"Event id required");
        var prior=db.sql("SELECT order_id,kind FROM simulation_event WHERE id=:id").param("id",event)
            .query((r,n)->Map.entry(r.getObject(1,UUID.class),r.getString(2))).optional();
        if(prior.isPresent()){
            if(!prior.get().getKey().equals(order)||!prior.get().getValue().equals(kind))throw fail(HttpStatus.CONFLICT,"Event already used");
            return;
        }
        db.sql("INSERT INTO simulation_event(id,order_id,kind) VALUES(:id,:o,:k)")
            .param("id",event).param("o",order).param("k",kind).update();
    }
    @Transactional
    public Order transition(String actor,UUID id,UUID event,String kind){
        var a=accounts.require(actor,Role.STUDENT,Role.ADMIN);
        if(!Set.of("PAY","REFUND","CANCEL").contains(kind))throw fail(HttpStatus.BAD_REQUEST,"Unknown transition");
        Order o=lock(id);
        if(a.role()!=Role.ADMIN&&!a.id().equals(o.learner()))throw fail(HttpStatus.NOT_FOUND,"Order not found");
        if(o.historical())throw fail(HttpStatus.CONFLICT,"Historical order is read only");
        if(a.role()==Role.ADMIN&&kind.equals("PAY"))throw fail(HttpStatus.FORBIDDEN,"Only learner simulates payment");
        String wanted=switch(kind){case "PAY"->"PAID";case "REFUND"->"REFUNDED";default->"CANCELLED";};
        if(o.state().equals(wanted)){
            var original=db.sql("SELECT id FROM simulation_event WHERE order_id=:o AND kind=:k").param("o",id).param("k",kind).query(UUID.class).single();
            if(!original.equals(event))throw fail(HttpStatus.CONFLICT,"Already processed with another event");
            return o;
        }
        if(kind.equals("REFUND")?!o.state().equals("PAID"):!o.state().equals("PENDING"))
            throw fail(HttpStatus.CONFLICT,"Invalid order state");
        if(kind.equals("PAY")){
            db.sql("SELECT id FROM course WHERE id=:id AND public_state='PUBLISHED' FOR SHARE").param("id",o.course())
                .query(UUID.class).optional().orElseThrow(()->fail(HttpStatus.CONFLICT,"Course no longer available"));
            requireSaleWindow(o.course());
        }
        record(event,id,kind);
        db.sql("""
            UPDATE learning_order SET state=:s,
            paid_at=CASE WHEN :s='PAID' THEN CURRENT_TIMESTAMP ELSE paid_at END,
            refunded_at=CASE WHEN :s='REFUNDED' THEN CURRENT_TIMESTAMP ELSE refunded_at END WHERE id=:id
            """).param("s",wanted).param("id",id).update();
        if(kind.equals("PAY")){
            db.sql("""
                INSERT INTO entitlement(id,learner_id,course_id,source_kind,source_id)
                VALUES(:id,:u,:c,'ORDER',:o)
                """).param("id",UUID.randomUUID()).param("u",o.learner()).param("c",o.course()).param("o",id).update();
        }else if(kind.equals("REFUND")){
            db.sql("UPDATE entitlement SET revoked_at=CURRENT_TIMESTAMP WHERE source_kind='ORDER' AND source_id=:o AND revoked_at IS NULL")
                .param("o",id).update();
        }
        operations.enqueue(o.learner(),kind,id,"Order updated: "+wanted);
        return lock(id);
    }
    public List<Order> mine(String actor){
        UUID learner=accounts.require(actor,Role.STUDENT).id();
        return db.sql(FIELDS+"WHERE learner_id=:u ORDER BY created_at DESC,id LIMIT 200").param("u",learner).query(Orders::row).list();
    }
    public List<Order> administrative(String actor){
        accounts.require(actor,Role.ADMIN);
        return db.sql(FIELDS+"ORDER BY created_at DESC,id LIMIT 200").query(Orders::row).list();
    }
}
