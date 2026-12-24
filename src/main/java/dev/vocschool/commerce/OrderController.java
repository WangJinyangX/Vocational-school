package dev.vocschool.commerce;
import java.security.Principal;
import java.util.*;
import org.springframework.web.bind.annotation.*;
@RestController
@RequestMapping("/api")
class OrderController {
    record Quote(UUID course,String key,String coupon){}
    record Event(UUID event){}
    private final Orders orders;
    OrderController(Orders orders){this.orders=orders;}
    @PostMapping("/orders") Orders.Order quote(Principal p,@RequestBody Quote q){return orders.quote(p.getName(),q.course(),q.key(),q.coupon());}
    @GetMapping("/orders") List<Orders.Order> mine(Principal p){return orders.mine(p.getName());}
    @PostMapping("/orders/{id}/simulate-pay") Orders.Order pay(Principal p,@PathVariable UUID id,@RequestBody Event e){return orders.transition(p.getName(),id,e.event(),"PAY");}
    @PostMapping("/orders/{id}/refund") Orders.Order refund(Principal p,@PathVariable UUID id,@RequestBody Event e){return orders.transition(p.getName(),id,e.event(),"REFUND");}
    @PostMapping("/orders/{id}/cancel") Orders.Order cancel(Principal p,@PathVariable UUID id,@RequestBody Event e){return orders.transition(p.getName(),id,e.event(),"CANCEL");}
    @GetMapping("/admin/orders") List<Orders.Order> all(Principal p){return orders.administrative(p.getName());}
}
