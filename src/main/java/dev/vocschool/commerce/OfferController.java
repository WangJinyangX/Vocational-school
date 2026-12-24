package dev.vocschool.commerce;
import org.springframework.web.bind.annotation.*;
import org.springframework.http.HttpStatus;
import java.security.Principal;
import java.util.List;
@RestController
@RequestMapping("/api/admin/offers")
class OfferController {
    private final Offers offers;
    OfferController(Offers offers){this.offers=offers;}
    @GetMapping List<Offers.Offer> list(Principal p){return offers.list(p.getName());}
    @PostMapping @ResponseStatus(HttpStatus.CREATED) void create(Principal p,@RequestBody Offers.Offer offer){offers.create(p.getName(),offer);}
    @PostMapping("/{code}/disable") @ResponseStatus(HttpStatus.NO_CONTENT) void disable(Principal p,@PathVariable String code){offers.disable(p.getName(),code);}
}
