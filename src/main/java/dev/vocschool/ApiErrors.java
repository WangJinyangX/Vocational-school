package dev.vocschool;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.*;
import org.springframework.web.bind.annotation.*;
@RestControllerAdvice
class ApiErrors {
    @ExceptionHandler(DuplicateKeyException.class)
    ProblemDetail conflict(){return ProblemDetail.forStatusAndDetail(HttpStatus.CONFLICT,"Record already exists");}
    @ExceptionHandler(IllegalArgumentException.class)
    ProblemDetail invalid(){return ProblemDetail.forStatusAndDetail(HttpStatus.BAD_REQUEST,"Invalid input");}
}
