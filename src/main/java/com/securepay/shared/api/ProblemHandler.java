package com.securepay.shared.api;

import com.securepay.auth.application.AuthenticationFailedException;
import com.securepay.auth.domain.Email;
import com.securepay.auth.domain.PasswordPolicy.PasswordPolicyViolation;
import java.util.Comparator;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

/**
 * Maps every error to RFC 9457 (CLAUDE.md §4). Bodies never echo input values, exception messages or stack traces.
 */
@RestControllerAdvice
public class ProblemHandler {

    private static final Logger log = LoggerFactory.getLogger(ProblemHandler.class);

    @ExceptionHandler(MethodArgumentNotValidException.class)
    ResponseEntity<Problem> invalidFields(MethodArgumentNotValidException e) {
        List<Problem.FieldError> errors = e.getBindingResult().getFieldErrors().stream()
                .map(f -> new Problem.FieldError(f.getField(), f.getDefaultMessage()))
                .sorted(Comparator.comparing(Problem.FieldError::field).thenComparing(Problem.FieldError::message))
                .toList();
        return Problem.validation(errors);
    }

    /** Malformed JSON, wrong types and unknown fields (EC-12 / P-04). The parser message may quote input: not returned. */
    @ExceptionHandler(HttpMessageNotReadableException.class)
    ResponseEntity<Problem> unreadable(HttpMessageNotReadableException e) {
        return Problem.validation(List.of(new Problem.FieldError("body", "is malformed or has unknown fields")));
    }

    @ExceptionHandler(PasswordPolicyViolation.class)
    ResponseEntity<Problem> weakPassword(PasswordPolicyViolation e) {
        return Problem.validation(List.of(new Problem.FieldError("password", e.rule().message())));
    }

    @ExceptionHandler(Email.InvalidEmailException.class)
    ResponseEntity<Problem> invalidEmail(Email.InvalidEmailException e) {
        return Problem.validation(List.of(new Problem.FieldError("email", "must be a well-formed email address")));
    }

    @ExceptionHandler(AuthenticationFailedException.class)
    ResponseEntity<Problem> authenticationFailed(AuthenticationFailedException e) {
        return Problem.authenticationFailed();
    }

    /** SPEC-001 §9: the loser of a race on the same challenge or factor gets the same generic 401. */
    @ExceptionHandler(OptimisticLockingFailureException.class)
    ResponseEntity<Problem> concurrentUse(OptimisticLockingFailureException e) {
        return Problem.authenticationFailed();
    }

    /** Logged by type and correlation id only: messages of unexpected exceptions can contain anything. */
    @ExceptionHandler(Exception.class)
    ResponseEntity<Problem> unexpected(Exception e) {
        log.error("Unexpected error {} (correlationId={})", e.getClass().getName(), CorrelationIdFilter.current());
        return Problem.internalError();
    }
}
