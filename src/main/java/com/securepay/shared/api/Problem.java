package com.securepay.shared.api;

import com.fasterxml.jackson.annotation.JsonInclude;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;

/** RFC 9457 body exactly as {@code components.schemas.Problem} in api/openapi.yaml. */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record Problem(String type, String title, int status, String detail, String correlationId, List<FieldError> errors) {

    public static final String BASE = "https://securepay.dev/problems/";

    public record FieldError(String field, String message) {
    }

    public static ResponseEntity<Problem> validation(List<FieldError> errors) {
        return of(HttpStatus.BAD_REQUEST, BASE + "validation-error", "Validation error", errors);
    }

    public static ResponseEntity<Problem> authenticationFailed() {
        return of(HttpStatus.UNAUTHORIZED, BASE + "authentication-failed", "Authentication failed", null);
    }

    public static ResponseEntity<Problem> internalError() {
        return of(HttpStatus.INTERNAL_SERVER_ERROR, "about:blank", "Internal Server Error", null);
    }

    private static ResponseEntity<Problem> of(HttpStatus status, String type, String title, List<FieldError> errors) {
        Problem body = new Problem(type, title, status.value(), null, CorrelationIdFilter.current(), errors);
        return ResponseEntity.status(status).contentType(MediaType.APPLICATION_PROBLEM_JSON).body(body);
    }
}
