package com.securepay.shared.infrastructure.security;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;

/**
 * Generic 401 in RFC 9457 format, as defined by {@code components.responses.InvalidCredentials} in api/openapi.yaml.
 * The body is constant: it never reflects the request or the exception, so it cannot leak why authentication failed.
 */
final class ProblemAuthenticationEntryPoint implements AuthenticationEntryPoint {

    static final String BODY = """
            {"type":"https://securepay.dev/problems/authentication-failed","title":"Authentication failed","status":401}""";

    @Override
    public void commence(HttpServletRequest request, HttpServletResponse response, AuthenticationException exception)
            throws IOException {
        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        response.setContentType("application/problem+json");
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        response.getWriter().write(BODY);
    }
}
