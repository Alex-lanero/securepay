package com.securepay.auth.api;

import com.securepay.auth.api.AuthDtos.ChallengeRequest;
import com.securepay.auth.api.AuthDtos.LoginRequest;
import com.securepay.auth.api.AuthDtos.MfaChallengeResponse;
import com.securepay.auth.api.AuthDtos.MfaEnrollmentResponse;
import com.securepay.auth.api.AuthDtos.MfaVerifyRequest;
import com.securepay.auth.api.AuthDtos.RefreshRequest;
import com.securepay.auth.api.AuthDtos.RegisterRequest;
import com.securepay.auth.api.AuthDtos.RegisterResponse;
import com.securepay.auth.api.AuthDtos.TokenResponse;
import com.securepay.auth.application.LoginService;
import com.securepay.auth.application.LoginService.ChallengeIssued;
import com.securepay.auth.application.MfaService;
import com.securepay.auth.application.MfaService.EnrollmentStarted;
import com.securepay.auth.application.RegistrationService;
import com.securepay.auth.application.RequestContext;
import com.securepay.auth.application.SessionIssuer.SessionTokens;
import com.securepay.auth.application.SessionService;
import com.securepay.auth.domain.CustomerId;
import com.securepay.shared.api.CorrelationIdFilter;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/** SPEC-001 §7. Who may call each endpoint is declared in {@code SecurityConfig}. */
@RestController
@RequestMapping(path = "/api/v1/auth", consumes = MediaType.APPLICATION_JSON_VALUE,
        produces = MediaType.APPLICATION_JSON_VALUE)
class AuthController {

    private static final int MAX_USER_AGENT = 256;

    private final RegistrationService registration;
    private final LoginService login;
    private final MfaService mfa;
    private final SessionService sessions;

    AuthController(RegistrationService registration, LoginService login, MfaService mfa, SessionService sessions) {
        this.registration = registration;
        this.login = login;
        this.mfa = mfa;
        this.sessions = sessions;
    }

    @PostMapping("/register")
    @ResponseStatus(HttpStatus.ACCEPTED)
    RegisterResponse register(@Valid @RequestBody RegisterRequest body, HttpServletRequest request) {
        registration.register(body.email(), body.password(), context(request));
        return RegisterResponse.ACCEPTED;
    }

    @PostMapping("/login")
    MfaChallengeResponse login(@Valid @RequestBody LoginRequest body, HttpServletRequest request) {
        ChallengeIssued issued = login.login(body.email(), body.password(), context(request));
        return new MfaChallengeResponse(issued.challengeToken().value(), issued.expiresInSeconds(), issued.nextStep().name());
    }

    @PostMapping("/mfa/enrollment")
    MfaEnrollmentResponse startMfaEnrollment(@Valid @RequestBody ChallengeRequest body, HttpServletRequest request) {
        EnrollmentStarted started = mfa.startEnrollment(body.challengeToken(), context(request));
        return new MfaEnrollmentResponse(started.secretBase32(), started.otpauthUri());
    }

    @PostMapping("/mfa/enrollment/confirm")
    TokenResponse confirmMfaEnrollment(@Valid @RequestBody MfaVerifyRequest body, HttpServletRequest request) {
        return tokens(mfa.confirmEnrollment(body.challengeToken(), body.code(), context(request)));
    }

    @PostMapping("/mfa/verify")
    TokenResponse verifyMfa(@Valid @RequestBody MfaVerifyRequest body, HttpServletRequest request) {
        return tokens(mfa.verify(body.challengeToken(), body.code(), context(request)));
    }

    @PostMapping("/token/refresh")
    TokenResponse refreshSession(@Valid @RequestBody RefreshRequest body, HttpServletRequest request) {
        return tokens(sessions.refresh(body.refreshToken(), context(request)));
    }

    /** bearerAuth: the access token was already validated by Spring Security (ES256, exp, amr = pwd + otp). */
    @PostMapping("/logout")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void logout(@AuthenticationPrincipal Jwt accessToken, @Valid @RequestBody RefreshRequest body,
                HttpServletRequest request) {
        CustomerId customer = new CustomerId(UUID.fromString(accessToken.getSubject()));
        sessions.logout(customer, body.refreshToken(), context(request));
    }

    private static TokenResponse tokens(SessionTokens session) {
        return new TokenResponse(session.accessToken(), "Bearer", session.expiresInSeconds(), session.refreshToken().value());
    }

    /**
     * The remote address is the TCP peer: {@code X-Forwarded-For} is not trusted until there is a gateway that sets it
     * (phase 6). The user agent is client input: control characters removed and length capped before it reaches logs.
     */
    private static RequestContext context(HttpServletRequest request) {
        String userAgent = request.getHeader("User-Agent");
        String safeUserAgent = userAgent == null ? "-" : userAgent.replaceAll("[\\p{Cntrl}\"\\\\]", "_");
        if (safeUserAgent.length() > MAX_USER_AGENT) {
            safeUserAgent = safeUserAgent.substring(0, MAX_USER_AGENT);
        }
        return new RequestContext(request.getRemoteAddr(), safeUserAgent, CorrelationIdFilter.current());
    }
}
