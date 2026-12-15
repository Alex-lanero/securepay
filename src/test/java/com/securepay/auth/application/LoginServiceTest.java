package com.securepay.auth.application;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.securepay.auth.application.LoginService.ChallengeIssued;
import com.securepay.auth.application.LoginService.NextStep;
import com.securepay.auth.application.port.AuditLog;
import com.securepay.auth.application.port.CustomerRepository;
import com.securepay.auth.application.port.MfaChallengeRepository;
import com.securepay.auth.application.port.PasswordHasher;
import com.securepay.auth.domain.Customer;
import com.securepay.auth.domain.Email;
import com.securepay.auth.domain.MfaChallenge;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class LoginServiceTest {

    private static final Instant NOW = Instant.parse("2026-12-15T10:00:00Z");
    private static final RequestContext CONTEXT = new RequestContext("10.0.0.1", "junit", "corr-1");
    private static final String DUMMY_HASH = "{argon2}dummy";

    private final CustomerRepository customers = mock(CustomerRepository.class);
    private final MfaChallengeRepository challenges = mock(MfaChallengeRepository.class);
    private final PasswordHasher hasher = mock(PasswordHasher.class);
    private final AuditLog audit = mock(AuditLog.class);
    private LoginService service;

    @BeforeEach
    void setUp() {
        when(hasher.hash(anyString())).thenReturn(DUMMY_HASH); // only called once, for the dummy hash
        service = new LoginService(customers, challenges, hasher, audit, new SecureRandom(),
                Clock.fixed(NOW, ZoneOffset.UTC));
    }

    @Test
    @DisplayName("AC-001-11 (partial) / SPEC-001 §8: unknown email still runs Argon2 against a dummy hash")
    void shouldVerifyAgainstDummyHash_whenEmailIsUnknown() {
        when(customers.findByEmail(any())).thenReturn(Optional.empty());

        assertThatThrownBy(() -> service.login("nobody@example.com", "correct horse battery", CONTEXT))
                .isInstanceOf(AuthenticationFailedException.class);

        verify(hasher).matches("correct horse battery", DUMMY_HASH);
        verify(challenges, never()).save(any());
    }

    @Test
    @DisplayName("Malformed email behaves exactly like an unknown one (dummy hash, same exception)")
    void shouldBehaveAsUnknownUser_whenEmailIsMalformed() {
        assertThatThrownBy(() -> service.login("not-an-email", "correct horse battery", CONTEXT))
                .isInstanceOf(AuthenticationFailedException.class);

        verify(hasher).matches("correct horse battery", DUMMY_HASH);
    }

    @Test
    @DisplayName("Wrong password fails with the same exception as an unknown email")
    void shouldFail_whenPasswordIsWrong() {
        Customer customer = Customer.register(Email.of("ana@example.com"), "{argon2}real", NOW);
        when(customers.findByEmail(customer.email())).thenReturn(Optional.of(customer));
        when(hasher.matches("wrong password!", "{argon2}real")).thenReturn(false);

        assertThatThrownBy(() -> service.login("ana@example.com", "wrong password!", CONTEXT))
                .isInstanceOf(AuthenticationFailedException.class);
        verify(challenges, never()).save(any());
    }

    @Test
    @DisplayName("AC-001-06 / EC-07: correct password returns a challenge; PENDING_MFA customers go to enrollment")
    void shouldIssueEnrollmentChallenge_whenCustomerIsPendingMfa() {
        Customer customer = Customer.register(Email.of("ana@example.com"), "{argon2}real", NOW);
        when(customers.findByEmail(customer.email())).thenReturn(Optional.of(customer));
        when(hasher.matches(eq("correct horse battery"), eq("{argon2}real"))).thenReturn(true);

        ChallengeIssued issued = service.login("ana@example.com", "correct horse battery", CONTEXT);

        assertThat(issued.nextStep()).isEqualTo(NextStep.MFA_ENROLLMENT);
        assertThat(issued.expiresInSeconds()).isEqualTo(300);
        verify(challenges).save(any(MfaChallenge.class));
    }
}
