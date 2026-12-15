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
import org.mockito.ArgumentCaptor;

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
        service = new LoginService(customers, challenges, hasher, new Lockout(customers, audit), audit,
                new SecureRandom(), Clock.fixed(NOW, ZoneOffset.UTC));
    }

    @Test
    @DisplayName("AC-001-11 / SPEC-001 §8: unknown email still runs Argon2 against a dummy hash")
    void shouldVerifyAgainstDummyHash_whenEmailIsUnknown() {
        when(customers.findByEmailForUpdate(any())).thenReturn(Optional.empty());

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
    @DisplayName("RN-08: wrong password fails generically and increments the shared failure counter")
    void shouldCountFailure_whenPasswordIsWrong() {
        Customer customer = existing(0, null);
        when(hasher.matches("wrong password!", "{argon2}real")).thenReturn(false);

        assertThatThrownBy(() -> service.login("ana@example.com", "wrong password!", CONTEXT))
                .isInstanceOf(AuthenticationFailedException.class);

        ArgumentCaptor<Customer> updated = ArgumentCaptor.forClass(Customer.class);
        verify(customers).update(updated.capture());
        assertThat(updated.getValue().failedAttempts()).isEqualTo(1);
        verify(challenges, never()).save(any());
    }

    @Test
    @DisplayName("AC-001-09: the 5th consecutive failure locks the account for 15 minutes and emits ACCOUNT_LOCKED")
    void shouldLockAndEmitEvent_whenFifthFailure() {
        existing(4, null);
        when(hasher.matches(anyString(), eq("{argon2}real"))).thenReturn(false);

        assertThatThrownBy(() -> service.login("ana@example.com", "wrong password!", CONTEXT))
                .isInstanceOf(AuthenticationFailedException.class);

        ArgumentCaptor<Customer> updated = ArgumentCaptor.forClass(Customer.class);
        verify(customers).update(updated.capture());
        assertThat(updated.getValue().lockedUntil()).isEqualTo(NOW.plusSeconds(15 * 60));
        ArgumentCaptor<AuditEvent> events = ArgumentCaptor.forClass(AuditEvent.class);
        verify(audit, org.mockito.Mockito.times(2)).record(events.capture());
        assertThat(events.getAllValues()).extracting(AuditEvent::type)
                .containsExactly(AuditEvent.Type.LOGIN_PASSWORD_FAILED, AuditEvent.Type.ACCOUNT_LOCKED);
    }

    @Test
    @DisplayName("AC-001-10 / P-10: locked account with the CORRECT password -> same exception, Argon2 still runs, nothing counted")
    void shouldRejectWithoutCounting_whenAccountIsLocked() {
        existing(5, NOW.plusSeconds(60));
        when(hasher.matches("correct horse battery", "{argon2}real")).thenReturn(true);

        assertThatThrownBy(() -> service.login("ana@example.com", "correct horse battery", CONTEXT))
                .isInstanceOf(AuthenticationFailedException.class);

        verify(hasher).matches("correct horse battery", "{argon2}real");
        verify(customers, never()).update(any());
        verify(challenges, never()).save(any());
    }

    @Test
    @DisplayName("EC-08: once the lock has expired, login is allowed and the counter goes back to 0")
    void shouldAllowAndResetCounter_whenLockHasExpired() {
        existing(5, NOW); // lock ends exactly now
        when(hasher.matches("correct horse battery", "{argon2}real")).thenReturn(true);

        ChallengeIssued issued = service.login("ana@example.com", "correct horse battery", CONTEXT);

        assertThat(issued).isNotNull();
        ArgumentCaptor<Customer> updated = ArgumentCaptor.forClass(Customer.class);
        verify(customers).update(updated.capture());
        assertThat(updated.getValue().failedAttempts()).isZero();
        assertThat(updated.getValue().lockedUntil()).isNull();
    }

    @Test
    @DisplayName("AC-001-06 / EC-07: correct password returns a challenge; PENDING_MFA customers go to enrollment")
    void shouldIssueEnrollmentChallenge_whenCustomerIsPendingMfa() {
        existing(0, null);
        when(hasher.matches(eq("correct horse battery"), eq("{argon2}real"))).thenReturn(true);

        ChallengeIssued issued = service.login("ana@example.com", "correct horse battery", CONTEXT);

        assertThat(issued.nextStep()).isEqualTo(NextStep.MFA_ENROLLMENT);
        assertThat(issued.expiresInSeconds()).isEqualTo(300);
        verify(challenges).save(any(MfaChallenge.class));
    }

    private Customer existing(int failedAttempts, Instant lockedUntil) {
        Customer registered = Customer.register(Email.of("ana@example.com"), "{argon2}real", NOW);
        Customer customer = new Customer(registered.id(), registered.email(), registered.passwordHash(),
                registered.status(), failedAttempts, lockedUntil, registered.createdAt());
        when(customers.findByEmailForUpdate(customer.email())).thenReturn(Optional.of(customer));
        return customer;
    }
}
