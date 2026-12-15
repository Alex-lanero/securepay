package com.securepay.auth.application;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.securepay.auth.application.port.AuditLog;
import com.securepay.auth.application.port.CustomerRepository;
import com.securepay.auth.application.port.PasswordHasher;
import com.securepay.auth.domain.Customer;
import com.securepay.auth.domain.CustomerStatus;
import com.securepay.auth.domain.PasswordPolicy;
import com.securepay.auth.domain.PasswordPolicy.PasswordPolicyViolation;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

class RegistrationServiceTest {

    private static final RequestContext CONTEXT = new RequestContext("10.0.0.1", "junit", "corr-1");

    private final CustomerRepository customers = mock(CustomerRepository.class);
    private final PasswordHasher hasher = mock(PasswordHasher.class);
    private final AuditLog audit = mock(AuditLog.class);
    private final RegistrationService service = new RegistrationService(customers, hasher,
            new PasswordPolicy(p -> false), audit, Clock.fixed(Instant.parse("2026-12-15T10:00:00Z"), ZoneOffset.UTC));

    @Test
    @DisplayName("AC-001-01: new customer is stored PENDING_MFA with a hashed password and audited")
    void shouldStorePendingMfaCustomer_whenEmailIsNew() {
        when(hasher.hash("correct horse battery")).thenReturn("{argon2}hash");
        when(customers.insertIfEmailFree(any())).thenReturn(true);

        service.register(" Ana@Example.com ", "correct horse battery", CONTEXT);

        ArgumentCaptor<Customer> stored = ArgumentCaptor.forClass(Customer.class);
        verify(customers).insertIfEmailFree(stored.capture());
        assertThat(stored.getValue().status()).isEqualTo(CustomerStatus.PENDING_MFA);
        assertThat(stored.getValue().email().value()).isEqualTo("ana@example.com");
        assertThat(stored.getValue().passwordHash()).isEqualTo("{argon2}hash");
        verify(audit).record(any(AuditEvent.class));
    }

    @Test
    @DisplayName("AC-001-02: duplicate email still hashes (same timing), creates nothing and audits REGISTRATION_DUPLICATE_EMAIL")
    void shouldHashAndAuditDuplicate_whenEmailAlreadyExists() {
        when(hasher.hash(anyString())).thenReturn("{argon2}hash");
        when(customers.insertIfEmailFree(any())).thenReturn(false);

        service.register("ana@example.com", "correct horse battery", CONTEXT);

        verify(hasher).hash("correct horse battery");
        ArgumentCaptor<AuditEvent> event = ArgumentCaptor.forClass(AuditEvent.class);
        verify(audit).record(event.capture());
        assertThat(event.getValue().type()).isEqualTo(AuditEvent.Type.REGISTRATION_DUPLICATE_EMAIL);
        assertThat(event.getValue().customerId()).isNull();
    }

    @Test
    @DisplayName("AC-001-03: a weak password is rejected before hashing or storing anything")
    void shouldRejectWithoutSideEffects_whenPasswordIsTooShort() {
        assertThatThrownBy(() -> service.register("ana@example.com", "abcdefghijk", CONTEXT))
                .isInstanceOf(PasswordPolicyViolation.class);

        verify(hasher, never()).hash(anyString());
        verify(customers, never()).insertIfEmailFree(any());
    }
}
