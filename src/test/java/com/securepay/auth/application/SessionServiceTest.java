package com.securepay.auth.application;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.securepay.auth.application.AuditEvent.Outcome;
import com.securepay.auth.application.AuditEvent.Type;
import com.securepay.auth.application.SessionIssuer.SessionTokens;
import com.securepay.auth.application.port.AuditLog;
import com.securepay.auth.application.port.CustomerRepository;
import com.securepay.auth.application.port.RefreshTokenRepository;
import com.securepay.auth.domain.Customer;
import com.securepay.auth.domain.CustomerId;
import com.securepay.auth.domain.Email;
import com.securepay.auth.domain.OpaqueToken;
import com.securepay.auth.domain.RefreshToken;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

class SessionServiceTest {

    private static final Instant NOW = Instant.parse("2026-12-15T10:00:00Z");
    private static final RequestContext CONTEXT = new RequestContext("10.0.0.1", "junit", "corr-1");
    private static final OpaqueToken RAW = new OpaqueToken("raw-refresh");

    private final RefreshTokenRepository refreshTokens = mock(RefreshTokenRepository.class);
    private final CustomerRepository customers = mock(CustomerRepository.class);
    private final SessionIssuer issuer = mock(SessionIssuer.class);
    private final AuditLog audit = mock(AuditLog.class);
    private final SessionService service = new SessionService(refreshTokens, customers, issuer, audit,
            Clock.fixed(NOW, ZoneOffset.UTC));

    private final Customer active = Customer.register(Email.of("ana@example.com"), "{argon2}h", NOW).activate();
    private final RefreshToken fresh = RefreshToken.startFamily(active.id(), RAW, NOW.minusSeconds(60));

    private void stored(RefreshToken token) {
        when(refreshTokens.findByTokenHashForUpdate(RAW.hash())).thenReturn(Optional.of(token));
        when(refreshTokens.findByTokenHash(RAW.hash())).thenReturn(Optional.of(token));
    }

    @Test
    @DisplayName("AC-001-12: valid token -> marked used and rotated")
    void shouldMarkUsedAndRotate_whenTokenIsValid() {
        stored(fresh);
        when(customers.findById(active.id())).thenReturn(Optional.of(active));
        SessionTokens rotated = new SessionTokens("jwt", 300, new OpaqueToken("next"));
        when(issuer.rotate(fresh, NOW)).thenReturn(rotated);

        assertThat(service.refresh(RAW.value(), CONTEXT)).isSameAs(rotated);

        ArgumentCaptor<RefreshToken> saved = ArgumentCaptor.forClass(RefreshToken.class);
        verify(refreshTokens).save(saved.capture());
        assertThat(saved.getValue().usedAt()).isEqualTo(NOW);
        verify(refreshTokens, never()).revokeFamily(any(), any());
    }

    @Test
    @DisplayName("AC-001-13: used token -> family revoked + REFRESH_TOKEN_REUSE_DETECTED, even if also expired")
    void shouldRevokeFamily_whenTokenWasAlreadyUsedEvenIfExpired() {
        RefreshToken usedAndExpired = RefreshToken.startFamily(active.id(), RAW, NOW.minus(Duration.ofHours(1)))
                .markUsed(NOW.minus(Duration.ofMinutes(50)));
        stored(usedAndExpired);

        assertThatThrownBy(() -> service.refresh(RAW.value(), CONTEXT)).isInstanceOf(AuthenticationFailedException.class);

        verify(refreshTokens).revokeFamily(usedAndExpired.familyId(), NOW);
        ArgumentCaptor<AuditEvent> event = ArgumentCaptor.forClass(AuditEvent.class);
        verify(audit).record(event.capture());
        assertThat(event.getValue().type()).isEqualTo(Type.REFRESH_TOKEN_REUSE_DETECTED);
        assertThat(event.getValue().customerId()).isEqualTo(active.id());
    }

    @Test
    @DisplayName("Revoked token -> 401 without revoking again or auditing reuse")
    void shouldRejectQuietly_whenTokenIsRevoked() {
        stored(new RefreshToken(fresh.id(), active.id(), fresh.familyId(), RAW.hash(), fresh.expiresAt(), NOW, NOW));

        assertThatThrownBy(() -> service.refresh(RAW.value(), CONTEXT)).isInstanceOf(AuthenticationFailedException.class);

        verify(refreshTokens, never()).revokeFamily(any(), any());
        verify(audit, never()).record(any());
    }

    @Test
    @DisplayName("EC-09: expired, unused token -> 401, family not revoked, token not consumed")
    void shouldRejectWithoutRevoking_whenTokenExpired() {
        stored(RefreshToken.startFamily(active.id(), RAW, NOW.minus(RefreshToken.VALIDITY)));

        assertThatThrownBy(() -> service.refresh(RAW.value(), CONTEXT)).isInstanceOf(AuthenticationFailedException.class);

        verify(refreshTokens, never()).revokeFamily(any(), any());
        verify(refreshTokens, never()).save(any());
    }

    @Test
    @DisplayName("Unknown token, or customer no longer ACTIVE -> generic 401 and nothing issued")
    void shouldReject_whenTokenUnknownOrCustomerNotActive() {
        when(refreshTokens.findByTokenHashForUpdate(any())).thenReturn(Optional.empty());
        assertThatThrownBy(() -> service.refresh("nope", CONTEXT)).isInstanceOf(AuthenticationFailedException.class);

        Customer pending = Customer.register(Email.of("bob@example.com"), "{argon2}h", NOW);
        RefreshToken token = RefreshToken.startFamily(pending.id(), RAW, NOW);
        stored(token);
        when(customers.findById(pending.id())).thenReturn(Optional.of(pending));
        assertThatThrownBy(() -> service.refresh(RAW.value(), CONTEXT)).isInstanceOf(AuthenticationFailedException.class);

        verify(issuer, never()).rotate(any(), any());
    }

    @Test
    @DisplayName("AC-001-14: logout revokes the family and audits LOGOUT")
    void shouldRevokeFamilyAndAudit_whenLoggingOut() {
        stored(fresh);

        service.logout(active.id(), RAW.value(), CONTEXT);

        verify(refreshTokens).revokeFamily(fresh.familyId(), NOW);
        ArgumentCaptor<AuditEvent> event = ArgumentCaptor.forClass(AuditEvent.class);
        verify(audit).record(event.capture());
        assertThat(event.getValue().type()).isEqualTo(Type.LOGOUT);
        assertThat(event.getValue().outcome()).isEqualTo(Outcome.SUCCESS);
    }

    @Test
    @DisplayName("P-10: logout with a refresh token of another customer -> 401, nothing revoked")
    void shouldReject_whenLogoutTokenBelongsToAnotherCustomer() {
        stored(fresh);

        assertThatThrownBy(() -> service.logout(CustomerId.newId(), RAW.value(), CONTEXT))
                .isInstanceOf(AuthenticationFailedException.class);

        verify(refreshTokens, never()).revokeFamily(any(), any());
    }
}
