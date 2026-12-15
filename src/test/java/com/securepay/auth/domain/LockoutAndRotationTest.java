package com.securepay.auth.domain;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.time.Instant;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** RN-08 (Customer lockout) and RN-09 / P-09 (RefreshToken rotation) at domain level. */
class LockoutAndRotationTest {

    private static final Instant NOW = Instant.parse("2026-12-15T10:00:00.123456789Z");

    private static Customer customer() {
        return Customer.register(Email.of("ana@example.com"), "{argon2}hash", NOW);
    }

    private static Customer failedTimes(int times) {
        Customer customer = customer();
        for (int i = 0; i < times; i++) {
            customer = customer.recordFailure(NOW);
        }
        return customer;
    }

    @Test
    @DisplayName("RN-08: 4 failures count but do not lock")
    void shouldNotLock_whenFourFailures() {
        Customer customer = failedTimes(4);

        assertThat(customer.failedAttempts()).isEqualTo(4);
        assertThat(customer.isLocked(NOW)).isFalse();
        assertThat(customer.lockedUntil()).isNull();
    }

    @Test
    @DisplayName("AC-001-09: 5th failure locks for 15 minutes (truncated to micros, never longer)")
    void shouldLockFifteenMinutes_whenFifthFailure() {
        Customer customer = failedTimes(5);

        assertThat(customer.lockedUntil()).isEqualTo(Instant.parse("2026-12-15T10:15:00.123456Z"));
        assertThat(customer.isLocked(NOW.plus(Duration.ofMinutes(14)))).isTrue();
        assertThat(customer.isLocked(customer.lockedUntil())).as("at lockedUntil the lock is over").isFalse();
    }

    @Test
    @DisplayName("P-10: failures while locked are refused, so they can neither count nor extend the lock")
    void shouldRefuseToCount_whenLocked() {
        Customer locked = failedTimes(5);

        assertThatThrownBy(() -> locked.recordFailure(NOW.plusSeconds(60))).isInstanceOf(IllegalStateException.class);
    }

    @Test
    @DisplayName("EC-08: after the lock expires the counter starts again from zero")
    void shouldStartFromZero_whenLockExpired() {
        Customer locked = failedTimes(5);
        Instant later = NOW.plus(Customer.LOCK_DURATION);

        assertThat(locked.clearExpiredLock(NOW)).isSameAs(locked);
        Customer cleared = locked.clearExpiredLock(later);
        assertThat(cleared.failedAttempts()).isZero();
        assertThat(cleared.lockedUntil()).isNull();
        assertThat(locked.recordFailure(later).failedAttempts()).as("first failure after the lock").isEqualTo(1);
    }

    @Test
    @DisplayName("RN-08: a complete login resets the counter; an unlocked customer is unchanged by clearExpiredLock")
    void shouldResetCounter_whenLoginSucceeds() {
        Customer customer = failedTimes(3);

        assertThat(customer.clearExpiredLock(NOW)).isSameAs(customer);
        assertThat(customer.recordSuccessfulLogin().failedAttempts()).isZero();
    }

    @Test
    @DisplayName("RN-09 + P-09: rotation keeps family and absolute expiry, with a new id and hash")
    void shouldKeepFamilyAndExpiry_whenRotating() {
        RefreshToken first = RefreshToken.startFamily(CustomerId.newId(), new OpaqueToken("first"), NOW);

        RefreshToken next = first.markUsed(NOW.plusSeconds(600)).rotate(new OpaqueToken("second"));

        assertThat(next.familyId()).isEqualTo(first.familyId());
        assertThat(next.customerId()).isEqualTo(first.customerId());
        assertThat(next.expiresAt()).isEqualTo(first.expiresAt());
        assertThat(next.id()).isNotEqualTo(first.id());
        assertThat(next.tokenHash()).isEqualTo(new OpaqueToken("second").hash());
        assertThat(next.isUsed()).isFalse();
        assertThat(next.isRevoked()).isFalse();
    }

    @Test
    @DisplayName("RN-09: a refresh token can be marked used only once")
    void shouldMarkUsedOnce_whenRefreshing() {
        RefreshToken token = RefreshToken.startFamily(CustomerId.newId(), new OpaqueToken("t"), NOW);

        RefreshToken used = token.markUsed(NOW);

        assertThat(used.isUsed()).isTrue();
        assertThat(used.usedAt()).isEqualTo(NOW);
        assertThatThrownBy(() -> used.markUsed(NOW)).isInstanceOf(IllegalStateException.class);
    }

    @Test
    @DisplayName("EC-09: expired at expiresAt exactly")
    void shouldExpire_whenReachingExpiresAt() {
        RefreshToken token = RefreshToken.startFamily(CustomerId.newId(), new OpaqueToken("t"), NOW);

        assertThat(token.isExpired(token.expiresAt().minusNanos(1))).isFalse();
        assertThat(token.isExpired(token.expiresAt())).isTrue();
    }
}
