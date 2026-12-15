package com.securepay.auth.domain;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatIllegalStateException;

import java.security.SecureRandom;
import java.time.Instant;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** OpaqueToken, MfaChallenge, TotpFactor, RefreshToken and Customer: small value objects with security rules. */
class TokensAndChallengeTest {

    private static final Instant NOW = Instant.parse("2026-12-15T10:00:00Z");
    private static final CustomerId CUSTOMER = CustomerId.newId();
    private final SecureRandom random = new SecureRandom();

    @Test
    @DisplayName("SPEC-001 §8: 256-bit Base64URL token (43 chars, no padding)")
    void shouldGenerate256BitBase64UrlToken_whenGenerating() {
        OpaqueToken token = OpaqueToken.generate(random);

        assertThat(token.value()).hasSize(43).matches("[A-Za-z0-9_-]+");
        assertThat(OpaqueToken.generate(random)).isNotEqualTo(token);
    }

    @Test
    @DisplayName("ADR-0004: only the SHA-256 is stored; toString never shows the value")
    void shouldExposeOnlyHash_whenStoredOrPrinted() {
        OpaqueToken token = new OpaqueToken("abc");

        // SHA-256("abc"), FIPS 180-2 test vector
        assertThat(token.hash()).isEqualTo("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assertThat(token.toString()).doesNotContain("abc");
    }

    @Test
    @DisplayName("RN-06: challenge valid for 5 minutes; at the expiry instant it is already expired (EC-05)")
    void shouldExpire_whenFiveMinutesHavePassed() {
        MfaChallenge challenge = MfaChallenge.issue(CUSTOMER, OpaqueToken.generate(random), NOW);

        assertThat(challenge.isUsable(NOW.plusSeconds(299))).isTrue();
        assertThat(challenge.isUsable(NOW.plusSeconds(300))).isFalse();
    }

    @Test
    @DisplayName("RN-06: expiry truncated to microseconds, so database rounding can never extend it beyond 5 minutes")
    void shouldTruncateExpiryToMicros_whenNowHasSubMicrosecondPrecision() {
        Instant now = Instant.parse("2026-12-15T10:00:00.444159500Z"); // Windows clocks tick in 100 ns

        MfaChallenge challenge = MfaChallenge.issue(CUSTOMER, OpaqueToken.generate(random), now);
        RefreshToken refresh = RefreshToken.startFamily(CUSTOMER, OpaqueToken.generate(random), now);

        assertThat(challenge.expiresAt()).isEqualTo(Instant.parse("2026-12-15T10:05:00.444159Z"));
        assertThat(refresh.expiresAt()).isEqualTo(Instant.parse("2026-12-15T10:30:00.444159Z"));
    }

    @Test
    @DisplayName("RN-06 / EC-05: a consumed challenge cannot be used or consumed again")
    void shouldBeUnusable_whenConsumed() {
        MfaChallenge consumed = MfaChallenge.issue(CUSTOMER, OpaqueToken.generate(random), NOW).consume();

        assertThat(consumed.isUsable(NOW)).isFalse();
        assertThatIllegalStateException().isThrownBy(consumed::consume);
    }

    @Test
    @DisplayName("P-05: enrollment starts at most once per challenge and does not consume it")
    void shouldStartEnrollmentOnlyOnce_whenSameChallenge() {
        MfaChallenge started = MfaChallenge.issue(CUSTOMER, OpaqueToken.generate(random), NOW).startEnrollment();

        assertThat(started.isUsable(NOW)).isTrue();
        assertThatIllegalStateException().isThrownBy(started::startEnrollment);
    }

    @Test
    @DisplayName("RN-05: a factor only accepts time steps newer than the last used one")
    void shouldConfirmAndRejectOlderSteps_whenAcceptingCodes() {
        TotpFactor pending = TotpFactor.pending(CUSTOMER, TotpSecret.generate(random));
        assertThat(pending.confirmed()).isFalse();
        assertThat(pending.lastUsed()).isEmpty();

        TotpFactor used = pending.accept(100);

        assertThat(used.confirmed()).isTrue();
        assertThat(used.lastUsed()).hasValue(100);
        assertThatIllegalArgumentException().isThrownBy(() -> used.accept(100));
        assertThatIllegalArgumentException().isThrownBy(() -> used.accept(99));
        assertThat(used.accept(101).lastUsed()).hasValue(101);
    }

    @Test
    @DisplayName("RN-07: refresh token valid 30 minutes, first of a new family")
    void shouldStartNewFamilyWithThirtyMinutes_whenOpeningSession() {
        OpaqueToken value = OpaqueToken.generate(random);
        RefreshToken first = RefreshToken.startFamily(CUSTOMER, value, NOW);
        RefreshToken second = RefreshToken.startFamily(CUSTOMER, OpaqueToken.generate(random), NOW);

        assertThat(first.expiresAt()).isEqualTo(NOW.plusSeconds(1800));
        assertThat(first.tokenHash()).isEqualTo(value.hash());
        assertThat(first.familyId()).isNotEqualTo(second.familyId());
        assertThat(first.usedAt()).isNull();
        assertThat(first.revokedAt()).isNull();
    }

    @Test
    @DisplayName("RN-03: new customers start PENDING_MFA and only those can be activated")
    void shouldActivateOnlyOnce_whenCustomerIsPendingMfa() {
        Customer pending = Customer.register(Email.of("ana@example.com"), "{argon2}hash", NOW);
        assertThat(pending.status()).isEqualTo(CustomerStatus.PENDING_MFA);

        Customer active = pending.activate();

        assertThat(active.status()).isEqualTo(CustomerStatus.ACTIVE);
        assertThat(active.id()).isEqualTo(pending.id());
        assertThatIllegalStateException().isThrownBy(active::activate);
        assertThat(active.toString()).doesNotContain("hash").doesNotContain("ana@");
    }

    @Test
    void shouldRejectNegativeFailedAttempts_whenBuildingCustomer() {
        assertThatIllegalArgumentException().isThrownBy(() -> new Customer(
                CUSTOMER, Email.of("ana@example.com"), "h", CustomerStatus.ACTIVE, -1, null, NOW));
    }
}
