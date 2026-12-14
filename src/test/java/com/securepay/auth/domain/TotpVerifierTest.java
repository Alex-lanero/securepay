package com.securepay.auth.domain;

import static org.assertj.core.api.Assertions.assertThat;

import com.securepay.auth.domain.TotpVerifier.VerificationResult;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.OptionalLong;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class TotpVerifierTest {

    private static final TotpSecret SECRET =
            TotpSecret.of("12345678901234567890".getBytes(StandardCharsets.US_ASCII));
    /** Fixed instant (RFC 6238 vector T=1111111111, time step 37037037) so periods are deterministic. */
    private static final Instant NOW = Instant.ofEpochSecond(1_111_111_111);
    private static final long CURRENT_STEP = TotpGenerator.timeStep(NOW);

    private final TotpGenerator generator = new TotpGenerator();
    private final TotpVerifier verifier = new TotpVerifier(generator, Clock.fixed(NOW, ZoneOffset.UTC));

    @Test
    @DisplayName("RN-04: code of the current period is accepted")
    void shouldAccept_whenCodeBelongsToCurrentPeriod() {
        VerificationResult result = verifier.verify(SECRET, codeAt(CURRENT_STEP), OptionalLong.empty());

        assertThat(result).isEqualTo(new VerificationResult.Accepted(CURRENT_STEP));
    }

    @Test
    @DisplayName("EC-02: code of the previous period is accepted (drift -1)")
    void shouldAccept_whenCodeBelongsToPreviousPeriod() {
        VerificationResult result = verifier.verify(SECRET, codeAt(CURRENT_STEP - 1), OptionalLong.empty());

        assertThat(result).isEqualTo(new VerificationResult.Accepted(CURRENT_STEP - 1));
    }

    @Test
    @DisplayName("RN-04: code of the next period is accepted (drift +1)")
    void shouldAccept_whenCodeBelongsToNextPeriod() {
        VerificationResult result = verifier.verify(SECRET, codeAt(CURRENT_STEP + 1), OptionalLong.empty());

        assertThat(result).isEqualTo(new VerificationResult.Accepted(CURRENT_STEP + 1));
    }

    @Test
    @DisplayName("EC-03: code from two periods ago is rejected")
    void shouldReject_whenCodeIsTwoPeriodsOld() {
        assertThat(verifier.verify(SECRET, codeAt(CURRENT_STEP - 2), OptionalLong.empty()))
                .isEqualTo(new VerificationResult.Rejected());
    }

    @Test
    @DisplayName("RN-04: code from two periods ahead is rejected")
    void shouldReject_whenCodeIsTwoPeriodsAhead() {
        assertThat(verifier.verify(SECRET, codeAt(CURRENT_STEP + 2), OptionalLong.empty()))
                .isEqualTo(new VerificationResult.Rejected());
    }

    @Test
    @DisplayName("Wrong code is rejected")
    void shouldReject_whenCodeDoesNotMatchAnyPeriodInWindow() {
        TotpCode wrong = TotpCode.of(nextDifferentCode(codeAt(CURRENT_STEP).value()));

        assertThat(verifier.verify(SECRET, wrong, OptionalLong.empty())).isEqualTo(new VerificationResult.Rejected());
    }

    @Test
    @DisplayName("AC-001-08 / EC-04 / RN-05: an already used code is rejected")
    void shouldReject_whenSameCodeIsSubmittedTwice() {
        TotpCode code = codeAt(CURRENT_STEP);
        VerificationResult first = verifier.verify(SECRET, code, OptionalLong.empty());
        long usedStep = ((VerificationResult.Accepted) first).timeStep();

        VerificationResult second = verifier.verify(SECRET, code, OptionalLong.of(usedStep));

        assertThat(second).isEqualTo(new VerificationResult.Rejected());
    }

    @Test
    @DisplayName("RN-05: an unused but older code is rejected once a newer one was accepted")
    void shouldReject_whenCodeIsOlderThanLastUsedStep() {
        VerificationResult result =
                verifier.verify(SECRET, codeAt(CURRENT_STEP - 1), OptionalLong.of(CURRENT_STEP));

        assertThat(result).isEqualTo(new VerificationResult.Rejected());
    }

    @Test
    @DisplayName("RN-05: a code newer than the last used step is still accepted")
    void shouldAccept_whenCodeIsNewerThanLastUsedStep() {
        VerificationResult result =
                verifier.verify(SECRET, codeAt(CURRENT_STEP), OptionalLong.of(CURRENT_STEP - 1));

        assertThat(result).isEqualTo(new VerificationResult.Accepted(CURRENT_STEP));
    }

    @Test
    @DisplayName("Code from another secret is rejected")
    void shouldReject_whenCodeWasGeneratedWithAnotherSecret() {
        TotpSecret other = TotpSecret.of("abcdefghijabcdefghij".getBytes(StandardCharsets.US_ASCII));

        assertThat(verifier.verify(SECRET, generator.generate(other, CURRENT_STEP), OptionalLong.empty()))
                .isEqualTo(new VerificationResult.Rejected());
    }

    private TotpCode codeAt(long step) {
        return generator.generate(SECRET, step);
    }

    /** A 6-digit code that differs from {@code code} and from every code in the ±1 window. */
    private String nextDifferentCode(String code) {
        int candidate = Integer.parseInt(code);
        String result;
        do {
            candidate = (candidate + 1) % 1_000_000;
            result = "%06d".formatted(candidate);
        } while (result.equals(codeAt(CURRENT_STEP - 1).value())
                || result.equals(codeAt(CURRENT_STEP).value())
                || result.equals(codeAt(CURRENT_STEP + 1).value()));
        return result;
    }
}
