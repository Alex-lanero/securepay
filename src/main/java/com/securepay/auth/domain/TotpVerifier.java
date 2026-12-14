package com.securepay.auth.domain;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.util.Objects;
import java.util.OptionalLong;

/**
 * Verifies a TOTP code against the current time (RN-04) and the last accepted period (RN-05).
 * <ul>
 *   <li>Accepted window: current period ±{@value #ALLOWED_DRIFT_STEPS}.</li>
 *   <li>Anti-replay: any period {@code <=} the last used one is rejected, even if that exact code was never used.</li>
 *   <li>Every period in the window is compared, in constant time, before deciding: the response time does not
 *       reveal which period matched or whether any did.</li>
 * </ul>
 * The caller must persist {@link VerificationResult.Accepted#timeStep()} as the new last used period.
 */
public final class TotpVerifier {

    static final int ALLOWED_DRIFT_STEPS = 1;

    private final TotpGenerator generator;
    private final Clock clock;

    public TotpVerifier(TotpGenerator generator, Clock clock) {
        this.generator = Objects.requireNonNull(generator, "generator");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    public VerificationResult verify(TotpSecret secret, TotpCode code, OptionalLong lastUsedTimeStep) {
        Objects.requireNonNull(secret, "secret");
        Objects.requireNonNull(code, "code");
        Objects.requireNonNull(lastUsedTimeStep, "lastUsedTimeStep");

        long currentStep = TotpGenerator.timeStep(clock.instant());
        byte[] submitted = code.value().getBytes(StandardCharsets.US_ASCII);

        long matchedStep = Long.MIN_VALUE;
        for (long step = currentStep - ALLOWED_DRIFT_STEPS; step <= currentStep + ALLOWED_DRIFT_STEPS; step++) {
            byte[] expected = generator.generate(secret, step).value().getBytes(StandardCharsets.US_ASCII);
            if (MessageDigest.isEqual(expected, submitted) && matchedStep == Long.MIN_VALUE) {
                matchedStep = step;
            }
        }

        boolean matched = matchedStep != Long.MIN_VALUE;
        boolean replayed = matched && lastUsedTimeStep.isPresent() && matchedStep <= lastUsedTimeStep.getAsLong();
        return matched && !replayed ? new VerificationResult.Accepted(matchedStep) : new VerificationResult.Rejected();
    }

    /** Rejected carries no reason on purpose: callers must answer with the same generic error (anti-enumeration). */
    public sealed interface VerificationResult {

        record Accepted(long timeStep) implements VerificationResult {
        }

        record Rejected() implements VerificationResult {
        }
    }
}
