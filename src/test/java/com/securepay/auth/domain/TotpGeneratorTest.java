package com.securepay.auth.domain;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/**
 * Official test vectors. If any of these fail, the implementation is not interoperable with
 * Google Authenticator / Microsoft Authenticator (RN-04), whatever the other tests say.
 */
class TotpGeneratorTest {

    /** Secret used by both RFC 4226 Appendix D and RFC 6238 Appendix B (SHA-1): ASCII "12345678901234567890". */
    private static final TotpSecret RFC_SECRET =
            TotpSecret.of("12345678901234567890".getBytes(StandardCharsets.US_ASCII));

    private final TotpGenerator generator = new TotpGenerator();

    @ParameterizedTest(name = "counter {0} -> {1}")
    @DisplayName("RFC 4226 Appendix D: HOTP-SHA1 with 6 digits")
    @CsvSource({
            "0, 755224",
            "1, 287082",
            "2, 359152",
            "3, 969429",
            "4, 338314",
            "5, 254676",
            "6, 287922",
            "7, 162583",
            "8, 399871",
            "9, 520489"
    })
    void shouldMatchRfc4226Vectors_whenGeneratingSixDigitCodes(long counter, String expected) {
        assertThat(generator.generate(RFC_SECRET, counter).value()).isEqualTo(expected);
    }

    @ParameterizedTest(name = "T={0}s -> {2}")
    @DisplayName("RFC 6238 Appendix B: TOTP-SHA1, 30 s step, 8 digits")
    @CsvSource({
            "59,          1,        94287082",
            "1111111109,  37037036, 07081804",
            "1111111111,  37037037, 14050471",
            "1234567890,  41152263, 89005924",
            "2000000000,  66666666, 69279037",
            "20000000000, 666666666, 65353130"
    })
    void shouldMatchRfc6238Vectors_whenGeneratingEightDigitCodes(long epochSeconds, long expectedStep, String expected) {
        long step = TotpGenerator.timeStep(Instant.ofEpochSecond(epochSeconds));

        assertThat(step).isEqualTo(expectedStep);
        assertThat(TotpGenerator.truncate(TotpGenerator.hmacSha1(RFC_SECRET, step), 8)).isEqualTo(expected);
    }

    @ParameterizedTest(name = "T={0}s -> step {1}")
    @DisplayName("RN-04: 30 second periods")
    @CsvSource({
            "0,  0",
            "29, 0",
            "30, 1",
            "59, 1",
            "60, 2"
    })
    void shouldUseThirtySecondPeriods_whenComputingTimeStep(long epochSeconds, long expectedStep) {
        assertThat(TotpGenerator.timeStep(Instant.ofEpochSecond(epochSeconds))).isEqualTo(expectedStep);
    }

    @Test
    @DisplayName("RN-04: codes keep leading zeros (always 6 characters)")
    void shouldKeepLeadingZeros_whenCodeIsBelowOneHundredThousand() {
        // RFC 6238 vector T=1111111109 is 07081804 in 8 digits; its last 6 digits are 081804.
        long step = TotpGenerator.timeStep(Instant.ofEpochSecond(1111111109));

        assertThat(generator.generate(RFC_SECRET, step).value()).isEqualTo("081804");
    }
}
