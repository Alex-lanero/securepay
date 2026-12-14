package com.securepay.auth.domain;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatNullPointerException;

import java.security.SecureRandom;
import java.util.HexFormat;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class TotpSecretTest {

    @Test
    @DisplayName("SPEC-001 §8: 160 bit secret")
    void shouldGenerate160BitSecret_whenUsingSecureRandom() {
        TotpSecret secret = TotpSecret.generate(new SecureRandom());

        assertThat(secret.bytes()).hasSize(20);
    }

    @Test
    void shouldGenerateDifferentSecrets_whenCalledTwice() {
        SecureRandom random = new SecureRandom();

        assertThat(TotpSecret.generate(random)).isNotEqualTo(TotpSecret.generate(random));
    }

    @Test
    void shouldRejectSecret_whenLengthIsNot160Bits() {
        assertThatIllegalArgumentException().isThrownBy(() -> TotpSecret.of(new byte[19]));
        assertThatIllegalArgumentException().isThrownBy(() -> TotpSecret.of(new byte[21]));
    }

    @Test
    void shouldRejectSecret_whenBytesAreNull() {
        assertThatNullPointerException().isThrownBy(() -> TotpSecret.of(null));
    }

    @Test
    @DisplayName("Immutability: callers cannot change the secret through the array they passed or received")
    void shouldNotBeMutable_whenCallerModifiesArrays() {
        byte[] input = new byte[20];
        TotpSecret secret = TotpSecret.of(input);

        input[0] = 1;
        secret.bytes()[1] = 1;

        assertThat(secret.bytes()).containsOnly(0);
    }

    @Test
    void shouldBeEqual_whenBytesAreEqual() {
        assertThat(TotpSecret.of(new byte[20]))
                .isEqualTo(TotpSecret.of(new byte[20]))
                .hasSameHashCodeAs(TotpSecret.of(new byte[20]));
    }

    @Test
    @DisplayName("CLAUDE.md §4: TOTP secrets never appear in logs")
    void shouldNotExposeBytes_whenConvertedToString() {
        byte[] bytes = new byte[20];
        bytes[0] = (byte) 0xAB;
        bytes[1] = (byte) 0xCD;
        TotpSecret secret = TotpSecret.of(bytes);

        assertThat(secret.toString())
                .doesNotContainIgnoringCase(HexFormat.of().formatHex(bytes, 0, 2))
                .doesNotContain("-85"); // (byte) 0xAB as printed by Arrays.toString
    }
}
