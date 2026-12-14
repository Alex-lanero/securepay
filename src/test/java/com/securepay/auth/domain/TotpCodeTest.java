package com.securepay.auth.domain;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatNullPointerException;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class TotpCodeTest {

    @Test
    void shouldCreateCode_whenValueHasSixAsciiDigits() {
        assertThat(TotpCode.of("012345").value()).isEqualTo("012345");
    }

    @ParameterizedTest
    @DisplayName("RN-04: exactly 6 ASCII digits")
    @ValueSource(strings = {
            "",
            "12345",          // 5 digits
            "1234567",        // 7 digits
            "12345a",
            " 12345",
            "123 45",
            "-12345",
            "١٢٣٤٥٦", // Arabic-Indic digits: Character.isDigit() is true for these
            "１２３４５６"  // full-width digits
    })
    void shouldRejectCode_whenValueIsNotSixAsciiDigits(String value) {
        assertThatIllegalArgumentException().isThrownBy(() -> TotpCode.of(value));
    }

    @Test
    void shouldRejectCode_whenValueIsNull() {
        assertThatNullPointerException().isThrownBy(() -> TotpCode.of(null));
    }

    @Test
    @DisplayName("CLAUDE.md §4: OTP codes never appear in logs")
    void shouldNotExposeValue_whenConvertedToString() {
        assertThat(TotpCode.of("123456").toString()).doesNotContain("123456");
    }

    @Test
    void shouldNotExposeValue_whenValidationFails() {
        assertThatIllegalArgumentException()
                .isThrownBy(() -> TotpCode.of("98765x"))
                .withMessageNotContaining("98765");
    }
}
