package com.securepay.auth.domain;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class Base32Test {

    @ParameterizedTest(name = "\"{0}\" -> {1}")
    @DisplayName("RFC 4648 §10 test vectors (without '=' padding)")
    @CsvSource(value = {
            "'',       ''",
            "f,        MY",
            "fo,       MZXQ",
            "foo,      MZXW6",
            "foob,     MZXW6YQ",
            "fooba,    MZXW6YTB",
            "foobar,   MZXW6YTBOI"
    })
    void shouldMatchRfc4648Vectors_whenEncoding(String input, String expected) {
        assertThat(Base32.encode(input.getBytes(StandardCharsets.US_ASCII))).isEqualTo(expected);
    }

    @ParameterizedTest
    @DisplayName("A 160-bit TOTP secret is 32 Base32 characters")
    @CsvSource("20, 32")
    void shouldProduce32Characters_whenEncoding160Bits(int bytes, int expectedLength) {
        assertThat(Base32.encode(new byte[bytes])).hasSize(expectedLength);
    }
}
