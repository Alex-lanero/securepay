package com.securepay.auth.domain;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class EmailTest {

    @Test
    @DisplayName("EC-01 / RN-01: email is trimmed and lowercased")
    void shouldNormalize_whenEmailHasUppercaseAndSpaces() {
        assertThat(Email.of("  Ana.Garcia@Example.COM \t").value()).isEqualTo("ana.garcia@example.com");
    }

    @ParameterizedTest
    @DisplayName("RN-01: format is validated")
    @ValueSource(strings = {"", "ana", "ana@", "@example.com", "ana@example", "ana garcia@example.com", "a@b@c.com"})
    void shouldReject_whenFormatIsInvalid(String raw) {
        assertThatThrownBy(() -> Email.of(raw)).isInstanceOf(Email.InvalidEmailException.class);
    }

    @Test
    void shouldReject_whenLongerThan254Characters() {
        String local = "a".repeat(64);
        String domain = "b".repeat(186) + ".com"; // 64 + 1 + 190 = 255
        assertThatThrownBy(() -> Email.of(local + "@" + domain)).isInstanceOf(Email.InvalidEmailException.class);
    }

    @Test
    @DisplayName("Domain invariant: the constructor does not accept a non-normalized value")
    void shouldReject_whenConstructedWithNonNormalizedValue() {
        assertThatThrownBy(() -> new Email("Ana@example.com")).isInstanceOf(Email.InvalidEmailException.class);
    }

    @Test
    void shouldNotEchoInput_whenRejecting() {
        assertThatThrownBy(() -> Email.of("secret-name@nowhere"))
                .hasMessageNotContaining("secret-name");
    }

    @Test
    @DisplayName("SPEC-001 §10: masked as a***@domain")
    void shouldMaskLocalPart_whenMaskedOrPrinted() {
        Email email = Email.of("ana.garcia@example.com");

        assertThat(email.masked()).isEqualTo("a***@example.com");
        assertThat(email.toString()).doesNotContain("ana.garcia");
    }
}
