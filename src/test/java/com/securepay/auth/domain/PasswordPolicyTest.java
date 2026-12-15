package com.securepay.auth.domain;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.securepay.auth.domain.PasswordPolicy.PasswordPolicyViolation;
import com.securepay.auth.domain.PasswordPolicy.PasswordPolicyViolation.Rule;
import java.util.Set;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class PasswordPolicyTest {

    private static final Email EMAIL = Email.of("ana@example.com");
    private final PasswordPolicy policy = new PasswordPolicy(Set.of("qwerty123456")::contains);

    @Test
    void shouldAcceptAndReturnPassword_whenItMeetsEveryRule() {
        assertThat(policy.validate("correct horse battery", EMAIL)).isEqualTo("correct horse battery");
    }

    @Test
    @DisplayName("AC-001-03 / RN-02: 11 characters is too short")
    void shouldReject_whenPasswordHasElevenCharacters() {
        assertViolation("abcdefghijk", Rule.LENGTH);
    }

    @Test
    @DisplayName("RN-02: 12 and 128 characters are the inclusive limits")
    void shouldAccept_whenPasswordIsExactlyAtTheLimits() {
        assertThat(policy.validate("abcdefghijkl", EMAIL)).hasSize(12);
        assertThat(policy.validate("x".repeat(128), EMAIL)).hasSize(128);
    }

    @Test
    @DisplayName("EC-11: 129 characters is too long")
    void shouldReject_whenPasswordHas129Characters() {
        assertViolation("x".repeat(129), Rule.LENGTH);
    }

    @Test
    @DisplayName("EC-11: length counts code points, so 12 emojis (24 UTF-16 units) is a valid 12-character password")
    void shouldCountCodePoints_whenPasswordHasEmojis() {
        String emojis = "🔐".repeat(12);

        assertThat(policy.validate(emojis, EMAIL)).isEqualTo(emojis);
        assertViolation("🔐".repeat(129), Rule.LENGTH);
    }

    @Test
    @DisplayName("EC-11: Unicode allowed and NFKC-normalized (full-width letters become ASCII)")
    void shouldNormalizeWithNfkc_whenPasswordHasCompatibilityCharacters() {
        String fullWidth = "ｃｏｒｒｅｃｔ horse battery"; // "ｃｏｒｒｅｃｔ horse battery"

        assertThat(policy.validate(fullWidth, EMAIL)).isEqualTo("correct horse battery");
        assertThat(PasswordPolicy.normalize(fullWidth)).isEqualTo("correct horse battery");
    }

    @Test
    @DisplayName("RN-02: must not contain the email, case-insensitively")
    void shouldReject_whenPasswordContainsEmail() {
        assertViolation("my-ANA@EXAMPLE.COM-pass", Rule.CONTAINS_EMAIL);
    }

    @Test
    @DisplayName("RN-02 / P-06: common passwords are rejected, case-insensitively")
    void shouldReject_whenPasswordIsCommon() {
        assertViolation("QWERTY123456", Rule.COMMON_PASSWORD);
    }

    @Test
    @DisplayName("RN-02 / P-06: the common-password check happens after NFKC (full-width bypass blocked)")
    void shouldReject_whenCommonPasswordIsWrittenWithFullWidthCharacters() {
        assertViolation("ｑｗｅｒｔｙ123456", Rule.COMMON_PASSWORD);
    }

    @Test
    @DisplayName("CLAUDE.md §4: the violation names the rule, never the password")
    void shouldNotEchoPassword_whenRejecting() {
        assertThatThrownBy(() -> policy.validate("qwerty123456", EMAIL)).hasMessageNotContaining("qwerty");
    }

    private void assertViolation(String password, Rule rule) {
        assertThatThrownBy(() -> policy.validate(password, EMAIL))
                .isInstanceOfSatisfying(PasswordPolicyViolation.class, v -> assertThat(v.rule()).isEqualTo(rule));
    }
}
