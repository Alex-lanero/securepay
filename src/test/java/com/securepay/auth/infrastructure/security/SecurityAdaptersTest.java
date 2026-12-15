package com.securepay.auth.infrastructure.security;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class SecurityAdaptersTest {

    @Test
    @DisplayName("P-06: the bundled list loads and contains known 12+ character entries")
    void shouldContainKnownCommonPasswords_whenLoaded() {
        CommonPasswordsFile list = new CommonPasswordsFile();

        assertThat(list.size()).isGreaterThan(40_000);
        assertThat(list.contains("1qaz2wsx3edc")).isTrue();
        assertThat(list.contains("qwerty123456")).isTrue();
        assertThat(list.contains("correct horse battery staple, but mine")).isFalse();
    }

    @Test
    @DisplayName("ADR-0005: Argon2id with m=19 MiB, t=2, p=1, prefixed for DelegatingPasswordEncoder")
    void shouldHashWithArgon2idOwaspParameters_whenHashing() {
        Argon2PasswordHasher hasher = new Argon2PasswordHasher();

        String hash = hasher.hash("correct horse battery");

        assertThat(hash).startsWith("{argon2}$argon2id$v=19$m=19456,t=2,p=1$");
        assertThat(hasher.matches("correct horse battery", hash)).isTrue();
        assertThat(hasher.matches("correct horse batterY", hash)).isFalse();
        assertThat(hasher.hash("correct horse battery")).isNotEqualTo(hash); // random salt
    }
}
