package com.securepay.auth.infrastructure.security;

import com.securepay.auth.application.port.PasswordHasher;
import java.util.Map;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.password.DelegatingPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

/**
 * ADR-0005: Argon2id with OWASP minimum parameters (m = 19 MiB, t = 2, p = 1), wrapped in a
 * {@link DelegatingPasswordEncoder} so stored hashes carry their algorithm id ({@code {argon2}...}) and can be migrated.
 */
@Component
public class Argon2PasswordHasher implements PasswordHasher {

    static final int SALT_LENGTH = 16;
    static final int HASH_LENGTH = 32;
    static final int PARALLELISM = 1;
    static final int MEMORY_KIB = 19 * 1024;
    static final int ITERATIONS = 2;

    private final PasswordEncoder encoder;

    public Argon2PasswordHasher() {
        Argon2PasswordEncoder argon2 =
                new Argon2PasswordEncoder(SALT_LENGTH, HASH_LENGTH, PARALLELISM, MEMORY_KIB, ITERATIONS);
        this.encoder = new DelegatingPasswordEncoder("argon2", Map.of("argon2", argon2));
    }

    @Override
    public String hash(String password) {
        return encoder.encode(password);
    }

    @Override
    public boolean matches(String password, String hash) {
        return encoder.matches(password, hash);
    }
}
