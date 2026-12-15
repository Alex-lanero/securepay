package com.securepay.auth.application.port;

/** ADR-0005: Argon2id. Receives passwords already normalized by {@code PasswordPolicy}. */
public interface PasswordHasher {

    String hash(String password);

    boolean matches(String password, String hash);
}
