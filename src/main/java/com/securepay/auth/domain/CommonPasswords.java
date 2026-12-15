package com.securepay.auth.domain;

/** Port for RN-02's common-password list. Implementations receive the password already NFKC-normalized and lowercased. */
@FunctionalInterface
public interface CommonPasswords {

    boolean contains(String normalizedLowercasePassword);
}
