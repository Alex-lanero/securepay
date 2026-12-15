package com.securepay.auth.application;

/**
 * The single failure the outside world sees for any authentication problem: unknown user, wrong password,
 * wrong or replayed code, expired/consumed/foreign challenge. Deliberately without reason or cause (anti-enumeration).
 */
public final class AuthenticationFailedException extends RuntimeException {

    public AuthenticationFailedException() {
        super("Authentication failed", null, false, false);
    }
}
