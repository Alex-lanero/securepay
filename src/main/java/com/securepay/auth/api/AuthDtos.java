package com.securepay.auth.api;

import com.securepay.shared.api.validation.CodePointLength;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

/**
 * Request and response bodies of api/openapi.yaml (tag Authentication). Requests are explicit records: there is no
 * binding to entities, and unknown fields are rejected by Jackson (EC-12). {@code toString()} of anything holding a
 * credential is masked.
 */
final class AuthDtos {

    private AuthDtos() {
    }

    /*
     * Email: no @Email here on purpose. EC-01 requires "  Ana@Example.COM " to work, and @Email would reject it
     * before it is normalized. The format is enforced by the domain value object Email after normalization (-> 400).
     * The edge still bounds size and presence. Same for LoginRequest.
     */
    record RegisterRequest(
            @NotBlank @Size(max = 300) String email,
            @NotNull @CodePointLength(min = 12, max = 128) String password) {
        @Override
        public String toString() {
            return "RegisterRequest[***]";
        }
    }

    record RegisterResponse(String message) {
        static final RegisterResponse ACCEPTED =
                new RegisterResponse("If the email is valid, registration has been accepted. Log in to continue.");
    }

    record LoginRequest(
            @NotBlank @Size(max = 300) String email,
            @NotNull @CodePointLength(max = 128) String password) {
        @Override
        public String toString() {
            return "LoginRequest[***]";
        }
    }

    record MfaChallengeResponse(String challengeToken, long expiresIn, String nextStep) {
        @Override
        public String toString() {
            return "MfaChallengeResponse[***]";
        }
    }

    record ChallengeRequest(@NotBlank @Size(max = 64) String challengeToken) {
        @Override
        public String toString() {
            return "ChallengeRequest[***]";
        }
    }

    record MfaEnrollmentResponse(String secret, String otpauthUri) {
        @Override
        public String toString() {
            return "MfaEnrollmentResponse[***]";
        }
    }

    record MfaVerifyRequest(
            @NotBlank @Size(max = 64) String challengeToken,
            @NotNull @Pattern(regexp = "^[0-9]{6}$", message = "must be 6 digits") String code) {
        @Override
        public String toString() {
            return "MfaVerifyRequest[***]";
        }
    }

    record RefreshRequest(@NotBlank @Size(max = 64) String refreshToken) {
        @Override
        public String toString() {
            return "RefreshRequest[***]";
        }
    }

    record TokenResponse(String accessToken, String tokenType, long expiresIn, String refreshToken) {
        @Override
        public String toString() {
            return "TokenResponse[***]";
        }
    }
}
