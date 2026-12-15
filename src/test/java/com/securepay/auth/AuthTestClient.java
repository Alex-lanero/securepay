package com.securepay.auth;

import static org.assertj.core.api.Assertions.assertThat;

import com.securepay.auth.domain.TotpGenerator;
import com.securepay.auth.domain.TotpSecret;
import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import java.util.function.BiConsumer;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * HTTP client for integration tests of the auth API. Every request and response can be observed (the contract test
 * uses that to validate each response against api/openapi.yaml).
 */
public final class AuthTestClient {

    public static final String PASSWORD = "Tr0ub4dor & 3 horses";
    public static final String BASE_PATH = "/api/v1/auth";

    public record Response(String path, int status, String raw, JsonNode body, HttpHeaders headers) {
        public String text(String field) {
            JsonNode node = body.get(field);
            assertThat(node).as("field '%s' in %s", field, raw).isNotNull();
            return node.asString();
        }
    }

    /** A customer who completed enrollment. {@code lastStep} is the TOTP period already used (RN-05). */
    public record Session(String email, TotpSecret secret, String accessToken, String refreshToken, long lastStep) {
    }

    private final HttpClient http = HttpClient.newHttpClient();
    private final JsonMapper json = JsonMapper.builder().build();
    private final TotpGenerator totp = new TotpGenerator();
    private final int port;
    private final MutableClock clock;
    private BiConsumer<String, Response> observer = (path, response) -> { };

    public AuthTestClient(int port, MutableClock clock) {
        this.port = port;
        this.clock = clock;
    }

    public void observe(BiConsumer<String, Response> observer) {
        this.observer = observer;
    }

    // ------------------------------------------------------------------ endpoints

    public Response register(String email, String password) {
        return post("/register", Map.of("email", email, "password", password));
    }

    public Response login(String email, String password) {
        return post("/login", Map.of("email", email, "password", password));
    }

    public Response startEnrollment(String challenge) {
        return post("/mfa/enrollment", Map.of("challengeToken", challenge));
    }

    public Response confirm(String challenge, String code) {
        return post("/mfa/enrollment/confirm", Map.of("challengeToken", challenge, "code", code));
    }

    public Response verify(String challenge, String code) {
        return post("/mfa/verify", Map.of("challengeToken", challenge, "code", code));
    }

    public Response refresh(String refreshToken) {
        return post("/token/refresh", Map.of("refreshToken", refreshToken));
    }

    public Response logout(String accessToken, String refreshToken) {
        Map<String, String> headers = accessToken == null ? Map.of() : Map.of("Authorization", "Bearer " + accessToken);
        return post("/logout", Map.of("refreshToken", refreshToken), headers);
    }

    // ------------------------------------------------------------------ flows

    public Session enrolledSession() {
        String email = newEmail();
        assertThat(register(email, PASSWORD).status()).isEqualTo(202);
        String challenge = login(email, PASSWORD).text("challengeToken");
        TotpSecret secret = TotpSecret.of(base32Decode(startEnrollment(challenge).text("secret")));
        long step = currentStep();
        Response confirmed = confirm(challenge, code(secret, step));
        assertThat(confirmed.status()).as("enrollment confirmation: %s", confirmed.raw()).isEqualTo(200);
        return new Session(email, secret, confirmed.text("accessToken"), confirmed.text("refreshToken"), step);
    }

    /** Full login of an enrolled customer with a never-used code; returns the new session. */
    public Session loginAgain(Session session) {
        clock.advance(java.time.Duration.ofSeconds(30)); // move to a period whose code was never used
        String challenge = login(session.email(), PASSWORD).text("challengeToken");
        long step = currentStep();
        Response verified = verify(challenge, code(session.secret(), step));
        assertThat(verified.status()).as("mfa verify: %s", verified.raw()).isEqualTo(200);
        return new Session(session.email(), session.secret(), verified.text("accessToken"), verified.text("refreshToken"),
                step);
    }

    public String code(TotpSecret secret, long step) {
        return totp.generate(secret, step).value();
    }

    public long currentStep() {
        return TotpGenerator.timeStep(clock.instant());
    }

    /** A 6-digit code that matches no period of the ±1 window. */
    public String wrongCode(TotpSecret secret) {
        long step = currentStep();
        for (int candidate = 0; ; candidate++) {
            String code = "%06d".formatted(candidate);
            if (!code.equals(code(secret, step - 1)) && !code.equals(code(secret, step))
                    && !code.equals(code(secret, step + 1))) {
                return code;
            }
        }
    }

    public static String newEmail() {
        return "user-" + UUID.randomUUID() + "@example.com";
    }

    // ------------------------------------------------------------------ HTTP

    public Response post(String path, Map<String, String> body) {
        return post(path, body, Map.of());
    }

    public Response post(String path, Map<String, String> body, Map<String, String> headers) {
        try {
            HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + BASE_PATH + path))
                    .header("Content-Type", "application/json")
                    .header("Accept", "application/json, application/problem+json")
                    .POST(HttpRequest.BodyPublishers.ofString(json.writeValueAsString(new LinkedHashMap<>(body))));
            headers.forEach(request::header);
            HttpResponse<String> response = http.send(request.build(), HttpResponse.BodyHandlers.ofString());
            JsonNode parsed = response.body().isEmpty() ? json.createObjectNode() : json.readTree(response.body());
            Response result = new Response(BASE_PATH + path, response.statusCode(), response.body(), parsed,
                    response.headers());
            observer.accept(BASE_PATH + path, result);
            return result;
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    static byte[] base32Decode(String encoded) {
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int buffer = 0;
        int bits = 0;
        for (char c : encoded.toCharArray()) {
            buffer = (buffer << 5) | alphabet.indexOf(c);
            bits += 5;
            if (bits >= 8) {
                out.write((buffer >>> (bits - 8)) & 0xff);
                bits -= 8;
            }
        }
        return out.toByteArray();
    }
}
