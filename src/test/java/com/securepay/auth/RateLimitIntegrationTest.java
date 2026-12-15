package com.securepay.auth;

import static org.assertj.core.api.Assertions.assertThat;

import com.securepay.auth.AuthTestClient.Response;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Primary;
import org.springframework.test.context.ActiveProfiles;

/** SPEC-001 §8 + P-08: 20 requests/minute per IP and endpoint, with the default limit from application.yml. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ActiveProfiles("test")
@Import(RateLimitIntegrationTest.TestClockConfig.class)
class RateLimitIntegrationTest {

    private static final int LIMIT = 20;

    @TestConfiguration
    static class TestClockConfig {
        @Bean
        @Primary
        MutableClock testClock() {
            MutableClock clock = new MutableClock();
            clock.set(Instant.now());
            return clock;
        }
    }

    @LocalServerPort
    private int port;
    @Autowired
    private MutableClock clock;
    private AuthTestClient api;

    @BeforeEach
    void setUp() {
        clock.advance(Duration.ofMinutes(2)); // buckets are shared by the tests of this class: start each one refilled
        api = new AuthTestClient(port, clock);
    }

    @Test
    @DisplayName("§8: request 21 in one minute -> 429 problem+json with Retry-After and type too-many-requests")
    void shouldAnswer429WithRetryAfter_whenLimitExceeded() {
        exhaust("/login");

        Response limited = login();

        assertThat(limited.status()).isEqualTo(429);
        assertThat(limited.headers().firstValue("Retry-After")).hasValueSatisfying(
                seconds -> assertThat(Long.parseLong(seconds)).isBetween(1L, 60L));
        assertThat(limited.headers().firstValue("Content-Type")).hasValueSatisfying(
                type -> assertThat(type).startsWith("application/problem+json"));
        assertThat(limited.text("type")).isEqualTo("https://securepay.dev/problems/too-many-requests");
        assertThat(limited.body().get("status").asInt()).isEqualTo(429);
        assertThat(limited.text("correlationId")).isEqualTo(limited.headers().firstValue("X-Correlation-Id").orElseThrow());
        ContractValidator.assertMatchesContract(limited);
    }

    @Test
    @DisplayName("P-08: the four endpoints are limited, each with its own bucket")
    void shouldLimitEachEndpointSeparately_whenOneIsExhausted() {
        exhaust("/login");
        assertThat(login().status()).isEqualTo(429);

        for (String path : new String[] {"/register", "/mfa/verify", "/mfa/enrollment/confirm"}) {
            exhaust(path); // all 20 accepted although /login is exhausted: its own bucket
            Response limited = call(path);
            assertThat(limited.status()).as("%s is limited too", path).isEqualTo(429);
            ContractValidator.assertMatchesContract(limited); // 429 declared for all four (contract 0.2.0)
        }
    }

    @Test
    @DisplayName("§8: the bucket refills: one minute later requests are accepted again")
    void shouldAcceptAgain_whenOneMinuteHasPassed() {
        exhaust("/login");
        assertThat(login().status()).isEqualTo(429);

        clock.advance(Duration.ofMinutes(1));

        assertThat(login().status()).isEqualTo(401);
    }

    @Test
    @DisplayName("Endpoints outside the list (refresh) are not limited by this filter")
    void shouldNotLimit_whenEndpointIsNotListed() {
        for (int i = 0; i < LIMIT + 5; i++) {
            assertThat(api.refresh("unknown-refresh-token").status()).isEqualTo(401);
        }
    }

    private void exhaust(String path) {
        for (int i = 0; i < LIMIT; i++) {
            assertThat(call(path).status()).as("request %d to %s", i + 1, path).isNotEqualTo(429);
        }
    }

    private Response login() {
        return call("/login");
    }

    /** Cheap requests that pass the filter and then fail on their own (400/401/202): only the counting matters here. */
    private Response call(String path) {
        return switch (path) {
            case "/login" -> api.login(AuthTestClient.newEmail(), "wrong password!!");
            case "/register" -> api.post(path, Map.of("email", "x", "password", "y"));
            default -> api.post(path, Map.of("challengeToken", "unknown", "code", "000000"));
        };
    }
}
