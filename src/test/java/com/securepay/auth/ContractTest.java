package com.securepay.auth;

import static com.securepay.auth.AuthTestClient.PASSWORD;
import static org.assertj.core.api.Assertions.assertThat;

import com.securepay.auth.AuthTestClient.Response;
import com.securepay.auth.AuthTestClient.Session;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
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

/**
 * Definition of Done (CLAUDE.md §5): contract and implementation match. Drives every operation through its success
 * and error paths and validates each real response against api/openapi.yaml. The contract is not adapted to the code:
 * a failure here means the implementation is wrong.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = "securepay.rate-limit.requests-per-minute=100000")
@ActiveProfiles("test")
@Import(ContractTest.TestClockConfig.class)
class ContractTest {

    @TestConfiguration
    static class TestClockConfig {
        @Bean
        @Primary
        MutableClock testClock() {
            return new MutableClock();
        }
    }

    @LocalServerPort
    private int port;
    @Autowired
    private MutableClock clock;
    private AuthTestClient api;
    private final List<Response> observed = new ArrayList<>();

    @BeforeEach
    void setUp() {
        clock.set(Instant.now());
        api = new AuthTestClient(port, clock);
        api.observe((path, response) -> observed.add(response));
    }

    @Test
    @DisplayName("Contract: every response of every operation (success and errors) matches api/openapi.yaml")
    void shouldMatchContract_whenExercisingEveryOperation() {
        // registerCustomer: 202 (new and duplicate, RN-02 anti-enumeration), 400 (policy, unknown field, malformed)
        String email = AuthTestClient.newEmail();
        api.register(email, PASSWORD);
        api.register(email, PASSWORD);
        api.register(AuthTestClient.newEmail(), "short");
        api.post("/register", withExtra(Map.of("email", AuthTestClient.newEmail(), "password", PASSWORD)));
        api.post("/register", Map.of("email", "not-an-email", "password", PASSWORD));

        // login: 200 with challenge, 401, 400
        String challenge = api.login(email, PASSWORD).text("challengeToken");
        api.login(email, "wrong password!!");
        api.post("/login", Map.of("email", email));

        // startMfaEnrollment: 200, 401 (unknown challenge), 400
        String secretB32 = api.startEnrollment(challenge).text("secret");
        api.startEnrollment("unknown-challenge");
        api.post("/mfa/enrollment", Map.of());

        // confirmMfaEnrollment: 401 (wrong code), 400 (code format), 200
        var secret = com.securepay.auth.domain.TotpSecret.of(AuthTestClient.base32Decode(secretB32));
        api.confirm(challenge, api.wrongCode(secret));
        api.confirm(challenge, "12ab");
        long step = api.currentStep();
        Response confirmed = api.confirm(challenge, api.code(secret, step));
        Session session = new Session(email, secret, confirmed.text("accessToken"), confirmed.text("refreshToken"), step);

        // verifyMfa: 200, 401
        Session second = api.loginAgain(session);
        String challenge2 = api.login(email, PASSWORD).text("challengeToken");
        api.verify(challenge2, api.wrongCode(secret));

        // refreshSession: 200, 401, 400
        Response refreshed = api.refresh(second.refreshToken());
        api.refresh(second.refreshToken()); // reuse -> 401
        api.post("/token/refresh", Map.of());

        // logout: 400, 204, 401 (no token), 401 (expired token)
        api.post("/logout", Map.of(), Map.of("Authorization", "Bearer " + confirmed.text("accessToken")));
        api.logout(confirmed.text("accessToken"), confirmed.text("refreshToken"));
        api.logout(null, refreshed.text("refreshToken"));
        clock.advance(Duration.ofMinutes(6));
        api.logout(refreshed.text("accessToken"), refreshed.text("refreshToken"));

        Set<String> covered = new TreeSet<>();
        for (Response response : observed) {
            ContractValidator.assertMatchesContract(response);
            covered.add(response.path() + " " + response.status());
        }
        assertThat(covered).contains(
                "/api/v1/auth/register 202", "/api/v1/auth/register 400",
                "/api/v1/auth/login 200", "/api/v1/auth/login 401", "/api/v1/auth/login 400",
                "/api/v1/auth/mfa/enrollment 200", "/api/v1/auth/mfa/enrollment 401", "/api/v1/auth/mfa/enrollment 400",
                "/api/v1/auth/mfa/enrollment/confirm 200", "/api/v1/auth/mfa/enrollment/confirm 401",
                "/api/v1/auth/mfa/enrollment/confirm 400",
                "/api/v1/auth/mfa/verify 200", "/api/v1/auth/mfa/verify 401",
                "/api/v1/auth/token/refresh 200", "/api/v1/auth/token/refresh 401", "/api/v1/auth/token/refresh 400",
                "/api/v1/auth/logout 204", "/api/v1/auth/logout 401", "/api/v1/auth/logout 400");
    }

    @Test
    @DisplayName("Contract self-check: a response the contract does not declare is detected")
    void shouldFailValidation_whenResponseDoesNotMatchContract() {
        Response invented = new Response("/api/v1/auth/login", 200, "{\"unexpected\":true}",
                tools.jackson.databind.json.JsonMapper.builder().build().readTree("{\"unexpected\":true}"),
                java.net.http.HttpHeaders.of(Map.of("Content-Type", List.of("application/json")), (a, b) -> true));

        org.assertj.core.api.Assertions.assertThatThrownBy(() -> ContractValidator.assertMatchesContract(invented))
                .isInstanceOf(AssertionError.class)
                .hasMessageContaining("does not match the contract");
    }

    private static Map<String, String> withExtra(Map<String, String> body) {
        Map<String, String> extended = new LinkedHashMap<>(body);
        extended.put("role", "ADMIN");
        return extended;
    }
}
