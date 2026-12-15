package com.securepay.auth;

import static org.assertj.core.api.Assertions.assertThat;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.securepay.auth.AuthTestClient.Response;
import com.securepay.auth.AuthTestClient.Session;
import com.securepay.auth.application.port.CustomerRepository;
import com.securepay.auth.application.port.RefreshTokenRepository;
import com.securepay.auth.domain.Email;
import com.securepay.auth.domain.OpaqueToken;
import com.securepay.auth.domain.RefreshToken;
import com.securepay.auth.infrastructure.config.KeyMaterialConfig.JwtSigningKey;
import io.micrometer.core.instrument.MeterRegistry;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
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
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;

/** Refresh rotation and reuse (AC-001-12, AC-001-13, EC-09, EC-10, P-09), logout (AC-001-14) and AC-001-16. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = "securepay.rate-limit.requests-per-minute=100000")
@ActiveProfiles("test")
@Import(SessionIntegrationTest.TestClockConfig.class)
class SessionIntegrationTest {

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
    @Autowired
    private CustomerRepository customers;
    @Autowired
    private RefreshTokenRepository refreshTokens;
    @Autowired
    private JwtSigningKey signingKey;
    @Autowired
    private MeterRegistry meters;
    @Autowired
    private JdbcTemplate jdbc;
    private AuthTestClient api;

    @BeforeEach
    void setUp() {
        clock.set(Instant.now());
        api = new AuthTestClient(port, clock);
    }

    // ------------------------------------------------------------------ refresh

    @Test
    @DisplayName("AC-001-12: valid refresh -> new access + new refresh; the old refresh token is marked used")
    void shouldRotateTokens_whenRefreshTokenIsValid() {
        Session session = api.enrolledSession();

        Response refreshed = api.refresh(session.refreshToken());

        assertThat(refreshed.status()).isEqualTo(200);
        assertThat(refreshed.text("refreshToken")).isNotEqualTo(session.refreshToken());
        assertThat(refreshed.text("accessToken")).isNotEqualTo(session.accessToken());
        assertThat(refreshed.text("tokenType")).isEqualTo("Bearer");
        RefreshToken old = stored(session.refreshToken());
        RefreshToken next = stored(refreshed.text("refreshToken"));
        assertThat(old.isUsed()).isTrue();
        assertThat(next.familyId()).isEqualTo(old.familyId());
        assertThat(next.isUsed()).isFalse();
        assertThat(api.logout(refreshed.text("accessToken"), refreshed.text("refreshToken")).status())
                .as("the new access token is a working bearer token").isEqualTo(204);
    }

    @Test
    @DisplayName("P-09: the rotated token keeps the family's absolute expiry; it does not slide")
    void shouldKeepFamilyExpiry_whenRotating() {
        Session session = api.enrolledSession();
        Instant familyExpiry = stored(session.refreshToken()).expiresAt();

        clock.advance(Duration.ofMinutes(20));
        String second = api.refresh(session.refreshToken()).text("refreshToken");
        assertThat(stored(second).expiresAt()).isEqualTo(familyExpiry);

        clock.advance(Duration.ofMinutes(10)); // 30 minutes after login: the family is over even though 'second' is 10 min old
        assertThat(api.refresh(second).status()).isEqualTo(401);
    }

    @Test
    @DisplayName("AC-001-13 + EC-10: reused refresh token -> 401, whole family revoked, event audited and counted")
    void shouldRevokeWholeFamily_whenRefreshTokenIsReused() {
        Session session = api.enrolledSession();
        String second = api.refresh(session.refreshToken()).text("refreshToken");
        double reuseBefore = meters.counter("auth.refresh.reuse").count();

        Response reuse = api.refresh(session.refreshToken()); // the attacker (or the victim) replays the old one

        assertThat(reuse.status()).isEqualTo(401);
        assertThat(stored(second).isRevoked()).as("the legitimate-looking newest token dies too").isTrue();
        assertThat(api.refresh(second).status()).isEqualTo(401);
        assertThat(auditTypes(session.email())).contains("REFRESH_TOKEN_REUSE_DETECTED/FAILURE");
        assertThat(meters.counter("auth.refresh.reuse").count()).isEqualTo(reuseBefore + 1);
        assertThat(api.loginAgain(session).accessToken()).as("other families (new logins) are not affected").isNotBlank();
    }

    @Test
    @DisplayName("EC-09: expired refresh token -> 401, but it is not theft: nothing revoked, no reuse event")
    void shouldRejectWithoutRevoking_whenRefreshTokenExpired() {
        Session session = api.enrolledSession();

        clock.advance(RefreshToken.VALIDITY);
        Response expired = api.refresh(session.refreshToken());

        assertThat(expired.status()).isEqualTo(401);
        RefreshToken token = stored(session.refreshToken());
        assertThat(token.isRevoked()).isFalse();
        assertThat(token.isUsed()).isFalse();
        assertThat(auditTypes(session.email())).doesNotContain("REFRESH_TOKEN_REUSE_DETECTED/FAILURE");
    }

    @Test
    @DisplayName("SPEC-001 §9: two simultaneous refreshes with one token -> one 200, one 401, family revoked")
    void shouldTreatSecondAsReuse_whenTwoRefreshesRunConcurrently() throws Exception {
        Session session = api.enrolledSession();
        CountDownLatch start = new CountDownLatch(1);
        Callable<Response> refresh = () -> {
            start.await();
            return api.refresh(session.refreshToken());
        };

        List<Response> results;
        try (ExecutorService pool = Executors.newFixedThreadPool(2)) {
            List<Future<Response>> futures = List.of(pool.submit(refresh), pool.submit(refresh));
            start.countDown();
            results = List.of(futures.get(0).get(), futures.get(1).get());
        }

        assertThat(results).extracting(Response::status).containsExactlyInAnyOrder(200, 401);
        String winner = results.stream().filter(r -> r.status() == 200).findFirst().orElseThrow().text("refreshToken");
        assertThat(stored(winner).isRevoked()).isTrue();
    }

    @Test
    @DisplayName("Unknown refresh token -> the same generic 401")
    void shouldReject_whenRefreshTokenIsUnknown() {
        Response unknown = api.refresh(Base64.getUrlEncoder().withoutPadding().encodeToString(new byte[32]));

        assertThat(unknown.status()).isEqualTo(401);
        assertThat(unknown.headers().firstValue("Content-Type")).hasValueSatisfying(
                type -> assertThat(type).startsWith("application/problem+json"));
    }

    // ------------------------------------------------------------------ logout

    @Test
    @DisplayName("AC-001-14: logout -> 204, the refresh token no longer works, LOGOUT audited")
    void shouldRevokeSession_whenLoggingOut() {
        Session session = api.enrolledSession();

        assertThat(api.logout(session.accessToken(), session.refreshToken()).status()).isEqualTo(204);

        assertThat(api.refresh(session.refreshToken()).status()).isEqualTo(401);
        assertThat(auditTypes(session.email())).contains("LOGOUT/SUCCESS")
                .doesNotContain("REFRESH_TOKEN_REUSE_DETECTED/FAILURE");
    }

    @Test
    @DisplayName("P-10: logout with another customer's refresh token -> 401 and that session stays open")
    void shouldReject_whenLogoutRefreshTokenBelongsToAnotherCustomer() {
        Session attacker = api.enrolledSession();
        Session victim = api.enrolledSession();

        assertThat(api.logout(attacker.accessToken(), victim.refreshToken()).status()).isEqualTo(401);

        assertThat(stored(victim.refreshToken()).isRevoked()).isFalse();
        assertThat(api.refresh(victim.refreshToken()).status()).isEqualTo(200);
    }

    // ------------------------------------------------------------------ AC-001-16: protected endpoints

    @Test
    @DisplayName("AC-001-16: no bearer token -> 401 problem+json")
    void shouldReject_whenProtectedEndpointHasNoToken() {
        Session session = api.enrolledSession();

        Response response = api.logout(null, session.refreshToken());

        assertThat(response.status()).isEqualTo(401);
        assertThat(response.text("type")).isNotBlank();
        assertThat(stored(session.refreshToken()).isRevoked()).isFalse();
    }

    @Test
    @DisplayName("AC-001-16: access token with amr=[pwd] only (no second factor), validly signed -> 401")
    void shouldReject_whenAccessTokenLacksSecondFactor() throws Exception {
        Session session = api.enrolledSession();
        String pwdOnly = sign(signingKey.jwk(), JWSAlgorithm.ES256, claims(session, List.of("pwd")));

        assertThat(api.logout(pwdOnly, session.refreshToken()).status()).isEqualTo(401);
        assertThat(api.logout(sign(signingKey.jwk(), JWSAlgorithm.ES256, claims(session, List.of("pwd", "otp"))),
                session.refreshToken()).status()).as("control: same token with both factors is accepted").isEqualTo(204);
    }

    @Test
    @DisplayName("AC-001-16: expired access token (5 minutes, no tolerance) -> 401")
    void shouldReject_whenAccessTokenExpired() {
        Session session = api.enrolledSession();

        clock.advance(Duration.ofMinutes(5));

        assertThat(api.logout(session.accessToken(), session.refreshToken()).status()).isEqualTo(401);
    }

    @Test
    @DisplayName("AC-001-16: token signed with another EC key -> 401")
    void shouldReject_whenAccessTokenSignedWithForeignKey() throws Exception {
        Session session = api.enrolledSession();
        ECKey foreign = new ECKeyGenerator(Curve.P_256).keyID(signingKey.jwk().getKeyID()).generate();

        String forged = sign(foreign, JWSAlgorithm.ES256, claims(session, List.of("pwd", "otp")));

        assertThat(api.logout(forged, session.refreshToken()).status()).isEqualTo(401);
    }

    @Test
    @DisplayName("AC-001-16: alg=none and alg=HS256 (algorithm confusion) -> 401")
    void shouldReject_whenAccessTokenUsesAnotherAlgorithm() throws Exception {
        Session session = api.enrolledSession();
        JWTClaimsSet claims = claims(session, List.of("pwd", "otp"));
        String none = base64Url("{\"alg\":\"none\"}") + "." + base64Url(claims.toString()) + ".";
        SignedJWT hs256 = new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), claims);
        hs256.sign(new MACSigner(signingKey.jwk().toPublicJWK().toJSONString().getBytes(StandardCharsets.UTF_8)));

        assertThat(api.logout(none, session.refreshToken()).status()).isEqualTo(401);
        assertThat(api.logout(hs256.serialize(), session.refreshToken()).status()).isEqualTo(401);
    }

    @Test
    @DisplayName("AC-001-16: a challenge token or a refresh token used as bearer -> 401")
    void shouldReject_whenOpaqueTokenUsedAsBearer() {
        Session session = api.enrolledSession();
        String challenge = api.login(session.email(), AuthTestClient.PASSWORD).text("challengeToken");

        assertThat(api.logout(challenge, session.refreshToken()).status()).isEqualTo(401);
        assertThat(api.logout(session.refreshToken(), session.refreshToken()).status()).isEqualTo(401);
    }

    @Test
    @DisplayName("Default deny: an endpoint nobody declared -> rejected, even with a valid token")
    void shouldDeny_whenEndpointIsNotDeclared() {
        Session session = api.enrolledSession();

        Response response = api.post("/admin", java.util.Map.of(), java.util.Map.of(
                "Authorization", "Bearer " + session.accessToken()));

        assertThat(response.status()).isIn(401, 403);
    }

    // ------------------------------------------------------------------ helpers

    private RefreshToken stored(String rawRefreshToken) {
        return refreshTokens.findByTokenHash(new OpaqueToken(rawRefreshToken).hash()).orElseThrow();
    }

    private List<String> auditTypes(String email) {
        UUID id = customers.findByEmail(Email.of(email)).orElseThrow().id().value();
        return jdbc.queryForList(
                "select event_type || '/' || outcome from audit_events where customer_id = ? order by id", String.class, id);
    }

    private JWTClaimsSet claims(Session session, List<String> amr) {
        UUID id = customers.findByEmail(Email.of(session.email())).orElseThrow().id().value();
        Instant now = clock.instant();
        return new JWTClaimsSet.Builder()
                .subject(id.toString())
                .issueTime(Date.from(now))
                .expirationTime(Date.from(now.plus(Duration.ofMinutes(5))))
                .jwtID(UUID.randomUUID().toString())
                .claim("amr", amr)
                .build();
    }

    private static String sign(ECKey key, JWSAlgorithm alg, JWTClaimsSet claims) throws Exception {
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(alg).keyID(key.getKeyID()).build(), claims);
        jwt.sign(new ECDSASigner(key));
        return jwt.serialize();
    }

    private static String base64Url(String json) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(json.getBytes(StandardCharsets.UTF_8));
    }
}
