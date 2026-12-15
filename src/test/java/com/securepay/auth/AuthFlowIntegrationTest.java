package com.securepay.auth;

import static org.assertj.core.api.Assertions.assertThat;

import com.securepay.auth.application.port.CustomerRepository;
import com.securepay.auth.domain.CustomerStatus;
import com.securepay.auth.domain.Email;
import com.securepay.auth.domain.TotpGenerator;
import com.securepay.auth.domain.TotpSecret;
import com.securepay.auth.infrastructure.config.KeyMaterialConfig.JwtSigningKey;
import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Primary;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.test.context.ActiveProfiles;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * SPEC-001 end to end over HTTP: registration, login, enrollment, MFA verification and session tokens.
 * Each test uses its own email, so tests do not depend on each other or on their order.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = "securepay.rate-limit.requests-per-minute=100000") // the 20/min limit has its own test
@ActiveProfiles("test")
@Import(AuthFlowIntegrationTest.TestClockConfig.class)
@ExtendWith(OutputCaptureExtension.class)
class AuthFlowIntegrationTest {

    private static final String PASSWORD = "Tr0ub4dor & 3 horses";
    private static final String VALIDATION = "https://securepay.dev/problems/validation-error";
    private static final String AUTH_FAILED = "https://securepay.dev/problems/authentication-failed";

    @TestConfiguration
    static class TestClockConfig {
        @Bean
        @Primary
        MutableClock testClock() {
            return new MutableClock();
        }
    }

    private final HttpClient http = HttpClient.newHttpClient();
    private final JsonMapper json = JsonMapper.builder().build();
    private final TotpGenerator totp = new TotpGenerator();

    @LocalServerPort
    private int port;
    @Autowired
    private MutableClock clock;
    @Autowired
    private CustomerRepository customers;
    @Autowired
    private JwtSigningKey signingKey;

    @BeforeEach
    void resetClock() {
        clock.set(Instant.now());
    }

    // ---------------------------------------------------------------- registration

    @Test
    @DisplayName("AC-001-01: new email and valid password -> 202 and customer PENDING_MFA")
    void shouldAcceptAndCreatePendingMfaCustomer_whenRegisteringNewEmail() {
        String email = newEmail();

        Response response = register(email, PASSWORD);

        assertThat(response.status()).isEqualTo(202);
        assertThat(response.body().get("message").asString()).isNotBlank();
        assertThat(customers.findByEmail(Email.of(email))).get()
                .extracting(c -> c.status()).isEqualTo(CustomerStatus.PENDING_MFA);
    }

    @Test
    @DisplayName("AC-001-02: existing email -> same 202 body, no second customer, original password untouched")
    void shouldAnswerIdenticallyAndKeepOriginal_whenRegisteringExistingEmail() {
        String email = newEmail();
        Response first = register(email, PASSWORD);
        var original = customers.findByEmail(Email.of(email)).orElseThrow();

        Response second = register(email.toUpperCase(), "another valid passphrase");

        assertThat(second.status()).isEqualTo(first.status()).isEqualTo(202);
        assertThat(second.raw()).isEqualTo(first.raw());
        assertThat(customers.findByEmail(Email.of(email))).get().isEqualTo(original);
        assertThat(login(email, "another valid passphrase").status()).isEqualTo(401);
    }

    @Test
    @DisplayName("AC-001-03: 11-character password -> 400 validation-error")
    void shouldRejectWithValidationError_whenPasswordHasElevenCharacters() {
        Response response = register(newEmail(), "abcdefghijk");

        assertProblem(response, 400, VALIDATION);
        assertThat(response.body().get("errors").get(0).get("field").asString()).isEqualTo("password");
    }

    @Test
    @DisplayName("EC-11: 129 characters -> 400; Unicode accepted and NFKC-normalized (login works with the ASCII form)")
    void shouldHandleLengthAndUnicode_whenRegistering() {
        assertProblem(register(newEmail(), "x".repeat(129)), 400, VALIDATION);

        String email = newEmail();
        String fullWidth = "ｃｏｒｒｅｃｔ horse 🔐 battery";
        assertThat(register(email, fullWidth).status()).isEqualTo(202);
        assertThat(login(email, "correct horse 🔐 battery").status()).isEqualTo(200);
    }

    @Test
    @DisplayName("RN-02 / P-06: common passwords and passwords containing the email -> 400")
    void shouldRejectWeakPasswords_whenRegistering() {
        String email = newEmail();

        assertProblem(register(newEmail(), "1qaz2wsx3edc"), 400, VALIDATION);
        assertProblem(register(email, "x" + email + "x"), 400, VALIDATION);
    }

    @Test
    @DisplayName("EC-12 / P-04: unknown JSON field (mass assignment attempt) -> 400, nothing created")
    void shouldRejectUnknownFields_whenRegistering() {
        String email = newEmail();

        Response response = post("/register",
                Map.of("email", email, "password", PASSWORD, "status", "ACTIVE"));

        assertProblem(response, 400, VALIDATION);
        assertThat(customers.findByEmail(Email.of(email))).isEmpty();
    }

    // ---------------------------------------------------------------- login

    @Test
    @DisplayName("EC-01 / EC-07: login normalizes the email; a PENDING_MFA customer is sent to enrollment")
    void shouldIssueEnrollmentChallenge_whenPendingCustomerLogsInWithUnnormalizedEmail() {
        String email = newEmail();
        register(email, PASSWORD);

        Response response = login("  " + email.toUpperCase() + " ", PASSWORD);

        assertThat(response.status()).isEqualTo(200);
        assertThat(response.body().get("nextStep").asString()).isEqualTo("MFA_ENROLLMENT");
        assertThat(response.body().get("expiresIn").asInt()).isEqualTo(300);
        assertThat(response.body().get("challengeToken").asString()).hasSize(43);
    }

    @Test
    @DisplayName("Anti-enumeration: unknown email and wrong password get the identical generic 401 body")
    void shouldAnswerIdentically_whenEmailIsUnknownOrPasswordIsWrong() {
        String email = newEmail();
        register(email, PASSWORD);

        Response unknown = login(newEmail(), PASSWORD);
        Response wrong = login(email, PASSWORD + "!");

        assertProblem(unknown, 401, AUTH_FAILED);
        assertProblem(wrong, 401, AUTH_FAILED);
        assertThat(withoutCorrelationId(unknown)).isEqualTo(withoutCorrelationId(wrong));
    }

    // ---------------------------------------------------------------- enrollment

    @Test
    @DisplayName("AC-001-04: PENDING_MFA customer with a valid challenge receives the secret and the otpauth:// URI")
    void shouldReturnSecretAndOtpauthUri_whenStartingEnrollment() {
        String email = newEmail();
        register(email, PASSWORD);
        String challenge = login(email, PASSWORD).body().get("challengeToken").asString();

        Response response = post("/mfa/enrollment", Map.of("challengeToken", challenge));

        assertThat(response.status()).isEqualTo(200);
        String secret = response.body().get("secret").asString();
        assertThat(secret).matches("[A-Z2-7]{32}");
        assertThat(response.body().get("otpauthUri").asString())
                .startsWith("otpauth://totp/SecurePay%3A")
                .contains("secret=" + secret, "issuer=SecurePay", "digits=6", "period=30")
                .doesNotContain(email);
    }

    @Test
    @DisplayName("P-05 / SPEC-001 §8: the secret is shown only once per challenge")
    void shouldReject_whenStartingEnrollmentTwiceWithSameChallenge() {
        String email = newEmail();
        register(email, PASSWORD);
        String challenge = login(email, PASSWORD).body().get("challengeToken").asString();
        post("/mfa/enrollment", Map.of("challengeToken", challenge));

        assertProblem(post("/mfa/enrollment", Map.of("challengeToken", challenge)), 401, AUTH_FAILED);
    }

    @Test
    @DisplayName("AC-001-05: valid TOTP confirms enrollment -> customer ACTIVE and session tokens issued")
    void shouldActivateCustomerAndIssueTokens_whenConfirmingWithValidCode() {
        Enrolled enrolled = enrollNewCustomer();

        assertThat(enrolled.confirmation().status()).isEqualTo(200);
        assertTokenResponse(enrolled.confirmation());
        assertThat(customers.findByEmail(Email.of(enrolled.email()))).get()
                .extracting(c -> c.status()).isEqualTo(CustomerStatus.ACTIVE);
    }

    @Test
    @DisplayName("Enrollment confirmation with a wrong code -> 401 and the customer stays PENDING_MFA")
    void shouldRejectAndStayPending_whenConfirmingWithWrongCode() {
        String email = newEmail();
        register(email, PASSWORD);
        String challenge = login(email, PASSWORD).body().get("challengeToken").asString();
        TotpSecret secret = secretOf(post("/mfa/enrollment", Map.of("challengeToken", challenge)));

        Response response = confirm(challenge, wrongCode(secret));

        assertProblem(response, 401, AUTH_FAILED);
        assertThat(customers.findByEmail(Email.of(email))).get()
                .extracting(c -> c.status()).isEqualTo(CustomerStatus.PENDING_MFA);
    }

    // ---------------------------------------------------------------- second factor for ACTIVE customers

    @Test
    @DisplayName("AC-001-06: ACTIVE customer with correct password gets a challenge and never an access token")
    void shouldReturnOnlyChallenge_whenActiveCustomerLogsIn() {
        Enrolled enrolled = enrollNewCustomer();

        Response response = login(enrolled.email(), PASSWORD);

        assertThat(response.status()).isEqualTo(200);
        assertThat(response.body().get("nextStep").asString()).isEqualTo("MFA_VERIFY");
        assertThat(response.body().has("accessToken")).isFalse();
        assertThat(response.body().has("refreshToken")).isFalse();
    }

    @Test
    @DisplayName("AC-001-07: valid challenge + correct TOTP -> ES256 access token (5 min, amr pwd+otp) and refresh token")
    void shouldIssueEs256AccessToken_whenVerifyingWithCorrectCode() {
        Enrolled enrolled = enrollNewCustomer();
        String challenge = login(enrolled.email(), PASSWORD).body().get("challengeToken").asString();

        Response response = verify(challenge, nextUnusedCode(enrolled.secret()));

        assertThat(response.status()).isEqualTo(200);
        assertTokenResponse(response);
        Jwt jwt = decode(response.body().get("accessToken").asString());
        assertThat(jwt.getHeaders()).containsEntry("alg", "ES256");
        assertThat(jwt.getClaimAsStringList("amr")).containsExactly("pwd", "otp");
        assertThat(Duration.between(jwt.getIssuedAt(), jwt.getExpiresAt())).isEqualTo(Duration.ofMinutes(5));
        assertThat(jwt.getSubject()).isEqualTo(customers.findByEmail(Email.of(enrolled.email())).orElseThrow().id().toString());
        assertThat(jwt.getId()).isNotBlank();
        assertThat(jwt.getClaims()).doesNotContainKey("email");
    }

    @Test
    @DisplayName("AC-001-08 / EC-04: an already used TOTP code is rejected with another challenge")
    void shouldReject_whenReusingCodeWithAnotherChallenge() {
        Enrolled enrolled = enrollNewCustomer();
        String code = nextUnusedCode(enrolled.secret());
        String first = login(enrolled.email(), PASSWORD).body().get("challengeToken").asString();
        assertThat(verify(first, code).status()).isEqualTo(200);

        String second = login(enrolled.email(), PASSWORD).body().get("challengeToken").asString();

        assertProblem(verify(second, code), 401, AUTH_FAILED);
    }

    @Test
    @DisplayName("EC-05: a consumed challenge cannot be used again")
    void shouldReject_whenChallengeWasAlreadyConsumed() {
        Enrolled enrolled = enrollNewCustomer();
        String challenge = login(enrolled.email(), PASSWORD).body().get("challengeToken").asString();
        assertThat(verify(challenge, nextUnusedCode(enrolled.secret())).status()).isEqualTo(200);
        // The verify above used period s+1. Moving 60 s puts "now" in s+2, whose code was never used: if this request
        // is rejected, it is because the challenge was consumed, not because of anti-replay (RN-05).
        clock.advance(Duration.ofSeconds(60));

        assertProblem(verify(challenge, totp.generate(enrolled.secret(), currentStep()).value()), 401, AUTH_FAILED);
    }

    @Test
    @DisplayName("EC-05: an expired challenge (5 minutes) is rejected even with a correct code")
    void shouldReject_whenChallengeHasExpired() {
        Enrolled enrolled = enrollNewCustomer();
        String challenge = login(enrolled.email(), PASSWORD).body().get("challengeToken").asString();

        clock.advance(Duration.ofMinutes(5));

        assertProblem(verify(challenge, totp.generate(enrolled.secret(), currentStep()).value()), 401, AUTH_FAILED);
    }

    @Test
    @DisplayName("An enrollment challenge cannot be used for MFA verification of a PENDING_MFA customer")
    void shouldReject_whenVerifyingPendingCustomer() {
        String email = newEmail();
        register(email, PASSWORD);
        String challenge = login(email, PASSWORD).body().get("challengeToken").asString();
        TotpSecret secret = secretOf(post("/mfa/enrollment", Map.of("challengeToken", challenge)));

        assertProblem(verify(challenge, totp.generate(secret, currentStep()).value()), 401, AUTH_FAILED);
    }

    @Test
    @DisplayName("SPEC-001 §9: two simultaneous verifications with the same challenge -> exactly one succeeds")
    void shouldLetOnlyOneSucceed_whenVerifyingConcurrentlyWithSameChallenge() throws Exception {
        Enrolled enrolled = enrollNewCustomer();
        String challenge = login(enrolled.email(), PASSWORD).body().get("challengeToken").asString();
        String code = nextUnusedCode(enrolled.secret());
        CountDownLatch start = new CountDownLatch(1);
        Callable<Integer> attempt = () -> {
            start.await();
            return verify(challenge, code).status();
        };

        List<Integer> statuses = new ArrayList<>();
        try (ExecutorService pool = Executors.newFixedThreadPool(2)) {
            Future<Integer> a = pool.submit(attempt);
            Future<Integer> b = pool.submit(attempt);
            start.countDown();
            statuses.add(a.get());
            statuses.add(b.get());
        }

        assertThat(statuses).containsExactlyInAnyOrder(200, 401);
    }

    @Test
    @DisplayName("Invalid code format -> 400 validation-error before any check")
    void shouldRejectWithValidationError_whenCodeIsNotSixDigits() {
        assertProblem(verify("whatever", "12345a"), 400, VALIDATION);
    }

    // ---------------------------------------------------------------- logs and correlation

    @Test
    @DisplayName("AC-001-15: a full flow leaves no password, secret, OTP, token or email in the logs")
    void shouldNotLogAnySecret_whenRunningFullFlow(CapturedOutput output) {
        Enrolled enrolled = enrollNewCustomer();
        String challenge = login(enrolled.email(), PASSWORD).body().get("challengeToken").asString();
        String code = nextUnusedCode(enrolled.secret());
        Response session = verify(challenge, code);

        String logs = output.getAll();
        assertThat(logs).contains("event=MFA_VERIFIED"); // proves the audit lines were captured
        assertThat(logs).doesNotContain(
                PASSWORD,
                enrolled.secretBase32(),
                enrolled.email(),
                challenge,
                session.body().get("accessToken").asString(),
                session.body().get("refreshToken").asString(),
                enrolled.confirmation().body().get("refreshToken").asString());
        assertThat(logs).doesNotContainPattern("code[=:]\\s*" + code);
    }

    @Test
    @DisplayName("Correlation id: a safe client id is echoed and audited; an unsafe one is replaced")
    void shouldPropagateOrReplaceCorrelationId_whenProvidedByClient(CapturedOutput output) {
        String email = newEmail();

        Response safe = post("/register", Map.of("email", email, "password", PASSWORD), "abc-123");
        Response unsafe = post("/login", Map.of("email", email, "password", "nope nope nope"), "evil\" injected=1");

        assertThat(safe.headers().firstValue("X-Correlation-Id")).hasValue("abc-123");
        assertThat(output.getAll()).contains("event=CUSTOMER_REGISTERED", "correlationId=abc-123");
        assertThat(unsafe.headers().firstValue("X-Correlation-Id")).get().asString().doesNotContain("evil");
        assertThat(unsafe.body().get("correlationId").asString())
                .isEqualTo(unsafe.headers().firstValue("X-Correlation-Id").orElseThrow());
    }

    // ---------------------------------------------------------------- helpers

    private record Response(int status, String raw, JsonNode body, java.net.http.HttpHeaders headers) {
    }

    private record Enrolled(String email, String secretBase32, TotpSecret secret, Response confirmation) {
    }

    private Enrolled enrollNewCustomer() {
        String email = newEmail();
        register(email, PASSWORD);
        String challenge = login(email, PASSWORD).body().get("challengeToken").asString();
        Response started = post("/mfa/enrollment", Map.of("challengeToken", challenge));
        TotpSecret secret = secretOf(started);
        Response confirmation = confirm(challenge, totp.generate(secret, currentStep()).value());
        assertThat(confirmation.status()).as("enrollment confirmation").isEqualTo(200);
        return new Enrolled(email, started.body().get("secret").asString(), secret, confirmation);
    }

    /** The enrollment used the current period, so the next accepted code is the one of the next period (drift +1). */
    private String nextUnusedCode(TotpSecret secret) {
        return totp.generate(secret, currentStep() + 1).value();
    }

    private String wrongCode(TotpSecret secret) {
        long step = currentStep();
        for (int candidate = 0; ; candidate++) {
            String code = "%06d".formatted(candidate);
            if (!code.equals(totp.generate(secret, step - 1).value())
                    && !code.equals(totp.generate(secret, step).value())
                    && !code.equals(totp.generate(secret, step + 1).value())) {
                return code;
            }
        }
    }

    private long currentStep() {
        return TotpGenerator.timeStep(clock.instant());
    }

    private TotpSecret secretOf(Response enrollment) {
        return TotpSecret.of(base32Decode(enrollment.body().get("secret").asString()));
    }

    /** Verifies with the PUBLIC key only and accepts ES256 only, as a resource server would (ADR-0004). */
    private Jwt decode(String token) {
        var processor = new com.nimbusds.jwt.proc.DefaultJWTProcessor<com.nimbusds.jose.proc.SecurityContext>();
        processor.setJWSKeySelector(new com.nimbusds.jose.proc.JWSVerificationKeySelector<>(
                com.nimbusds.jose.JWSAlgorithm.ES256,
                new com.nimbusds.jose.jwk.source.ImmutableJWKSet<>(
                        new com.nimbusds.jose.jwk.JWKSet(signingKey.jwk().toPublicJWK()))));
        return new NimbusJwtDecoder(processor).decode(token);
    }

    private void assertTokenResponse(Response response) {
        assertThat(response.body().get("tokenType").asString()).isEqualTo("Bearer");
        assertThat(response.body().get("expiresIn").asInt()).isEqualTo(300);
        assertThat(response.body().get("accessToken").asString()).isNotBlank();
        assertThat(response.body().get("refreshToken").asString()).hasSize(43);
    }

    private void assertProblem(Response response, int status, String type) {
        assertThat(response.status()).isEqualTo(status);
        assertThat(response.headers().firstValue("Content-Type")).get().asString().startsWith("application/problem+json");
        assertThat(response.body().get("type").asString()).isEqualTo(type);
        assertThat(response.body().get("status").asInt()).isEqualTo(status);
        assertThat(response.raw()).doesNotContain("Exception").doesNotContain("at com.");
    }

    private String withoutCorrelationId(Response response) {
        return response.raw().replaceAll("\"correlationId\":\"[^\"]*\"", "");
    }

    private Response register(String email, String password) {
        return post("/register", Map.of("email", email, "password", password));
    }

    private Response login(String email, String password) {
        return post("/login", Map.of("email", email, "password", password));
    }

    private Response confirm(String challenge, String code) {
        return post("/mfa/enrollment/confirm", Map.of("challengeToken", challenge, "code", code));
    }

    private Response verify(String challenge, String code) {
        return post("/mfa/verify", Map.of("challengeToken", challenge, "code", code));
    }

    private Response post(String path, Map<String, String> body) {
        return post(path, body, null);
    }

    private Response post(String path, Map<String, String> body, String correlationId) {
        try {
            HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/api/v1/auth" + path))
                    .header("Content-Type", "application/json")
                    .header("Accept", "application/json, application/problem+json")
                    .POST(HttpRequest.BodyPublishers.ofString(json.writeValueAsString(body)));
            if (correlationId != null) {
                request.header("X-Correlation-Id", correlationId);
            }
            HttpResponse<String> response = http.send(request.build(), HttpResponse.BodyHandlers.ofString());
            JsonNode parsed = response.body().isEmpty() ? json.createObjectNode() : json.readTree(response.body());
            return new Response(response.statusCode(), response.body(), parsed, response.headers());
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static String newEmail() {
        return "user-" + UUID.randomUUID() + "@example.com";
    }

    private static byte[] base32Decode(String encoded) {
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
