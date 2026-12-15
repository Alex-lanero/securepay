package com.securepay.auth;

import static com.securepay.auth.AuthTestClient.PASSWORD;
import static org.assertj.core.api.Assertions.assertThat;

import com.securepay.auth.AuthTestClient.Response;
import com.securepay.auth.AuthTestClient.Session;
import com.securepay.auth.application.port.CustomerRepository;
import com.securepay.auth.domain.Customer;
import com.securepay.auth.domain.Email;
import io.micrometer.core.instrument.MeterRegistry;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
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

/** RN-08 lockout (AC-001-09, AC-001-10, AC-001-11, EC-08, P-07, P-10) end to end. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = "securepay.rate-limit.requests-per-minute=100000")
@ActiveProfiles("test")
@Import(LockoutIntegrationTest.TestClockConfig.class)
class LockoutIntegrationTest {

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
    private MeterRegistry meters;
    @Autowired
    private JdbcTemplate jdbc;
    private AuthTestClient api;

    @BeforeEach
    void setUp() {
        clock.set(Instant.now());
        api = new AuthTestClient(port, clock);
    }

    @Test
    @DisplayName("AC-001-09: 4 failures + 5th failure -> locked 15 minutes, ACCOUNT_LOCKED audited and counted")
    void shouldLockAccountAndEmitEvent_whenFifthConsecutiveFailure() {
        String email = registered();
        double lockoutsBefore = meters.counter("auth.lockouts").count();

        for (int i = 0; i < 5; i++) {
            assertThat(api.login(email, "wrong password " + i).status()).isEqualTo(401);
        }

        Customer customer = customer(email);
        assertThat(customer.lockedUntil()).isAfter(clock.instant().plus(Duration.ofMinutes(14)));
        assertThat(auditTypes(customer)).endsWith("LOGIN_PASSWORD_FAILED/FAILURE", "ACCOUNT_LOCKED/SUCCESS");
        assertThat(meters.counter("auth.lockouts").count()).isEqualTo(lockoutsBefore + 1);
    }

    @Test
    @DisplayName("AC-001-10: locked account + CORRECT password -> exactly the same 401 as a wrong password")
    void shouldAnswerLikeWrongPassword_whenAccountIsLocked() {
        String email = registered();
        Response wrong = null;
        for (int i = 0; i < 5; i++) {
            wrong = api.login(email, "wrong password " + i);
        }

        Response locked = api.login(email, PASSWORD);

        assertThat(locked.status()).isEqualTo(401);
        assertThat(withoutCorrelationId(locked)).isEqualTo(withoutCorrelationId(wrong));
        assertThat(auditTypes(customer(email))).endsWith("LOGIN_PASSWORD_FAILED/REJECTED_LOCKED");
    }

    @Test
    @DisplayName("P-10: attempts during the lock are not counted and do not extend it")
    void shouldNotExtendLock_whenAttemptingDuringLock() {
        String email = registered();
        for (int i = 0; i < 5; i++) {
            api.login(email, "wrong password " + i);
        }
        Instant lockedUntil = customer(email).lockedUntil();

        clock.advance(Duration.ofMinutes(10));
        api.login(email, "still wrong password");

        assertThat(customer(email).lockedUntil()).isEqualTo(lockedUntil);
        assertThat(customer(email).failedAttempts()).isEqualTo(5);
    }

    @Test
    @DisplayName("EC-08: when the lock expires, login works again and the counter goes back to 0")
    void shouldAllowLoginAndResetCounter_whenLockExpires() {
        String email = registered();
        for (int i = 0; i < 5; i++) {
            api.login(email, "wrong password " + i);
        }

        clock.advance(Duration.ofMinutes(15));

        assertThat(api.login(email, PASSWORD).status()).isEqualTo(200);
        assertThat(customer(email).failedAttempts()).isZero();
        assertThat(customer(email).lockedUntil()).isNull();
    }

    @Test
    @DisplayName("RN-08: the counter is shared: wrong TOTP codes count; P-07: a locked account rejects the live challenge")
    void shouldLockOnWrongCodesAndRejectLiveChallenge_whenTotpFailuresReachFive() {
        Session session = api.enrolledSession();
        api.login(session.email(), "wrong password 1");
        api.login(session.email(), "wrong password 2");
        clock.advance(Duration.ofSeconds(30));
        String challenge = api.login(session.email(), PASSWORD).text("challengeToken");

        for (int i = 0; i < 3; i++) {
            assertThat(api.verify(challenge, api.wrongCode(session.secret())).status()).isEqualTo(401);
        }
        assertThat(customer(session.email()).isLocked(clock.instant())).isTrue();

        Response withCorrectCode = api.verify(challenge, api.code(session.secret(), api.currentStep()));

        assertThat(withCorrectCode.status()).isEqualTo(401);
        assertThat(auditTypes(customer(session.email())))
                .contains("MFA_FAILED/FAILURE", "ACCOUNT_LOCKED/SUCCESS")
                .endsWith("MFA_FAILED/REJECTED_LOCKED");
    }

    @Test
    @DisplayName("RN-08: a complete login (password + TOTP) resets the counter")
    void shouldResetCounter_whenLoginCompletes() {
        Session session = api.enrolledSession();
        api.login(session.email(), "wrong password 1");
        api.login(session.email(), "wrong password 2");
        assertThat(customer(session.email()).failedAttempts()).isEqualTo(2);

        api.loginAgain(session);

        assertThat(customer(session.email()).failedAttempts()).isZero();
    }

    @Test
    @DisplayName("RN-08 under concurrency: 10 parallel wrong passwords are all counted -> account locked")
    void shouldCountEveryFailure_whenAttemptsArriveInParallel() throws Exception {
        String email = registered();
        CountDownLatch start = new CountDownLatch(1);
        List<Future<Integer>> results = new ArrayList<>();

        try (ExecutorService pool = Executors.newFixedThreadPool(10)) {
            for (int i = 0; i < 10; i++) {
                int attempt = i;
                Callable<Integer> call = () -> {
                    start.await();
                    return api.login(email, "parallel wrong " + attempt).status();
                };
                results.add(pool.submit(call));
            }
            start.countDown();
            for (Future<Integer> result : results) {
                assertThat(result.get()).isEqualTo(401);
            }
        }

        Customer customer = customer(email);
        assertThat(customer.isLocked(clock.instant())).isTrue();
        assertThat(customer.failedAttempts()).isEqualTo(5);
        assertThat(api.login(email, PASSWORD).status()).isEqualTo(401);
    }

    @Test
    @DisplayName("AC-001-11: unknown email and wrong password take comparable time (medians within ±20 %)")
    void shouldTakeComparableTime_whenEmailIsUnknownOrPasswordIsWrong() {
        String email = registered();
        String unknown = AuthTestClient.newEmail();
        for (int i = 0; i < 3; i++) { // warm-up: JIT, connection, Argon2 memory
            api.login(unknown, "wrong password");
            api.login(email, "wrong password");
            clock.advance(Duration.ofMinutes(16)); // the 5 failures/lock rule is not what this test measures
        }

        List<Long> unknownTimes = new ArrayList<>();
        List<Long> wrongTimes = new ArrayList<>();
        for (int i = 0; i < 12; i++) { // interleaved, so background noise affects both series alike
            unknownTimes.add(timeOf(() -> api.login(unknown, "wrong password")));
            wrongTimes.add(timeOf(() -> api.login(email, "wrong password")));
            if (i % 4 == 3) {
                clock.advance(Duration.ofMinutes(16));
            }
        }

        double ratio = (double) median(unknownTimes) / median(wrongTimes);
        assertThat(ratio).as("unknown/wrong median ratio").isBetween(0.8, 1.2);
    }

    private String registered() {
        String email = AuthTestClient.newEmail();
        assertThat(api.register(email, PASSWORD).status()).isEqualTo(202);
        return email;
    }

    private Customer customer(String email) {
        return customers.findByEmail(Email.of(email)).orElseThrow();
    }

    private List<String> auditTypes(Customer customer) {
        return jdbc.queryForList(
                "select event_type || '/' || outcome from audit_events where customer_id = ? order by id",
                String.class, customer.id().value());
    }

    private static String withoutCorrelationId(Response response) {
        return response.raw().replaceAll("\"correlationId\":\"[^\"]*\"", "");
    }

    private static long timeOf(Runnable action) {
        long start = System.nanoTime();
        action.run();
        return System.nanoTime() - start;
    }

    private static long median(List<Long> values) {
        List<Long> sorted = values.stream().sorted().toList();
        return sorted.get(sorted.size() / 2);
    }
}
