package com.securepay.auth.application;

import com.securepay.auth.application.AuditEvent.Outcome;
import com.securepay.auth.application.AuditEvent.Type;
import com.securepay.auth.application.SessionIssuer.SessionTokens;
import com.securepay.auth.application.port.AuditLog;
import com.securepay.auth.application.port.CustomerRepository;
import com.securepay.auth.application.port.MfaChallengeRepository;
import com.securepay.auth.application.port.TotpFactorRepository;
import com.securepay.auth.domain.Base32;
import com.securepay.auth.domain.Customer;
import com.securepay.auth.domain.CustomerStatus;
import com.securepay.auth.domain.MfaChallenge;
import com.securepay.auth.domain.OpaqueToken;
import com.securepay.auth.domain.TotpCode;
import com.securepay.auth.domain.TotpFactor;
import com.securepay.auth.domain.TotpGenerator;
import com.securepay.auth.domain.TotpSecret;
import com.securepay.auth.domain.TotpVerifier;
import com.securepay.auth.domain.TotpVerifier.VerificationResult;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Second factor: startMfaEnrollment (AC-001-04), confirmMfaEnrollment (AC-001-05) and verifyMfa (AC-001-07, AC-001-08).
 * Every rejection is the same {@link AuthenticationFailedException}, whatever the reason (EC-05, P-05, RN-05).
 * Concurrent use of the same challenge or factor is resolved by optimistic locking in the adapters (SPEC-001 §9).
 */
@Service
public class MfaService {

    static final String ISSUER = "SecurePay";

    public record EnrollmentStarted(String secretBase32, String otpauthUri) {

        @Override
        public String toString() {
            return "EnrollmentStarted[***]";
        }
    }

    private final MfaChallengeRepository challenges;
    private final CustomerRepository customers;
    private final TotpFactorRepository factors;
    private final TotpVerifier verifier;
    private final SessionIssuer sessions;
    private final Lockout lockout;
    private final AuditLog audit;
    private final SecureRandom random;
    private final Clock clock;

    public MfaService(MfaChallengeRepository challenges, CustomerRepository customers, TotpFactorRepository factors,
                      TotpVerifier verifier, SessionIssuer sessions, Lockout lockout, AuditLog audit,
                      SecureRandom random, Clock clock) {
        this.challenges = challenges;
        this.customers = customers;
        this.factors = factors;
        this.verifier = verifier;
        this.sessions = sessions;
        this.lockout = lockout;
        this.audit = audit;
        this.random = random;
        this.clock = clock;
    }

    /** P-05: issues the secret once per challenge and does not consume it; the secret is shown only here (SPEC-001 §8). */
    @Transactional(noRollbackFor = AuthenticationFailedException.class)
    public EnrollmentStarted startEnrollment(String rawChallengeToken, RequestContext context) {
        Instant now = clock.instant();
        MfaChallenge challenge = usableChallenge(rawChallengeToken, now);
        Customer customer = customerIn(challenge, CustomerStatus.PENDING_MFA, context, now);
        if (challenge.enrollmentStarted()) {
            throw new AuthenticationFailedException();
        }

        TotpSecret secret = TotpSecret.generate(random);
        factors.save(TotpFactor.pending(customer.id(), secret)); // replaces an unconfirmed secret from an older challenge
        challenges.save(challenge.startEnrollment());

        String base32 = Base32.encode(secret.bytes());
        return new EnrollmentStarted(base32, otpauthUri(customer, base32));
    }

    @Transactional(noRollbackFor = AuthenticationFailedException.class)
    public SessionTokens confirmEnrollment(String rawChallengeToken, String rawCode, RequestContext context) {
        Instant now = clock.instant();
        MfaChallenge challenge = usableChallenge(rawChallengeToken, now);
        Customer customer = customerIn(challenge, CustomerStatus.PENDING_MFA, context, now);
        TotpFactor factor = factors.findByCustomerId(customer.id())
                .filter(f -> challenge.enrollmentStarted() && !f.confirmed())
                .orElseThrow(AuthenticationFailedException::new);

        long step = acceptedStep(factor, rawCode, customer, context, now);
        factors.save(factor.accept(step));
        customers.update(customer.activate().recordSuccessfulLogin());
        challenges.save(challenge.consume());
        audit.record(new AuditEvent(Type.MFA_ENROLLED, Outcome.SUCCESS, customer.id(), context, now));
        return sessions.open(customer.id(), now);
    }

    @Transactional(noRollbackFor = AuthenticationFailedException.class)
    public SessionTokens verify(String rawChallengeToken, String rawCode, RequestContext context) {
        Instant now = clock.instant();
        MfaChallenge challenge = usableChallenge(rawChallengeToken, now);
        Customer customer = customerIn(challenge, CustomerStatus.ACTIVE, context, now);
        TotpFactor factor = factors.findByCustomerId(customer.id())
                .filter(TotpFactor::confirmed)
                .orElseThrow(AuthenticationFailedException::new);

        long step = acceptedStep(factor, rawCode, customer, context, now);
        factors.save(factor.accept(step));
        customers.update(customer.recordSuccessfulLogin()); // RN-08: a complete login resets the counter
        challenges.save(challenge.consume());
        audit.record(new AuditEvent(Type.MFA_VERIFIED, Outcome.SUCCESS, customer.id(), context, now));
        return sessions.open(customer.id(), now);
    }

    /** A wrong code counts as a failure in the shared RN-08 counter. */
    private long acceptedStep(TotpFactor factor, String rawCode, Customer customer, RequestContext context, Instant now) {
        VerificationResult result = verifier.verify(factor.secret(), TotpCode.of(rawCode), factor.lastUsed());
        if (result instanceof VerificationResult.Accepted accepted) {
            return accepted.timeStep();
        }
        throw lockout.fail(customer, Type.MFA_FAILED, context, now);
    }

    private MfaChallenge usableChallenge(String rawChallengeToken, Instant now) {
        return challenges.findByTokenHash(new OpaqueToken(rawChallengeToken).hash())
                .filter(c -> c.isUsable(now))
                .orElseThrow(AuthenticationFailedException::new);
    }

    /** Locks the customer row (see CustomerRepository) and applies P-07: a locked account rejects the whole flow. */
    private Customer customerIn(MfaChallenge challenge, CustomerStatus expected, RequestContext context, Instant now) {
        Customer customer = customers.findByIdForUpdate(challenge.customerId())
                .filter(c -> c.status() == expected)
                .orElseThrow(AuthenticationFailedException::new);
        return lockout.requireNotLocked(customer, Type.MFA_FAILED, context, now);
    }

    /** Key URI format: label uses the masked email, as in the contract example; SHA-1, 6 digits and 30 s per RN-04. */
    private static String otpauthUri(Customer customer, String base32) {
        String label = encode(ISSUER + ":" + customer.email().masked());
        return "otpauth://totp/" + label + "?secret=" + base32 + "&issuer=" + encode(ISSUER)
                + "&algorithm=SHA1&digits=6&period=" + TotpGenerator.PERIOD_SECONDS;
    }

    private static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
    }
}
