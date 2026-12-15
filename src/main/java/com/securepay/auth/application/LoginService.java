package com.securepay.auth.application;

import com.securepay.auth.application.AuditEvent.Outcome;
import com.securepay.auth.application.AuditEvent.Type;
import com.securepay.auth.application.port.AuditLog;
import com.securepay.auth.application.port.CustomerRepository;
import com.securepay.auth.application.port.MfaChallengeRepository;
import com.securepay.auth.application.port.PasswordHasher;
import com.securepay.auth.domain.Customer;
import com.securepay.auth.domain.CustomerStatus;
import com.securepay.auth.domain.Email;
import com.securepay.auth.domain.MfaChallenge;
import com.securepay.auth.domain.OpaqueToken;
import com.securepay.auth.domain.PasswordPolicy;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.util.Optional;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * login (AC-001-06, AC-001-09..11, EC-01, EC-07, EC-08): first factor only. Never returns an access token.
 * <p>
 * Argon2 runs on every path (unknown email against a dummy hash, locked account, wrong or right password), so the
 * response time does not reveal whether the email exists or the account is locked (AC-001-10, AC-001-11).
 * Does not roll back on {@link AuthenticationFailedException}: the failure counter must be committed.
 */
@Service
public class LoginService {

    public enum NextStep { MFA_VERIFY, MFA_ENROLLMENT }

    public record ChallengeIssued(OpaqueToken challengeToken, long expiresInSeconds, NextStep nextStep) {
    }

    private final CustomerRepository customers;
    private final MfaChallengeRepository challenges;
    private final PasswordHasher hasher;
    private final Lockout lockout;
    private final AuditLog audit;
    private final SecureRandom random;
    private final Clock clock;
    private final String dummyHash;

    public LoginService(CustomerRepository customers, MfaChallengeRepository challenges, PasswordHasher hasher,
                        Lockout lockout, AuditLog audit, SecureRandom random, Clock clock) {
        this.customers = customers;
        this.challenges = challenges;
        this.hasher = hasher;
        this.lockout = lockout;
        this.audit = audit;
        this.random = random;
        this.clock = clock;
        this.dummyHash = hasher.hash(OpaqueToken.generate(random).value());
    }

    @Transactional(noRollbackFor = AuthenticationFailedException.class)
    public ChallengeIssued login(String rawEmail, String rawPassword, RequestContext context) {
        String password = PasswordPolicy.normalize(rawPassword);
        Optional<Customer> found = findCustomerForUpdate(rawEmail);
        Instant now = clock.instant();

        boolean passwordMatches = hasher.matches(password, found.map(Customer::passwordHash).orElse(dummyHash));
        if (found.isEmpty()) {
            audit.record(new AuditEvent(Type.LOGIN_PASSWORD_FAILED, Outcome.FAILURE, null, context, now));
            throw new AuthenticationFailedException();
        }

        Customer customer = lockout.requireNotLocked(found.get(), Type.LOGIN_PASSWORD_FAILED, context, now);
        if (!passwordMatches) {
            throw lockout.fail(customer, Type.LOGIN_PASSWORD_FAILED, context, now);
        }

        OpaqueToken token = OpaqueToken.generate(random);
        challenges.save(MfaChallenge.issue(customer.id(), token, now));
        audit.record(new AuditEvent(Type.LOGIN_PASSWORD_OK, Outcome.SUCCESS, customer.id(), context, now));

        NextStep next = customer.status() == CustomerStatus.PENDING_MFA ? NextStep.MFA_ENROLLMENT : NextStep.MFA_VERIFY;
        return new ChallengeIssued(token, MfaChallenge.VALIDITY.toSeconds(), next);
    }

    /** A malformed email cannot belong to anyone: treat it as unknown, not as a different error. */
    private Optional<Customer> findCustomerForUpdate(String rawEmail) {
        try {
            return customers.findByEmailForUpdate(Email.of(rawEmail));
        } catch (Email.InvalidEmailException e) {
            return Optional.empty();
        }
    }
}
