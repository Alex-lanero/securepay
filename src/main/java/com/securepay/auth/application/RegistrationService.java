package com.securepay.auth.application;

import com.securepay.auth.application.AuditEvent.Outcome;
import com.securepay.auth.application.AuditEvent.Type;
import com.securepay.auth.application.port.AuditLog;
import com.securepay.auth.application.port.CustomerRepository;
import com.securepay.auth.application.port.PasswordHasher;
import com.securepay.auth.domain.Customer;
import com.securepay.auth.domain.Email;
import com.securepay.auth.domain.PasswordPolicy;
import java.time.Clock;
import java.time.Instant;
import org.springframework.stereotype.Service;

/**
 * registerCustomer (AC-001-01..03). Same outcome whether or not the email exists (anti-enumeration):
 * <ul>
 *   <li>no return value, so the API cannot answer differently;</li>
 *   <li>the password is hashed in both paths, so the response time does not reveal it either.</li>
 * </ul>
 * Not {@code @Transactional}: a single insert, and the unique constraint must be caught here, not at commit time.
 */
@Service
public class RegistrationService {

    private final CustomerRepository customers;
    private final PasswordHasher hasher;
    private final PasswordPolicy policy;
    private final AuditLog audit;
    private final Clock clock;

    public RegistrationService(
            CustomerRepository customers, PasswordHasher hasher, PasswordPolicy policy, AuditLog audit, Clock clock) {
        this.customers = customers;
        this.hasher = hasher;
        this.policy = policy;
        this.audit = audit;
        this.clock = clock;
    }

    public void register(String rawEmail, String rawPassword, RequestContext context) {
        Email email = Email.of(rawEmail);
        String password = policy.validate(rawPassword, email);
        String hash = hasher.hash(password);
        Instant now = clock.instant();

        Customer customer = Customer.register(email, hash, now);
        if (customers.insertIfEmailFree(customer)) {
            audit.record(new AuditEvent(Type.CUSTOMER_REGISTERED, Outcome.SUCCESS, customer.id(), context, now));
        } else {
            audit.record(new AuditEvent(Type.REGISTRATION_DUPLICATE_EMAIL, Outcome.FAILURE, null, context, now));
        }
    }
}
