package com.securepay.auth.application;

import com.securepay.auth.application.AuditEvent.Outcome;
import com.securepay.auth.application.AuditEvent.Type;
import com.securepay.auth.application.port.AuditLog;
import com.securepay.auth.application.port.CustomerRepository;
import com.securepay.auth.domain.Customer;
import java.time.Instant;
import org.springframework.stereotype.Component;

/**
 * RN-08 applied the same way by login, verifyMfa and confirmMfaEnrollment (one shared counter, P-07).
 * Callers must have loaded the customer with a pessimistic lock and must not roll back on
 * {@link AuthenticationFailedException}, or the failure they just recorded would be lost.
 */
@Component
class Lockout {

    private final CustomerRepository customers;
    private final AuditLog audit;

    Lockout(CustomerRepository customers, AuditLog audit) {
        this.customers = customers;
        this.audit = audit;
    }

    /** EC-08 + RN-08: clears an expired lock; if still locked, rejects without counting (P-10). */
    Customer requireNotLocked(Customer customer, Type attemptType, RequestContext context, Instant now) {
        Customer current = customer.clearExpiredLock(now);
        if (current.isLocked(now)) {
            audit.record(new AuditEvent(attemptType, Outcome.REJECTED_LOCKED, current.id(), context, now));
            throw new AuthenticationFailedException();
        }
        if (!current.equals(customer)) {
            customers.update(current);
        }
        return current;
    }

    /** Records the failure (password or TOTP), emits ACCOUNT_LOCKED on the 5th, and always ends in the generic 401. */
    AuthenticationFailedException fail(Customer customer, Type attemptType, RequestContext context, Instant now) {
        Customer failed = customer.recordFailure(now);
        customers.update(failed);
        audit.record(new AuditEvent(attemptType, Outcome.FAILURE, failed.id(), context, now));
        if (failed.isLocked(now)) {
            audit.record(new AuditEvent(Type.ACCOUNT_LOCKED, Outcome.SUCCESS, failed.id(), context, now));
        }
        return new AuthenticationFailedException();
    }
}
