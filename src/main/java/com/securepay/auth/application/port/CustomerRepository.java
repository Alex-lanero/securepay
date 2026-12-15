package com.securepay.auth.application.port;

import com.securepay.auth.domain.Customer;
import com.securepay.auth.domain.CustomerId;
import com.securepay.auth.domain.Email;
import java.util.Optional;

public interface CustomerRepository {

    Optional<Customer> findByEmail(Email email);

    Optional<Customer> findById(CustomerId id);

    /**
     * Same as the finders above, but the row stays locked until the caller's transaction ends (pessimistic lock).
     * Used by every path that can change the failure counter (RN-08): concurrent attempts on the same account are
     * serialized, so each one sees the previous count. With optimistic locking, parallel attempts that lose the race
     * would be rolled back and never counted, which would let an attacker bypass the lockout.
     */
    Optional<Customer> findByEmailForUpdate(Email email);

    Optional<Customer> findByIdForUpdate(CustomerId id);

    /**
     * Inserts a new customer. Returns {@code false} if the email is already taken, including when two registrations
     * race (the unique constraint decides), so the caller can keep the anti-enumeration response (AC-001-02).
     */
    boolean insertIfEmailFree(Customer customer);

    void update(Customer customer);
}
