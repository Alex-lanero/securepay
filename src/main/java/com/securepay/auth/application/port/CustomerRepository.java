package com.securepay.auth.application.port;

import com.securepay.auth.domain.Customer;
import com.securepay.auth.domain.CustomerId;
import com.securepay.auth.domain.Email;
import java.util.Optional;

public interface CustomerRepository {

    Optional<Customer> findByEmail(Email email);

    Optional<Customer> findById(CustomerId id);

    /**
     * Inserts a new customer. Returns {@code false} if the email is already taken, including when two registrations
     * race (the unique constraint decides), so the caller can keep the anti-enumeration response (AC-001-02).
     */
    boolean insertIfEmailFree(Customer customer);

    void update(Customer customer);
}
