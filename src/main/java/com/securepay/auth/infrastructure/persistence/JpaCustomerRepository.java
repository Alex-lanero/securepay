package com.securepay.auth.infrastructure.persistence;

import com.securepay.auth.application.port.CustomerRepository;
import com.securepay.auth.domain.Customer;
import com.securepay.auth.domain.CustomerId;
import com.securepay.auth.domain.CustomerStatus;
import com.securepay.auth.domain.Email;
import java.util.Optional;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Component;

@Component
class JpaCustomerRepository implements CustomerRepository {

    private final SpringDataCustomers jpa;

    JpaCustomerRepository(SpringDataCustomers jpa) {
        this.jpa = jpa;
    }

    @Override
    public Optional<Customer> findByEmail(Email email) {
        return jpa.findByEmail(email.value()).map(JpaCustomerRepository::toDomain);
    }

    @Override
    public Optional<Customer> findById(CustomerId id) {
        return jpa.findById(id.value()).map(JpaCustomerRepository::toDomain);
    }

    @Override
    public Optional<Customer> findByEmailForUpdate(Email email) {
        return jpa.lockByEmail(email.value()).map(JpaCustomerRepository::toDomain);
    }

    @Override
    public Optional<Customer> findByIdForUpdate(CustomerId id) {
        return jpa.lockById(id.value()).map(JpaCustomerRepository::toDomain);
    }

    /**
     * Must run outside a caller transaction: {@code saveAndFlush} commits its own, so a duplicate email surfaces here
     * as {@link DataIntegrityViolationException} instead of rolling back the caller at commit time.
     */
    @Override
    public boolean insertIfEmailFree(Customer customer) {
        if (jpa.findByEmail(customer.email().value()).isPresent()) {
            return false;
        }
        try {
            CustomerEntity entity = new CustomerEntity();
            entity.id = customer.id().value();
            copy(customer, entity);
            jpa.saveAndFlush(entity);
            return true;
        } catch (DataIntegrityViolationException raceOnUniqueEmail) {
            return false;
        }
    }

    @Override
    public void update(Customer customer) {
        CustomerEntity entity = jpa.findById(customer.id().value())
                .orElseThrow(() -> new IllegalStateException("Customer not found: " + customer.id()));
        copy(customer, entity);
        jpa.save(entity);
    }

    private static void copy(Customer from, CustomerEntity to) {
        to.email = from.email().value();
        to.passwordHash = from.passwordHash();
        to.status = from.status().name();
        to.failedAttempts = from.failedAttempts();
        to.lockedUntil = from.lockedUntil();
        to.createdAt = from.createdAt();
    }

    private static Customer toDomain(CustomerEntity e) {
        return new Customer(new CustomerId(e.id), new Email(e.email), e.passwordHash,
                CustomerStatus.valueOf(e.status), e.failedAttempts, e.lockedUntil, e.createdAt);
    }
}
