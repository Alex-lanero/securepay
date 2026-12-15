package com.securepay.auth.application.port;

import com.securepay.auth.domain.CustomerId;
import com.securepay.auth.domain.TotpFactor;
import java.util.Optional;

public interface TotpFactorRepository {

    Optional<TotpFactor> findByCustomerId(CustomerId customerId);

    /** Creates or replaces the customer's factor. Concurrent updates must fail, not overwrite (RN-05). */
    void save(TotpFactor factor);
}
