package com.securepay.auth.infrastructure.persistence;

import com.securepay.auth.application.port.TotpFactorRepository;
import com.securepay.auth.domain.CustomerId;
import com.securepay.auth.domain.TotpFactor;
import java.util.Optional;
import org.springframework.stereotype.Component;

/** Encrypts on the way in and decrypts on the way out: the secret never reaches the database in clear. */
@Component
class JpaTotpFactorRepository implements TotpFactorRepository {

    private final SpringDataTotpFactors jpa;
    private final TotpSecretCipher cipher;

    JpaTotpFactorRepository(SpringDataTotpFactors jpa, TotpSecretCipher cipher) {
        this.jpa = jpa;
        this.cipher = cipher;
    }

    @Override
    public Optional<TotpFactor> findByCustomerId(CustomerId customerId) {
        return jpa.findById(customerId.value()).map(e -> new TotpFactor(
                customerId, cipher.decrypt(customerId, e.secretCiphertext), e.confirmed, e.lastUsedTimeStep));
    }

    /** Updates the managed entity (keeping its version) so a concurrent change fails instead of overwriting. */
    @Override
    public void save(TotpFactor factor) {
        TotpFactorEntity entity = jpa.findById(factor.customerId().value()).orElseGet(() -> {
            TotpFactorEntity created = new TotpFactorEntity();
            created.customerId = factor.customerId().value();
            return created;
        });
        entity.secretCiphertext = cipher.encrypt(factor.customerId(), factor.secret());
        entity.confirmed = factor.confirmed();
        entity.lastUsedTimeStep = factor.lastUsedTimeStep();
        jpa.save(entity);
    }
}
