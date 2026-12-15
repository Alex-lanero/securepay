package com.securepay.auth.infrastructure.persistence;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.Version;
import java.util.UUID;

@Entity
@Table(name = "totp_factors")
class TotpFactorEntity {

    @Id
    @Column(name = "customer_id")
    UUID customerId;

    @Column(name = "secret_ciphertext", nullable = false)
    byte[] secretCiphertext;

    @Column(nullable = false)
    boolean confirmed;

    @Column(name = "last_used_time_step")
    Long lastUsedTimeStep;

    @Version
    Long version;

    protected TotpFactorEntity() {
    }
}
