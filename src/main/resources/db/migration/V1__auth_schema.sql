-- SPEC-001 §6. Secrets are never stored in clear:
--   password_hash      Argon2id (ADR-0005)
--   secret_ciphertext  AES-256-GCM, IV prepended, customer id as associated data
--   token_hash         SHA-256 hex of the opaque token (ADR-0004)

CREATE TABLE customers (
    id              UUID PRIMARY KEY,
    email           VARCHAR(254) NOT NULL,
    password_hash   VARCHAR(255) NOT NULL,
    status          VARCHAR(16)  NOT NULL,
    failed_attempts INTEGER      NOT NULL DEFAULT 0,
    locked_until    TIMESTAMP WITH TIME ZONE,
    created_at      TIMESTAMP WITH TIME ZONE NOT NULL,
    version         BIGINT       NOT NULL,
    CONSTRAINT uk_customers_email UNIQUE (email)
);

CREATE TABLE totp_factors (
    customer_id         UUID PRIMARY KEY REFERENCES customers (id),
    secret_ciphertext   BYTEA   NOT NULL,
    confirmed           BOOLEAN NOT NULL,
    last_used_time_step BIGINT,
    version             BIGINT  NOT NULL
);

CREATE TABLE mfa_challenges (
    id                 UUID PRIMARY KEY,
    customer_id        UUID        NOT NULL REFERENCES customers (id),
    token_hash         VARCHAR(64) NOT NULL,
    expires_at         TIMESTAMP WITH TIME ZONE NOT NULL,
    enrollment_started BOOLEAN     NOT NULL,
    consumed           BOOLEAN     NOT NULL,
    version            BIGINT      NOT NULL,
    CONSTRAINT uk_mfa_challenges_token_hash UNIQUE (token_hash)
);

CREATE TABLE refresh_tokens (
    id          UUID PRIMARY KEY,
    customer_id UUID        NOT NULL REFERENCES customers (id),
    family_id   UUID        NOT NULL,
    token_hash  VARCHAR(64) NOT NULL,
    expires_at  TIMESTAMP WITH TIME ZONE NOT NULL,
    used_at     TIMESTAMP WITH TIME ZONE,
    revoked_at  TIMESTAMP WITH TIME ZONE,
    version     BIGINT      NOT NULL,
    CONSTRAINT uk_refresh_tokens_token_hash UNIQUE (token_hash)
);

CREATE INDEX ix_refresh_tokens_family ON refresh_tokens (family_id);
