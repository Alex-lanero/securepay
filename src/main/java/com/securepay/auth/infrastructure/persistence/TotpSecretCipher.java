package com.securepay.auth.infrastructure.persistence;

import com.securepay.auth.domain.CustomerId;
import com.securepay.auth.domain.TotpSecret;
import com.securepay.auth.infrastructure.config.KeyMaterialConfig.TotpEncryptionKey;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.UUID;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import org.springframework.stereotype.Component;

/**
 * SPEC-001 §8: TOTP secrets encrypted at rest with AES-256-GCM. Stored as {@code IV (12 bytes) || ciphertext+tag}.
 * The customer id is the associated data: a ciphertext copied onto another customer's row fails to decrypt.
 */
@Component
public class TotpSecretCipher {

    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int IV_BYTES = 12;
    private static final int TAG_BITS = 128;

    private final TotpEncryptionKey key;
    private final SecureRandom random;

    public TotpSecretCipher(TotpEncryptionKey key, SecureRandom random) {
        this.key = key;
        this.random = random;
    }

    public byte[] encrypt(CustomerId owner, TotpSecret secret) {
        byte[] iv = new byte[IV_BYTES];
        random.nextBytes(iv);
        byte[] plain = secret.bytes();
        try {
            Cipher cipher = cipher(Cipher.ENCRYPT_MODE, iv, owner);
            byte[] encrypted = cipher.doFinal(plain);
            return ByteBuffer.allocate(IV_BYTES + encrypted.length).put(iv).put(encrypted).array();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Cannot encrypt TOTP secret", e);
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
    }

    public TotpSecret decrypt(CustomerId owner, byte[] stored) {
        if (stored.length <= IV_BYTES) {
            throw new IllegalStateException("Corrupted TOTP secret");
        }
        byte[] iv = Arrays.copyOfRange(stored, 0, IV_BYTES);
        try {
            Cipher cipher = cipher(Cipher.DECRYPT_MODE, iv, owner);
            byte[] plain = cipher.doFinal(stored, IV_BYTES, stored.length - IV_BYTES);
            try {
                return TotpSecret.of(plain);
            } finally {
                Arrays.fill(plain, (byte) 0);
            }
        } catch (GeneralSecurityException e) {
            // Wrong key, tampered data or wrong owner. The cause adds nothing useful and is not chained.
            throw new IllegalStateException("Cannot decrypt TOTP secret");
        }
    }

    private Cipher cipher(int mode, byte[] iv, CustomerId owner) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(mode, key.key(), new GCMParameterSpec(TAG_BITS, iv));
        cipher.updateAAD(uuidBytes(owner.value()));
        return cipher;
    }

    private static byte[] uuidBytes(UUID id) {
        return ByteBuffer.allocate(16).putLong(id.getMostSignificantBits()).putLong(id.getLeastSignificantBits()).array();
    }
}
