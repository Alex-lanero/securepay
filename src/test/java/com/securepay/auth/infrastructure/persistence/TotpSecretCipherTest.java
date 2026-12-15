package com.securepay.auth.infrastructure.persistence;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalStateException;

import com.securepay.auth.domain.CustomerId;
import com.securepay.auth.domain.TotpSecret;
import com.securepay.auth.infrastructure.config.KeyMaterialConfig.TotpEncryptionKey;
import java.security.SecureRandom;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class TotpSecretCipherTest {

    private final SecureRandom random = new SecureRandom();
    private final TotpSecretCipher cipher = new TotpSecretCipher(randomKey(), random);
    private final CustomerId owner = CustomerId.newId();
    private final TotpSecret secret = TotpSecret.generate(random);

    @Test
    @DisplayName("SPEC-001 §8: AES-GCM round trip")
    void shouldDecryptToSameSecret_whenEncryptedForSameOwner() {
        assertThat(cipher.decrypt(owner, cipher.encrypt(owner, secret))).isEqualTo(secret);
    }

    @Test
    @DisplayName("The ciphertext does not contain the secret and a fresh IV makes every encryption different")
    void shouldProduceDifferentCiphertexts_whenEncryptingTwice() {
        byte[] first = cipher.encrypt(owner, secret);
        byte[] second = cipher.encrypt(owner, secret);

        assertThat(first).isNotEqualTo(second).hasSize(12 + 20 + 16); // IV + secret + GCM tag
        assertThat(new String(first, java.nio.charset.StandardCharsets.ISO_8859_1))
                .doesNotContain(new String(secret.bytes(), java.nio.charset.StandardCharsets.ISO_8859_1));
    }

    @Test
    @DisplayName("Associated data: a ciphertext copied to another customer's row does not decrypt")
    void shouldFail_whenDecryptingForAnotherOwner() {
        byte[] stored = cipher.encrypt(owner, secret);

        assertThatIllegalStateException().isThrownBy(() -> cipher.decrypt(CustomerId.newId(), stored));
    }

    @Test
    @DisplayName("GCM tag: any modified byte is detected")
    void shouldFail_whenCiphertextIsTampered() {
        byte[] stored = cipher.encrypt(owner, secret);
        stored[stored.length - 1] ^= 1;

        assertThatIllegalStateException().isThrownBy(() -> cipher.decrypt(owner, stored));
    }

    @Test
    void shouldFail_whenDecryptingWithAnotherKey() {
        byte[] stored = cipher.encrypt(owner, secret);
        TotpSecretCipher otherKey = new TotpSecretCipher(randomKey(), random);

        assertThatIllegalStateException().isThrownBy(() -> otherKey.decrypt(owner, stored));
    }

    @Test
    void shouldFail_whenStoredValueIsTooShort() {
        assertThatIllegalStateException().isThrownBy(() -> cipher.decrypt(owner, new byte[12]));
    }

    private TotpEncryptionKey randomKey() {
        byte[] key = new byte[32];
        random.nextBytes(key);
        return new TotpEncryptionKey(new SecretKeySpec(key, "AES"));
    }
}
