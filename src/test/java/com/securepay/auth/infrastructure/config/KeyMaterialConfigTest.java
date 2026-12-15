package com.securepay.auth.infrastructure.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalStateException;

import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import java.security.SecureRandom;
import java.util.Base64;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

class KeyMaterialConfigTest {

    private final SecureRandom random = new SecureRandom();

    @Test
    @DisplayName("CLAUDE.md §4: without keys and without the local/test flag, the application refuses to start")
    void shouldRefuseToStart_whenKeysAreMissingAndEphemeralIsNotAllowed() {
        KeyMaterialConfig config = new KeyMaterialConfig(false);

        assertThatIllegalStateException().isThrownBy(() -> config.totpEncryptionKey("", random))
                .withMessageContaining("TOTP_ENCRYPTION_KEY");
        assertThatIllegalStateException().isThrownBy(() -> config.jwtSigningKey(""))
                .withMessageContaining("JWT_SIGNING_JWK");
    }

    @Test
    void shouldGenerateEphemeralKeys_whenAllowed() throws Exception {
        KeyMaterialConfig config = new KeyMaterialConfig(true);

        assertThat(config.totpEncryptionKey("", random).key().getEncoded()).hasSize(32);
        assertThat(config.jwtSigningKey("").jwk().getCurve()).isEqualTo(Curve.P_256);
    }

    @Test
    void shouldUseConfiguredKeys_whenProvided() throws Exception {
        KeyMaterialConfig config = new KeyMaterialConfig(false);
        byte[] aes = new byte[32];
        random.nextBytes(aes);
        ECKey jwk = new ECKeyGenerator(Curve.P_256).keyID("k1").generate();

        assertThat(config.totpEncryptionKey(Base64.getEncoder().encodeToString(aes), random).key().getEncoded())
                .isEqualTo(aes);
        assertThat(config.jwtSigningKey(jwk.toJSONString()).jwk().getKeyID()).isEqualTo("k1");
    }

    @Test
    void shouldRejectInvalidKeys_whenProvided() throws Exception {
        KeyMaterialConfig config = new KeyMaterialConfig(false);
        ECKey publicOnly = new ECKeyGenerator(Curve.P_256).generate().toPublicJWK();

        assertThatIllegalStateException().isThrownBy(() -> config.totpEncryptionKey(
                Base64.getEncoder().encodeToString(new byte[16]), random));
        assertThatIllegalStateException().isThrownBy(() -> config.jwtSigningKey(publicOnly.toJSONString()));
        assertThatIllegalStateException().isThrownBy(() -> config.jwtSigningKey("{not json"));
    }

    @Test
    @DisplayName("CLAUDE.md §4: key wrappers never print key material")
    void shouldNotPrintKeyMaterial_whenConvertedToString() throws Exception {
        KeyMaterialConfig config = new KeyMaterialConfig(true);
        var signing = config.jwtSigningKey("");

        assertThat(config.totpEncryptionKey("", random).toString()).isEqualTo("TotpEncryptionKey[***]");
        assertThat(signing.toString()).doesNotContain(signing.jwk().getD().toString());
    }
}
