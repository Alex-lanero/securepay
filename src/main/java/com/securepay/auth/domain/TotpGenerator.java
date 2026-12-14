package com.securepay.auth.domain;

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.time.Instant;
import java.util.Arrays;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * TOTP (RFC 6238) over HOTP (RFC 4226) with the parameters of RN-04: HMAC-SHA1, 6 digits, 30 second period.
 * Own implementation instead of a library (SPEC-001, decision P-01), validated with the RFC test vectors.
 */
public final class TotpGenerator {

    public static final long PERIOD_SECONDS = 30;
    private static final String ALGORITHM = "HmacSHA1";

    /** RFC 6238 §4.2: T = floor((now - T0) / X), with T0 = Unix epoch and X = 30 s. */
    public static long timeStep(Instant instant) {
        return Math.floorDiv(instant.getEpochSecond(), PERIOD_SECONDS);
    }

    public TotpCode generate(TotpSecret secret, long timeStep) {
        return TotpCode.of(truncate(hmacSha1(secret, timeStep), TotpCode.DIGITS));
    }

    /** RFC 4226 §5.2: HMAC-SHA1 of the 8-byte big-endian counter. */
    static byte[] hmacSha1(TotpSecret secret, long counter) {
        byte[] key = secret.bytes();
        try {
            Mac mac = Mac.getInstance(ALGORITHM);
            mac.init(new SecretKeySpec(key, ALGORITHM));
            return mac.doFinal(ByteBuffer.allocate(Long.BYTES).putLong(counter).array());
        } catch (GeneralSecurityException e) {
            // HmacSHA1 is mandatory in every Java platform; reaching this is a broken runtime, not bad input.
            throw new IllegalStateException("HmacSHA1 not available", e);
        } finally {
            Arrays.fill(key, (byte) 0); // best effort: do not leave a copy of the secret on the heap
        }
    }

    /** RFC 4226 §5.3: dynamic truncation, zero-padded to {@code digits}. */
    static String truncate(byte[] hmac, int digits) {
        int offset = hmac[hmac.length - 1] & 0x0f;
        int binary = ((hmac[offset] & 0x7f) << 24)
                | ((hmac[offset + 1] & 0xff) << 16)
                | ((hmac[offset + 2] & 0xff) << 8)
                | (hmac[offset + 3] & 0xff);
        int otp = binary % (int) Math.pow(10, digits);
        return String.format("%0" + digits + "d", otp);
    }
}
