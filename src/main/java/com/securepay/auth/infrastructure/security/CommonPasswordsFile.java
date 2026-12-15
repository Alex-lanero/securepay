package com.securepay.auth.infrastructure.security;

import com.securepay.auth.domain.CommonPasswords;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Set;
import org.springframework.stereotype.Component;

/**
 * RN-02 / P-06: {@code security/common-passwords.txt} (see the .NOTICE file next to it), loaded once into memory.
 * Lines are stripped because git may check the file out with CRLF line endings on Windows.
 */
@Component
public class CommonPasswordsFile implements CommonPasswords {

    static final String RESOURCE = "/security/common-passwords.txt";

    private final Set<String> passwords;

    public CommonPasswordsFile() {
        this.passwords = load();
    }

    @Override
    public boolean contains(String normalizedLowercasePassword) {
        return passwords.contains(normalizedLowercasePassword);
    }

    int size() {
        return passwords.size();
    }

    private static Set<String> load() {
        try (InputStream in = CommonPasswordsFile.class.getResourceAsStream(RESOURCE)) {
            if (in == null) {
                throw new IllegalStateException("Missing resource " + RESOURCE);
            }
            Set<String> result = new HashSet<>(64_000);
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    String entry = line.strip();
                    if (!entry.isEmpty()) {
                        result.add(entry);
                    }
                }
            }
            return Set.copyOf(result);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
