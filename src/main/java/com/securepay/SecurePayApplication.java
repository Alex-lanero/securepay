package com.securepay;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.security.autoconfigure.UserDetailsServiceAutoConfiguration;

/**
 * {@code UserDetailsServiceAutoConfiguration} is excluded: it creates an in-memory user and logs its
 * generated password at startup, which breaks CLAUDE.md §4. Authentication is defined by SPEC-001.
 */
@SpringBootApplication(exclude = UserDetailsServiceAutoConfiguration.class)
public class SecurePayApplication {

    public static void main(String[] args) {
        SpringApplication.run(SecurePayApplication.class, args);
    }
}
