package com.securepay.auth.infrastructure.config;

import com.securepay.auth.domain.CommonPasswords;
import com.securepay.auth.domain.PasswordPolicy;
import com.securepay.auth.domain.TotpGenerator;
import com.securepay.auth.domain.TotpVerifier;
import java.security.SecureRandom;
import java.time.Clock;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/** Wires the framework-free domain objects. {@link Clock} is a bean so tests can control time (CLAUDE.md §6). */
@Configuration
public class AuthBeans {

    @Bean
    Clock clock() {
        return Clock.systemUTC();
    }

    @Bean
    SecureRandom secureRandom() {
        return new SecureRandom();
    }

    @Bean
    TotpGenerator totpGenerator() {
        return new TotpGenerator();
    }

    @Bean
    TotpVerifier totpVerifier(TotpGenerator generator, Clock clock) {
        return new TotpVerifier(generator, clock);
    }

    @Bean
    PasswordPolicy passwordPolicy(CommonPasswords commonPasswords) {
        return new PasswordPolicy(commonPasswords);
    }
}
