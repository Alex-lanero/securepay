package com.securepay.shared.infrastructure.security;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;

/**
 * Deny by default (CLAUDE.md §4): every endpoint declares who may call it; anything not listed is denied.
 * Stateless API authenticated with bearer tokens, so there is no session and no CSRF cookie to protect.
 * Bearer tokens are validated by {@code AccessTokenValidationConfig} (ES256, exp, amr = pwd + otp).
 */
@Configuration
public class SecurityConfig {

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        ProblemAuthenticationEntryPoint entryPoint = new ProblemAuthenticationEntryPoint();
        return http
                .csrf(csrf -> csrf.disable())
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .formLogin(form -> form.disable())
                .httpBasic(basic -> basic.disable())
                .logout(logout -> logout.disable())
                .authorizeHttpRequests(auth -> auth
                        // SPEC-001 §4: anonymous callers may register, log in, complete MFA with a valid challenge and
                        // renew a session with a refresh token. Challenge and refresh token are checked by the use case.
                        .requestMatchers(HttpMethod.POST,
                                "/api/v1/auth/register",
                                "/api/v1/auth/login",
                                "/api/v1/auth/mfa/enrollment",
                                "/api/v1/auth/mfa/enrollment/confirm",
                                "/api/v1/auth/mfa/verify",
                                "/api/v1/auth/token/refresh").permitAll()
                        // Contract: bearerAuth. Strong authentication is enforced by the token validator (amr).
                        .requestMatchers(HttpMethod.POST, "/api/v1/auth/logout").authenticated()
                        .anyRequest().denyAll())
                .oauth2ResourceServer(resourceServer -> resourceServer
                        .jwt(jwt -> { })
                        .authenticationEntryPoint(entryPoint))
                .exceptionHandling(errors -> errors.authenticationEntryPoint(entryPoint))
                .build();
    }
}
