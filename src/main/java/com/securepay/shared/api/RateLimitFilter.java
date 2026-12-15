package com.securepay.shared.api;

import io.github.bucket4j.Bandwidth;
import io.github.bucket4j.Bucket;
import io.github.bucket4j.ConsumptionProbe;
import io.github.bucket4j.TimeMeter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * SPEC-001 §8 / P-02 / P-08: 20 requests per minute per IP and endpoint on the four endpoints that run Argon2 or check
 * TOTP codes. Answers 429 with {@code Retry-After} and an RFC 9457 body.
 * <ul>
 *   <li>Runs right after {@link CorrelationIdFilter} and before Spring Security, so rejected requests cost nothing.</li>
 *   <li>The IP is the TCP peer ({@code X-Forwarded-For} is not trusted until there is a gateway, phase 6).</li>
 *   <li>In memory, single instance (P-02: moves to the gateway later). The bucket map is bounded (LRU) so a flood of
 *       distinct addresses cannot exhaust memory; an evicted address simply starts with a full bucket.</li>
 *   <li>Time comes from the application {@link Clock}, so tests can move it.</li>
 * </ul>
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 1)
public class RateLimitFilter extends OncePerRequestFilter {

    static final Set<String> LIMITED_PATHS = Set.of(
            "/api/v1/auth/register",
            "/api/v1/auth/login",
            "/api/v1/auth/mfa/verify",
            "/api/v1/auth/mfa/enrollment/confirm");
    private static final int MAX_TRACKED_KEYS = 100_000;

    private final int requestsPerMinute;
    private final TimeMeter timeMeter;
    private final Map<String, Bucket> buckets = Collections.synchronizedMap(
            new LinkedHashMap<>(1024, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<String, Bucket> eldest) {
                    return size() > MAX_TRACKED_KEYS;
                }
            });

    public RateLimitFilter(@Value("${securepay.rate-limit.requests-per-minute:20}") int requestsPerMinute, Clock clock) {
        this.requestsPerMinute = requestsPerMinute;
        this.timeMeter = new ClockTimeMeter(clock);
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !"POST".equals(request.getMethod()) || !LIMITED_PATHS.contains(request.getRequestURI());
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String key = request.getRequestURI() + "|" + request.getRemoteAddr();
        ConsumptionProbe probe = buckets.computeIfAbsent(key, k -> newBucket()).tryConsumeAndReturnRemaining(1);
        if (probe.isConsumed()) {
            chain.doFilter(request, response);
            return;
        }
        long retryAfterSeconds = Math.max(1, (probe.getNanosToWaitForRefill() + 999_999_999L) / 1_000_000_000L);
        response.setStatus(429);
        response.setHeader("Retry-After", Long.toString(retryAfterSeconds));
        response.setContentType("application/problem+json");
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        // correlationId is either a UUID or matched ^[A-Za-z0-9-]{1,64}$ in CorrelationIdFilter: safe to embed.
        response.getWriter().write("{\"type\":\"" + Problem.BASE + "too-many-requests\",\"title\":\"Too many requests\","
                + "\"status\":429,\"correlationId\":\"" + CorrelationIdFilter.current() + "\"}");
    }

    private Bucket newBucket() {
        return Bucket.builder()
                .addLimit(Bandwidth.builder()
                        .capacity(requestsPerMinute)
                        .refillGreedy(requestsPerMinute, Duration.ofMinutes(1))
                        .build())
                .withCustomTimePrecision(timeMeter)
                .build();
    }

    private record ClockTimeMeter(Clock clock) implements TimeMeter {

        @Override
        public long currentTimeNanos() {
            Instant now = clock.instant();
            return now.getEpochSecond() * 1_000_000_000L + now.getNano();
        }

        @Override
        public boolean isWallClockBased() {
            return true;
        }
    }
}
