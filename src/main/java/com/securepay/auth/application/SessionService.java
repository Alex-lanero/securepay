package com.securepay.auth.application;

import com.securepay.auth.application.AuditEvent.Outcome;
import com.securepay.auth.application.AuditEvent.Type;
import com.securepay.auth.application.SessionIssuer.SessionTokens;
import com.securepay.auth.application.port.AuditLog;
import com.securepay.auth.application.port.CustomerRepository;
import com.securepay.auth.application.port.RefreshTokenRepository;
import com.securepay.auth.domain.CustomerId;
import com.securepay.auth.domain.CustomerStatus;
import com.securepay.auth.domain.OpaqueToken;
import com.securepay.auth.domain.RefreshToken;
import java.time.Clock;
import java.time.Instant;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * refreshSession (AC-001-12, AC-001-13, EC-09, EC-10) and logout (AC-001-14, RN-10).
 * Every rejection is the same generic 401. Does not roll back on {@link AuthenticationFailedException}:
 * the family revocation of RN-09 must be committed even though the request fails.
 */
@Service
public class SessionService {

    private final RefreshTokenRepository refreshTokens;
    private final CustomerRepository customers;
    private final SessionIssuer sessions;
    private final AuditLog audit;
    private final Clock clock;

    public SessionService(RefreshTokenRepository refreshTokens, CustomerRepository customers, SessionIssuer sessions,
                          AuditLog audit, Clock clock) {
        this.refreshTokens = refreshTokens;
        this.customers = customers;
        this.sessions = sessions;
        this.audit = audit;
        this.clock = clock;
    }

    @Transactional(noRollbackFor = AuthenticationFailedException.class)
    public SessionTokens refresh(String rawRefreshToken, RequestContext context) {
        Instant now = clock.instant();
        RefreshToken token = refreshTokens.findByTokenHashForUpdate(new OpaqueToken(rawRefreshToken).hash())
                .orElseThrow(AuthenticationFailedException::new);

        if (token.isRevoked()) {
            throw new AuthenticationFailedException();
        }
        // Checked before expiry on purpose: reuse is a theft signal even if the token has also expired.
        if (token.isUsed()) {
            refreshTokens.revokeFamily(token.familyId(), now);
            audit.record(new AuditEvent(Type.REFRESH_TOKEN_REUSE_DETECTED, Outcome.FAILURE, token.customerId(), context, now));
            throw new AuthenticationFailedException();
        }
        if (token.isExpired(now)) {
            throw new AuthenticationFailedException(); // EC-09: expired is not theft; the family is not revoked
        }
        customers.findById(token.customerId())
                .filter(c -> c.status() == CustomerStatus.ACTIVE)
                .orElseThrow(AuthenticationFailedException::new);

        refreshTokens.save(token.markUsed(now));
        return sessions.rotate(token, now);
    }

    /** RN-10 / P-10: only the owner of the access token can close the session the refresh token belongs to. */
    @Transactional
    public void logout(CustomerId authenticatedCustomer, String rawRefreshToken, RequestContext context) {
        Instant now = clock.instant();
        RefreshToken token = refreshTokens.findByTokenHash(new OpaqueToken(rawRefreshToken).hash())
                .filter(t -> t.customerId().equals(authenticatedCustomer))
                .orElseThrow(AuthenticationFailedException::new);

        refreshTokens.revokeFamily(token.familyId(), now);
        audit.record(new AuditEvent(Type.LOGOUT, Outcome.SUCCESS, authenticatedCustomer, context, now));
    }
}
