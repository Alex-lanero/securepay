package com.securepay.auth.application.port;

import com.securepay.auth.domain.RefreshToken;

public interface RefreshTokenRepository {

    void save(RefreshToken token);
}
