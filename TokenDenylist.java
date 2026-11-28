package com.example.authlab;

import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Component;

/**
 * A JWT is valid until it expires - the server keeps no state. To support "logout now" we add a small
 * revocation list of token IDs (jti). Entries disappear automatically once the token would have expired anyway.
 * This re-introduces a LITTLE state on purpose: that is the JWT trade-off. (Production: Redis with TTL.)
 */
@Component
public class TokenDenylist implements OAuth2TokenValidator<Jwt> {

    private final Map<String, Instant> revoked = new ConcurrentHashMap<>();

    public void revoke(String jti, Instant tokenExpiry) {
        Instant now = Instant.now();
        revoked.values().removeIf(expiry -> expiry.isBefore(now));
        revoked.put(jti, tokenExpiry);
    }

    @Override
    public OAuth2TokenValidatorResult validate(Jwt jwt) {
        if (jwt.getId() != null && revoked.containsKey(jwt.getId())) {
            return OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_token", "Token has been revoked", null));
        }
        return OAuth2TokenValidatorResult.success();
    }
}
