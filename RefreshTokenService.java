package com.example.authlab;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

/**
 * Refresh tokens are opaque random strings (NOT JWTs) kept server-side, as a hash, so they can be revoked.
 *
 * ROTATION: every refresh call consumes the old token and hands out a new one in the same "family".
 * REUSE DETECTION: if an already-used token shows up again, somebody (attacker or victim) has a copy ->
 * the whole family is revoked and the user has to log in again.
 */
@Service
public class RefreshTokenService {

    private record Entry(String username, String family, Instant expiresAt, boolean used) {}

    public record Rotation(String username, String newRefreshToken) {}

    public static class InvalidRefreshTokenException extends RuntimeException {
        public InvalidRefreshTokenException(String message) {
            super(message);
        }
    }

    private static final SecureRandom RANDOM = new SecureRandom();
    private final Map<String, Entry> store = new ConcurrentHashMap<>();   // key = SHA-256(token)
    private final long ttlSeconds;

    public RefreshTokenService(@Value("${app.refresh.ttl-seconds}") long ttlSeconds) {
        this.ttlSeconds = ttlSeconds;
    }

    public long ttlSeconds() {
        return ttlSeconds;
    }

    /** Called at login: starts a new family. */
    public String startFamily(String username) {
        return create(username, UUID.randomUUID().toString());
    }

    public synchronized Rotation rotate(String rawToken) {
        String hash = sha256(rawToken);
        Entry entry = store.get(hash);
        if (entry == null) {
            throw new InvalidRefreshTokenException("Unknown refresh token");
        }
        if (entry.used()) {
            revokeFamily(entry.family());
            throw new InvalidRefreshTokenException("Refresh token reuse detected - all sessions of this login were revoked");
        }
        if (entry.expiresAt().isBefore(Instant.now())) {
            store.remove(hash);
            throw new InvalidRefreshTokenException("Refresh token expired");
        }
        store.put(hash, new Entry(entry.username(), entry.family(), entry.expiresAt(), true));  // keep it, flagged as used
        return new Rotation(entry.username(), create(entry.username(), entry.family()));
    }

    public void revoke(String rawToken) {
        Entry entry = store.get(sha256(rawToken));
        if (entry != null) {
            revokeFamily(entry.family());
        }
    }

    private String create(String username, String family) {
        Instant now = Instant.now();
        store.values().removeIf(e -> e.expiresAt().isBefore(now));
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        String raw = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        store.put(sha256(raw), new Entry(username, family, now.plusSeconds(ttlSeconds), false));
        return raw;
    }

    private void revokeFamily(String family) {
        store.values().removeIf(e -> e.family().equals(family));
    }

    private static String sha256(String value) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
