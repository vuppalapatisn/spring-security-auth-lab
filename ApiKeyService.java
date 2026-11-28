package com.example.authlab;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.stereotype.Service;

/**
 * Stores API keys the way a real system should: only a SHA-256 HASH of each key is kept,
 * together with the owner and the scopes. If this "database" leaks, the raw keys do not.
 * (API keys are long random strings, so a fast hash is fine - unlike human passwords.)
 */
@Service
public class ApiKeyService {

    public record ApiKeyRecord(String owner, Set<String> scopes) {}

    private static final SecureRandom RANDOM = new SecureRandom();
    private final Map<String, ApiKeyRecord> keysByHash = new ConcurrentHashMap<>();

    public ApiKeyService() {
        // Demo keys. In production keys come from a database table: (key_hash, owner, scopes, expires_at, revoked)
        register("demo-read-key-123", "reporting-service", Set.of("read"));
        register("demo-admin-key-456", "admin-console", Set.of("read", "write"));
    }

    public Optional<ApiKeyRecord> find(String rawKey) {
        return Optional.ofNullable(keysByHash.get(sha256(rawKey)));
    }

    /** Generates a new random key. The raw value is returned ONCE and never stored. */
    public String generate(String owner, Set<String> scopes) {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        String rawKey = "ak_" + Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        register(rawKey, owner, scopes);
        return rawKey;
    }

    private void register(String rawKey, String owner, Set<String> scopes) {
        keysByHash.put(sha256(rawKey), new ApiKeyRecord(owner, scopes));
    }

    private static String sha256(String value) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(digest.digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
