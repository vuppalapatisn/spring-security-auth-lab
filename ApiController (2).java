package com.example.authlab;

import java.util.Map;
import java.util.Set;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api")
public class ApiController {

    private static final Set<String> ALLOWED_SCOPES = Set.of("read", "write");
    private final ApiKeyService apiKeyService;

    public ApiController(ApiKeyService apiKeyService) {
        this.apiKeyService = apiKeyService;
    }

    public record NewKeyRequest(String owner, Set<String> scopes) {}

    @GetMapping("/public/ping")
    Map<String, String> ping() {
        return Map.of("status", "ok");
    }

    @GetMapping("/data")
    Map<String, Object> data(Authentication authentication) {
        return Map.of(
            "client", authentication.getName(),
            "scopes", authentication.getAuthorities().toString(),
            "data", "Some data the API key holder is allowed to read");
    }

    /** Creates a key for a new client. The raw key is shown exactly once. */
    @PostMapping("/keys")
    ResponseEntity<Map<String, Object>> createKey(@RequestBody NewKeyRequest request) {
        if (request.owner() == null || request.owner().isBlank()
                || request.scopes() == null || request.scopes().isEmpty()
                || !ALLOWED_SCOPES.containsAll(request.scopes())) {
            return ResponseEntity.badRequest().body(Map.of("error", "owner and scopes (read/write) are required"));
        }
        String rawKey = apiKeyService.generate(request.owner(), request.scopes());
        return ResponseEntity.status(HttpStatus.CREATED).body(Map.of(
            "owner", request.owner(),
            "scopes", request.scopes(),
            "apiKey", rawKey,
            "note", "Store this key now - it cannot be shown again"));
    }
}
