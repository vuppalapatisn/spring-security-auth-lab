package com.example.authlab;

import java.util.Map;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api")
public class ApiController {

    @GetMapping("/public/ping")
    Map<String, String> ping() {
        return Map.of("status", "ok");
    }

    /** Shows what the server learned from the token alone - no database was touched. */
    @GetMapping("/me")
    Map<String, Object> me(@AuthenticationPrincipal Jwt jwt) {
        return Map.of(
            "subject", jwt.getSubject(),
            "roles", jwt.getClaimAsStringList("roles"),
            "issuedAt", jwt.getIssuedAt().toString(),
            "expiresAt", jwt.getExpiresAt().toString(),
            "tokenId", jwt.getId());
    }

    @GetMapping("/admin/dashboard")
    Map<String, String> admin(@AuthenticationPrincipal Jwt jwt) {
        return Map.of("message", "Admin dashboard for " + jwt.getSubject());
    }
}
