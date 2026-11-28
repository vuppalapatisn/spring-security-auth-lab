package com.example.authlab;

import jakarta.servlet.http.HttpSession;
import java.util.Map;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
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

    @GetMapping("/me")
    Map<String, Object> me(Authentication authentication, HttpSession session) {
        return Map.of(
            "username", authentication.getName(),
            "authorities", authentication.getAuthorities().stream().map(GrantedAuthority::getAuthority).toList(),
            "sessionIdPrefix", session.getId().substring(0, 6) + "...",
            "sessionMaxInactiveSeconds", session.getMaxInactiveInterval());
    }

    @GetMapping("/admin/panel")
    Map<String, String> admin(Authentication authentication) {
        return Map.of("message", "Admin panel for " + authentication.getName());
    }
}
