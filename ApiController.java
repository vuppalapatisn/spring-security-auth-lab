package com.example.authlab;

import java.util.Map;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api")
public class ApiController {

    @GetMapping("/public/hello")
    Map<String, String> hello() {
        return Map.of("message", "Hello, anonymous visitor - no credentials needed here.");
    }

    @GetMapping("/users/me")
    Map<String, Object> me(Authentication authentication) {
        return Map.of(
            "username", authentication.getName(),
            "authorities", authentication.getAuthorities().stream().map(GrantedAuthority::getAuthority).toList());
    }

    @GetMapping("/admin/secret")
    Map<String, String> adminOnly(Authentication authentication) {
        return Map.of("message", "Top secret admin data for " + authentication.getName());
    }
}
