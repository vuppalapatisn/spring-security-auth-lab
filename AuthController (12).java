package com.example.authlab;

import java.util.Map;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/auth")
public class AuthController {

    public record LoginRequest(String username, String password) {}

    private final AuthenticationManager authenticationManager;
    private final TokenService tokenService;
    private final TokenDenylist denylist;

    public AuthController(AuthenticationManager authenticationManager, TokenService tokenService, TokenDenylist denylist) {
        this.authenticationManager = authenticationManager;
        this.tokenService = tokenService;
        this.denylist = denylist;
    }

    @PostMapping("/login")
    ResponseEntity<?> login(@RequestBody LoginRequest login) {
        try {
            Authentication authentication = authenticationManager.authenticate(
                UsernamePasswordAuthenticationToken.unauthenticated(login.username(), login.password()));
            String token = tokenService.issue(authentication.getName(), authentication.getAuthorities());
            return ResponseEntity.ok(Map.of(
                "access_token", token,
                "token_type", "Bearer",
                "expires_in", tokenService.ttlSeconds()));
        } catch (AuthenticationException ex) {
            return ResponseEntity.status(401).body(Map.of("error", "Invalid username or password"));
        }
    }

    /** "Logout" for a stateless token = put its jti on the denylist until it would have expired anyway. */
    @PostMapping("/logout")
    ResponseEntity<Void> logout(@AuthenticationPrincipal Jwt jwt) {
        denylist.revoke(jwt.getId(), jwt.getExpiresAt());
        return ResponseEntity.noContent().build();
    }
}
