package com.example.authlab;

import java.time.Duration;
import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/auth")
public class AuthController {

    public record LoginRequest(String username, String password) {}

    private static final String REFRESH_COOKIE = "refresh_token";

    private final AuthenticationManager authenticationManager;
    private final UserDetailsService userDetailsService;
    private final TokenService tokenService;
    private final RefreshTokenService refreshTokenService;
    private final boolean secureCookie;

    public AuthController(AuthenticationManager authenticationManager,
                          UserDetailsService userDetailsService,
                          TokenService tokenService,
                          RefreshTokenService refreshTokenService,
                          @Value("${app.refresh.cookie-secure}") boolean secureCookie) {
        this.authenticationManager = authenticationManager;
        this.userDetailsService = userDetailsService;
        this.tokenService = tokenService;
        this.refreshTokenService = refreshTokenService;
        this.secureCookie = secureCookie;
    }

    @PostMapping("/login")
    ResponseEntity<?> login(@RequestBody LoginRequest login) {
        try {
            Authentication authentication = authenticationManager.authenticate(
                UsernamePasswordAuthenticationToken.unauthenticated(login.username(), login.password()));
            String accessToken = tokenService.issue(authentication.getName(), authentication.getAuthorities());
            String refreshToken = refreshTokenService.startFamily(authentication.getName());
            return ResponseEntity.ok()
                .header(HttpHeaders.SET_COOKIE, refreshCookie(refreshToken).toString())
                .body(tokenBody(accessToken));
        } catch (AuthenticationException ex) {
            return ResponseEntity.status(401).body(Map.of("error", "Invalid username or password"));
        }
    }

    @PostMapping("/refresh")
    ResponseEntity<?> refresh(@CookieValue(name = REFRESH_COOKIE, required = false) String refreshToken) {
        if (refreshToken == null) {
            return ResponseEntity.status(401).body(Map.of("error", "No refresh token"));
        }
        try {
            RefreshTokenService.Rotation rotation = refreshTokenService.rotate(refreshToken);
            UserDetails user = userDetailsService.loadUserByUsername(rotation.username());   // pick up role changes
            String accessToken = tokenService.issue(user.getUsername(), user.getAuthorities());
            return ResponseEntity.ok()
                .header(HttpHeaders.SET_COOKIE, refreshCookie(rotation.newRefreshToken()).toString())
                .body(tokenBody(accessToken));
        } catch (RefreshTokenService.InvalidRefreshTokenException ex) {
            return ResponseEntity.status(401)
                .header(HttpHeaders.SET_COOKIE, clearedCookie().toString())
                .body(Map.of("error", ex.getMessage()));
        }
    }

    @PostMapping("/logout")
    ResponseEntity<Void> logout(@CookieValue(name = REFRESH_COOKIE, required = false) String refreshToken) {
        if (refreshToken != null) {
            refreshTokenService.revoke(refreshToken);
        }
        return ResponseEntity.noContent().header(HttpHeaders.SET_COOKIE, clearedCookie().toString()).build();
    }

    private Map<String, Object> tokenBody(String accessToken) {
        return Map.of("access_token", accessToken, "token_type", "Bearer", "expires_in", tokenService.ttlSeconds());
    }

    /** HttpOnly = JavaScript cannot read it (XSS can't steal it). SameSite=Strict + path=/auth = only sent to the auth endpoints, only from our own site. */
    private ResponseCookie refreshCookie(String value) {
        return ResponseCookie.from(REFRESH_COOKIE, value)
            .httpOnly(true)
            .secure(secureCookie)
            .sameSite("Strict")
            .path("/auth")
            .maxAge(Duration.ofSeconds(refreshTokenService.ttlSeconds()))
            .build();
    }

    private ResponseCookie clearedCookie() {
        return ResponseCookie.from(REFRESH_COOKIE, "")
            .httpOnly(true).secure(secureCookie).sameSite("Strict").path("/auth").maxAge(0).build();
    }
}
