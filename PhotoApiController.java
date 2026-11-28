package com.example.authlab;

import java.util.List;
import java.util.Map;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/** The "Google Photos" of our story: a protected resource that a third-party app may read with the right scope. */
@RestController
public class PhotoApiController {

    @GetMapping("/api/photos")
    Map<String, Object> photos(@AuthenticationPrincipal Jwt accessToken) {
        return Map.of(
            "owner", accessToken.getSubject(),
            "grantedToClient", accessToken.getClaimAsString("client_id") != null
                ? accessToken.getClaimAsString("client_id") : String.valueOf(accessToken.getAudience()),
            "scopes", accessToken.getClaimAsStringList("scope"),
            "photos", List.of("beach.jpg", "birthday.jpg", "mountains.jpg"));
    }
}
