package com.example.authlab;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.annotation.RegisteredOAuth2AuthorizedClient;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestClient;
import org.springframework.web.util.HtmlUtils;

@RestController
public class WebController {

    private final String registrationId;
    private final String resourceServerUrl;

    public WebController(@Value("${app.registration-id}") String registrationId,
                         @Value("${app.resource-server-url}") String resourceServerUrl) {
        this.registrationId = registrationId;
        this.resourceServerUrl = resourceServerUrl;
    }

    @GetMapping(value = "/", produces = MediaType.TEXT_HTML_VALUE)
    String home(Authentication authentication, CsrfToken csrf) {
        StringBuilder html = new StringBuilder("<h1>Client application: " + HtmlUtils.htmlEscape(registrationId) + "</h1>");
        if (authentication == null || !authentication.isAuthenticated() || authentication.getName().equals("anonymousUser")) {
            html.append("<p>You are not signed in.</p>")
                .append("<p><a href=\"/oauth2/authorization/").append(HtmlUtils.htmlEscape(registrationId))
                .append("\">Sign in with the Auth Lab identity provider</a></p>");
        } else {
            html.append("<p>Signed in as <b>").append(HtmlUtils.htmlEscape(authentication.getName())).append("</b></p>")
                .append("<ul>")
                .append("<li><a href=\"/profile\">/profile</a> - OIDC: who you are (ID token claims)</li>")
                .append("<li><a href=\"/tokens\">/tokens</a> - OAuth2: what this app may do (access token)</li>")
                .append("<li><a href=\"/photos\">/photos</a> - call the protected API with the access token</li>")
                .append("</ul>")
                .append("<form method=\"post\" action=\"/logout\">")
                .append("<input type=\"hidden\" name=\"").append(csrf.getParameterName()).append("\" value=\"").append(csrf.getToken()).append("\"/>")
                .append("<button type=\"submit\">Log out of this app only</button></form>");
        }
        return html.toString();
    }

    /** OpenID Connect part: the ID token proves WHO authenticated. */
    @GetMapping("/profile")
    Map<String, Object> profile(@AuthenticationPrincipal OidcUser user) {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("subject", user.getSubject());
        result.put("issuer", String.valueOf(user.getIssuer()));
        result.put("audience", user.getAudience());
        result.put("authenticatedAt", String.valueOf(user.getAuthenticatedAt()));
        result.put("idTokenExpiresAt", String.valueOf(user.getIdToken().getExpiresAt()));
        result.put("allIdTokenClaims", user.getIdToken().getClaims());
        return result;
    }

    /** OAuth2 part: the access token says WHAT this app may access - it does not describe the user. */
    @GetMapping("/tokens")
    Map<String, Object> tokens(@RegisteredOAuth2AuthorizedClient OAuth2AuthorizedClient client) {
        String value = client.getAccessToken().getTokenValue();
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("tokenType", client.getAccessToken().getTokenType().getValue());
        result.put("scopesGranted", client.getAccessToken().getScopes());
        result.put("expiresAt", String.valueOf(client.getAccessToken().getExpiresAt()));
        result.put("accessTokenPreview", value.substring(0, 20) + "...");
        result.put("hasRefreshToken", client.getRefreshToken() != null);
        return result;
    }

    /** Delegated access: this app calls the photo API on the user's behalf, using the access token as a Bearer token. */
    @GetMapping("/photos")
    Object photos(@RegisteredOAuth2AuthorizedClient OAuth2AuthorizedClient client) {
        return RestClient.create()
            .get()
            .uri(resourceServerUrl + "/api/photos")
            .headers(headers -> headers.setBearerAuth(client.getAccessToken().getTokenValue()))
            .retrieve()
            .body(Object.class);
    }
}
