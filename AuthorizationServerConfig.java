package com.example.authlab;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPublicKey;
import java.time.Duration;
import java.util.UUID;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.MediaType;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.authorization.client.InMemoryRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.config.annotation.web.configuration.OAuth2AuthorizationServerConfiguration;
import org.springframework.security.oauth2.server.authorization.config.annotation.web.configurers.OAuth2AuthorizationServerConfigurer;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.util.matcher.MediaTypeRequestMatcher;

/**
 * A complete OAuth 2.0 Authorization Server + OpenID Connect Identity Provider (IdP).
 *
 * Three security filter chains, evaluated in @Order:
 *   1. Protocol endpoints  (/oauth2/authorize, /oauth2/token, /oauth2/jwks, /.well-known/openid-configuration, /userinfo ...)
 *   2. Resource API        (/api/** - protected by the access tokens this server issues, requires scopes)
 *   3. Everything else     (the login form where users prove WHO they are)
 */
@Configuration
public class AuthorizationServerConfig {

    private static final String ISSUER = "http://localhost:9000";

    // ---- 1. OAuth2 / OIDC protocol endpoints -------------------------------------------------------------------
    @Bean
    @Order(1)
    SecurityFilterChain authorizationServerChain(HttpSecurity http) throws Exception {
        OAuth2AuthorizationServerConfiguration.applyDefaultSecurity(http);
        http.getConfigurer(OAuth2AuthorizationServerConfigurer.class)
            .oidc(Customizer.withDefaults());                         // enables OpenID Connect: ID tokens, /userinfo, discovery
        http
            .exceptionHandling(ex -> ex.defaultAuthenticationEntryPointFor(
                new LoginUrlAuthenticationEntryPoint("/login"),        // browsers that are not logged in -> login page
                new MediaTypeRequestMatcher(MediaType.TEXT_HTML)))
            .oauth2ResourceServer(rs -> rs.jwt(Customizer.withDefaults()));   // /userinfo accepts our own access tokens
        return http.build();
    }

    // ---- 2. A protected API ("resource server") living in the same app, for the demo ----------------------------
    @Bean
    @Order(2)
    SecurityFilterChain resourceServerChain(HttpSecurity http) throws Exception {
        http
            .securityMatcher("/api/**")
            .csrf(csrf -> csrf.disable())
            .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/api/photos").hasAuthority("SCOPE_photos.read")   // OAuth2 scope = what the client may do
                .anyRequest().denyAll())
            .oauth2ResourceServer(rs -> rs.jwt(Customizer.withDefaults()));
        return http.build();
    }

    // ---- 3. Login form for end users --------------------------------------------------------------------------
    @Bean
    @Order(3)
    SecurityFilterChain defaultChain(HttpSecurity http) throws Exception {
        http
            .authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
            .formLogin(Customizer.withDefaults());
        return http.build();
    }

    @Bean
    PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    @Bean
    UserDetailsService userDetailsService(PasswordEncoder encoder) {
        UserDetails alice = User.withUsername("alice").password(encoder.encode("password123")).roles("USER").build();
        UserDetails bob = User.withUsername("bob").password(encoder.encode("admin123")).roles("USER", "ADMIN").build();
        return new InMemoryUserDetailsManager(alice, bob);
    }

    /**
     * Two registered client applications. Both authenticate users against THIS server = Single Sign-On.
     * (Production: JdbcRegisteredClientRepository + secrets from a vault, never in source code.)
     */
    @Bean
    RegisteredClientRepository registeredClientRepository(PasswordEncoder encoder) {
        return new InMemoryRegisteredClientRepository(
            client("app-one", "app-one-secret", "http://localhost:8071", encoder),
            client("app-two", "app-two-secret", "http://localhost:8072", encoder));
    }

    private RegisteredClient client(String id, String secret, String baseUrl, PasswordEncoder encoder) {
        return RegisteredClient.withId(UUID.randomUUID().toString())
            .clientId(id)
            .clientSecret(encoder.encode(secret))
            .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
            .redirectUri(baseUrl + "/login/oauth2/code/" + id)
            .postLogoutRedirectUri(baseUrl + "/")
            .scope(OidcScopes.OPENID)          // "openid" scope = give me an ID token (this is what turns OAuth2 into OIDC)
            .scope(OidcScopes.PROFILE)
            .scope("photos.read")              // custom scope guarding /api/photos
            .clientSettings(ClientSettings.builder().requireAuthorizationConsent(true).build())
            .tokenSettings(TokenSettings.builder()
                .accessTokenTimeToLive(Duration.ofMinutes(10))
                .refreshTokenTimeToLive(Duration.ofHours(8))
                .reuseRefreshTokens(false)     // refresh token rotation
                .build())
            .build();
    }

    @Bean
    AuthorizationServerSettings authorizationServerSettings() {
        return AuthorizationServerSettings.builder().issuer(ISSUER).build();
    }

    /** Signing keys. A fresh RSA key pair is generated at startup (tokens issued before a restart become invalid). Production: load from a keystore/KMS. */
    @Bean
    JWKSource<SecurityContext> jwkSource() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair keyPair = generator.generateKeyPair();
        RSAKey rsaKey = new RSAKey.Builder((RSAPublicKey) keyPair.getPublic())
            .privateKey(keyPair.getPrivate())
            .keyID(UUID.randomUUID().toString())
            .build();
        return new ImmutableJWKSet<>(new JWKSet(rsaKey));
    }

    /** Lets the resource-server chains verify tokens signed by this very server. */
    @Bean
    JwtDecoder jwtDecoder(JWKSource<SecurityContext> jwkSource) {
        return OAuth2AuthorizationServerConfiguration.jwtDecoder(jwkSource);
    }
}
