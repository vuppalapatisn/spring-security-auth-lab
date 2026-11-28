package com.example.authlab;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

/**
 * "Sign in with <IdP>". This app never sees a password: Spring Security's oauth2Login() runs the
 * Authorization Code flow + OpenID Connect against the identity provider (module 06).
 */
@Configuration
public class SecurityConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/", "/error").permitAll()
                .anyRequest().authenticated())
            .oauth2Login(Customizer.withDefaults());   // adds /oauth2/authorization/{id} and /login/oauth2/code/{id}
        return http.build();                           // CSRF stays ON (this app uses a browser session)
    }
}
