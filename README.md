# Spring Security Authentication Lab

Seven small, independent Spring Boot 3 / Spring Security 6 projects. Each one demonstrates exactly one
authentication concept so you can run it, poke at it with `curl` or a browser, and read ~100 lines of code.

| # | Folder | Concept | Port | What is it really? |
|---|--------|---------|------|--------------------|
| 1 | `01-basic-auth` | HTTP Basic (+ note on Digest) | 8081 | Authentication method |
| 2 | `02-api-key` | API keys | 8082 | Authentication method (machine-to-machine) |
| 3 | `03-session-cookie` | Sessions & cookies (+CSRF) | 8083 | Stateful authentication |
| 4 | `04-jwt-bearer` | Bearer token / JWT | 8084 | Token **format** + stateless pattern |
| 5 | `05-access-refresh-token` | Access + refresh tokens, rotation | 8085 | Token lifecycle pattern |
| 6 | `06-oauth2-authorization-server` | OAuth 2.0 + OpenID Connect provider | 9000 | Authorization **framework** + identity layer |
| 7 | `07-oidc-sso-client` | OIDC login, Single Sign-On | 8071 / 8072 | User-experience pattern on top of OIDC |

The full explanation and step-by-step walkthrough is in `docs/Spring-Security-Authentication-Guide.docx`.

## Prerequisites
* JDK 17 or newer (`java -version`)
* Maven 3.9+ (`mvn -version`)
* `curl` and a bash shell for the `demo.sh` scripts (Git Bash / WSL on Windows)

## Run any module
```bash
cd 01-basic-auth
mvn spring-boot:run          # start the app
./demo.sh                    # in a second terminal: guided curl walkthrough
```

Modules 06 + 07 work together:
```bash
# terminal 1 - the identity provider (start this FIRST)
cd 06-oauth2-authorization-server && mvn spring-boot:run
# terminal 2 - client app #1  -> http://localhost:8071
cd 07-oidc-sso-client && mvn spring-boot:run
# terminal 3 - client app #2  -> http://localhost:8072
cd 07-oidc-sso-client && mvn spring-boot:run -Dspring-boot.run.profiles=app2
```
Log in to app one (alice / password123), then open app two: no password prompt - that is SSO.

## Demo credentials (all modules)
| user | password | roles |
|------|----------|-------|
| alice | password123 | USER |
| bob | admin123 | USER, ADMIN |

API keys (module 02): `demo-read-key-123` (read), `demo-admin-key-456` (read, write).

## IMPORTANT - demo-only shortcuts
Users, keys, sessions and refresh tokens are held **in memory**, the JWT secret has a development default,
cookies are not marked `Secure`, and the auth server generates RSA keys at startup. Every such spot is marked in the
code and listed in the "Production hardening checklist" chapter of the Word guide. Do not deploy as-is.

## Build status note
The sources were written against Spring Boot 3.3.5 (Spring Security 6.3, Spring Authorization Server 1.3) but were
not compiled in the authoring sandbox (no access to Maven Central). If `mvn` reports a compile error, please check the
Troubleshooting chapter of the guide first.
