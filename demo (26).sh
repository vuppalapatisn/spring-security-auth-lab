#!/usr/bin/env bash
# Run AFTER starting the server:  mvn spring-boot:run     (port 9000)
B=http://localhost:9000
echo "1) OIDC discovery document - how any client learns every endpoint of this IdP:"
curl -s $B/.well-known/openid-configuration | tr ',' '\n' | grep -E '"(issuer|authorization_endpoint|token_endpoint|jwks_uri|userinfo_endpoint|scopes_supported)"'; echo
echo "2) Public signing keys (clients/resource servers verify tokens with these):"
curl -s $B/oauth2/jwks | cut -c1-160; echo; echo
echo "3) Protected API without a token -> 401:"
curl -s -o /dev/null -w "HTTP %{http_code}\n" $B/api/photos; echo
echo "4) The interactive Authorization Code + OIDC login happens in a browser - start module 07 and open http://localhost:8071"
