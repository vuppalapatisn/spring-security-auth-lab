#!/usr/bin/env bash
# Run AFTER starting the app:  mvn spring-boot:run
B=http://localhost:8084
echo "1) No token -> 401:"; curl -s -o /dev/null -w "HTTP %{http_code}\n" $B/api/me; echo
echo "2) Login -> receive a JWT:"
RESP=$(curl -s -H "Content-Type: application/json" -d '{"username":"alice","password":"password123"}' $B/auth/login); echo "$RESP"
TOKEN=$(echo "$RESP" | sed -E 's/.*"access_token":"([^"]+)".*/\1/'); echo
echo "3) Call API with the Bearer token:"; curl -s -H "Authorization: Bearer $TOKEN" $B/api/me; echo; echo
echo "4) The payload is only Base64URL-encoded - anyone can read it (never store secrets in a JWT):"
PAYLOAD=$(echo "$TOKEN" | cut -d. -f2); PAD=$(( (4 - ${#PAYLOAD} % 4) % 4 ))
printf '%s%s' "$PAYLOAD" "$(printf '=%.0s' $(seq 1 $PAD))" | tr '_-' '/+' | base64 -d 2>/dev/null; echo; echo
echo "5) Tamper with the payload -> signature check fails -> 401:"
BAD="$(echo "$TOKEN" | cut -d. -f1).$(echo -n '{"sub":"bob","roles":["ADMIN"]}' | base64 | tr -d '=\n' | tr '+/' '-_').$(echo "$TOKEN" | cut -d. -f3)"
curl -s -o /dev/null -w "HTTP %{http_code}\n" -H "Authorization: Bearer $BAD" $B/api/me; echo
echo "6) alice (USER) on admin endpoint -> 403:"; curl -s -o /dev/null -w "HTTP %{http_code}\n" -H "Authorization: Bearer $TOKEN" $B/api/admin/dashboard; echo
echo "7) Logout (token revoked via denylist), then reuse it -> 401:"
curl -s -o /dev/null -w "logout HTTP %{http_code}\n" -X POST -H "Authorization: Bearer $TOKEN" $B/auth/logout
curl -s -o /dev/null -w "reuse  HTTP %{http_code}\n" -H "Authorization: Bearer $TOKEN" $B/api/me
