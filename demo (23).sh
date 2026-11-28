#!/usr/bin/env bash
# Run AFTER starting the app:  mvn spring-boot:run     (access token lives only 30 seconds in this demo)
B=http://localhost:8085
JAR=$(mktemp)
tok() { echo "$1" | sed -E 's/.*"access_token":"([^"]+)".*/\1/'; }

echo "1) Login -> access token in body, refresh token in an HttpOnly cookie:"
RESP=$(curl -s -c "$JAR" -H "Content-Type: application/json" -d '{"username":"alice","password":"password123"}' $B/auth/login)
echo "$RESP" | cut -c1-110; AT=$(tok "$RESP")
grep refresh_token "$JAR" | awk '{print "cookie: "$6" = "substr($7,1,12)"...  (path "$3")"}'; echo
echo "2) Use the access token:"; curl -s -H "Authorization: Bearer $AT" $B/api/me; echo; echo
cp "$JAR" "$JAR.old"      # keep a copy of the FIRST refresh cookie for the attack simulation
echo "3) Waiting 32s so the access token expires..."; sleep 32
curl -s -o /dev/null -w "   expired access token -> HTTP %{http_code}\n" -H "Authorization: Bearer $AT" $B/api/me; echo
echo "4) Refresh -> NEW access token + ROTATED refresh token:"
RESP2=$(curl -s -b "$JAR" -c "$JAR" -X POST $B/auth/refresh); echo "$RESP2" | cut -c1-110; AT2=$(tok "$RESP2")
curl -s -o /dev/null -w "   new access token -> HTTP %{http_code}\n" -H "Authorization: Bearer $AT2" $B/api/me; echo
echo "5) ATTACK SIMULATION: replay the OLD (already rotated) refresh token -> reuse detected, family revoked:"
curl -s -b "$JAR.old" -X POST $B/auth/refresh; echo; echo
echo "6) The legitimate (newest) refresh token is now dead as well -> forced re-login:"
curl -s -b "$JAR" -X POST $B/auth/refresh; echo
