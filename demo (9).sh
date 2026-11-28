#!/usr/bin/env bash
# Run AFTER starting the app:  mvn spring-boot:run
B=http://localhost:8083
JAR=$(mktemp)
xsrf() { grep XSRF-TOKEN "$JAR" | awk '{print $NF}'; }

echo "1) No session yet -> 401:";  curl -s -o /dev/null -w "HTTP %{http_code}\n" -b "$JAR" $B/api/me; echo
echo "2) Get a CSRF token (sets XSRF-TOKEN cookie):"; curl -s -c "$JAR" $B/auth/csrf; echo; echo
echo "3) Login (server creates the session, browser/curl stores the cookie):"
curl -s -b "$JAR" -c "$JAR" -H "X-XSRF-TOKEN: $(xsrf)" -H "Content-Type: application/json" \
     -d '{"username":"alice","password":"password123"}' $B/auth/login; echo; echo
echo "4) Cookies now in the jar:"; grep -E "AUTHLAB_SESSION|XSRF" "$JAR" | awk '{print $6" = "substr($7,1,12)"..."}'; echo
echo "5) Call a protected endpoint using only the cookie:"; curl -s -b "$JAR" -c "$JAR" $B/api/me; echo; echo
echo "6) POST without CSRF header -> 403 (CSRF protection working):"
curl -s -o /dev/null -w "HTTP %{http_code}\n" -b "$JAR" -X POST $B/auth/logout; echo
cp "$JAR" "$JAR.old"   # keep the old cookie to prove the session is really gone
echo "7) Logout (invalidates the server-side session):"
curl -s -o /dev/null -w "HTTP %{http_code}\n" -b "$JAR" -c "$JAR" -H "X-XSRF-TOKEN: $(xsrf)" -X POST $B/auth/logout
echo "8) Replaying the OLD session cookie -> 401:"; curl -s -o /dev/null -w "HTTP %{http_code}\n" -b "$JAR.old" $B/api/me
