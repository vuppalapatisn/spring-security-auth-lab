#!/usr/bin/env bash
# Run AFTER starting the app:  mvn spring-boot:run
B=http://localhost:8081
echo "1) Public endpoint (no credentials):";                 curl -s $B/api/public/hello; echo; echo
echo "2) Protected endpoint WITHOUT credentials -> 401:";     curl -s -i $B/api/users/me | head -n 5; echo
echo "3) Protected endpoint as alice:";                       curl -s -u alice:password123 $B/api/users/me; echo; echo
echo "4) Wrong password -> 401:";                             curl -s -o /dev/null -w "HTTP %{http_code}\n" -u alice:wrong $B/api/users/me; echo
echo "5) alice calling admin endpoint -> 403 (authenticated but not authorized):"
curl -s -o /dev/null -w "HTTP %{http_code}\n" -u alice:password123 $B/api/admin/secret; echo
echo "6) bob (ADMIN) calling admin endpoint:";                curl -s -u bob:admin123 $B/api/admin/secret; echo; echo
echo "7) Why Basic needs HTTPS - the header is just Base64:"
H=$(printf 'alice:password123' | base64); echo "Authorization: Basic $H"; echo "$H" | base64 -d; echo
