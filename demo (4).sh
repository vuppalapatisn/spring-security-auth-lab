#!/usr/bin/env bash
# Run AFTER starting the app:  mvn spring-boot:run
B=http://localhost:8082
echo "1) Public:";                                   curl -s $B/api/public/ping; echo; echo
echo "2) Missing key -> 400:";                       curl -s -w "  (HTTP %{http_code})\n" $B/api/data; echo
echo "3) Invalid key -> 401:";                       curl -s -w "  (HTTP %{http_code})\n" -H "X-API-KEY: nope" $B/api/data; echo
echo "4) Valid read key:";                           curl -s -H "X-API-KEY: demo-read-key-123" $B/api/data; echo; echo
echo "5) Read-only key trying to create a key -> 403:"
curl -s -o /dev/null -w "HTTP %{http_code}\n" -X POST -H "X-API-KEY: demo-read-key-123" -H "Content-Type: application/json" -d '{"owner":"x","scopes":["read"]}' $B/api/keys; echo
echo "6) Admin key creates a new key for 'mobile-app':"
curl -s -X POST -H "X-API-KEY: demo-admin-key-456" -H "Content-Type: application/json" -d '{"owner":"mobile-app","scopes":["read"]}' $B/api/keys; echo
