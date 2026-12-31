#!/usr/bin/env bash

set -euo pipefail

http_sites=(
  "facebook.com"
  "yahoo.com"
  "stackoverflow.com"
  "github.com"
  "wikipedia.org"
  "openai.com"
  "naver.com"
  "daum.net"
  "amazon.com"
  "microsoft.com"
)

https_sites=(
  "google.com"
  "reddit.com"
  "netflix.com"
  "cloudflare.com"
  "apple.com"
  "zoom.us"
  "youtube.com"
  "instagram.com"
  "linkedin.com"
  "adobe.com"
)

request_http() {
  local host="$1"
  echo "[HTTP] ${host}"
  curl --http1.1 --max-time 15 -A "suricata-rule-test/1.0" -sS -o /dev/null "http://${host}/" || true
}

request_https() {
  local host="$1"
  echo "[HTTPS] ${host}"
  curl --http1.1 --max-time 15 -A "suricata-rule-test/1.0" -sS -o /dev/null "https://${host}/" || true
}

for host in "${http_sites[@]}"; do
  request_http "${host}"
  sleep 1
done

for host in "${https_sites[@]}"; do
  request_https "${host}"
  sleep 1
done

echo "Traffic generation finished."
