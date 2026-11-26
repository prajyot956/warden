#!/usr/bin/env bash
# Header check script for Warden security hardening verification
TARGET_URL="${1:-http://localhost:8000}"

echo "=========================================================="
echo "Inspecting HTTP Security Headers for: $TARGET_URL"
echo "=========================================================="

# Fetch response headers
curl -s -I -X GET "$TARGET_URL/" \
  -H "X-Forwarded-Proto: https"

echo ""
echo "------------------- Header Validation -------------------"
check_header() {
  local header="$1"
  local expected="$2"
  local val
  val=$(curl -s -I "$TARGET_URL/" -H "X-Forwarded-Proto: https" | grep -i "^$header:" | tr -d '\r')
  if [ -n "$val" ]; then
    echo "✔ [PRESENT] $val"
  else
    echo "✘ [MISSING] $header"
  fi
}

check_header "Strict-Transport-Security"
check_header "Content-Security-Policy-Report-Only"
check_header "X-Content-Type-Options"
check_header "Referrer-Policy"
check_header "Permissions-Policy"
check_header "Cross-Origin-Opener-Policy"
check_header "Content-Type"

echo ""
echo "----------------- Checking Server Banners ---------------"
server_val=$(curl -s -I "$TARGET_URL/" -H "X-Forwarded-Proto: https" | grep -i "^server:" | tr -d '\r')
if [ -z "$server_val" ]; then
  echo "✔ [CLEAN] No Server banner exposed"
else
  echo "✘ [WARNING] Server header exposed: $server_val"
fi

echo ""
echo "---------------- Checking 301 HTTPS Redirect ------------"
curl -s -I -X GET "$TARGET_URL/health" -H "X-Forwarded-Proto: http" -H "Host: warden.example.com" | grep -E "(HTTP/|Location:)"

echo ""
echo "------------------- Checking robots.txt -----------------"
curl -s "$TARGET_URL/robots.txt"

