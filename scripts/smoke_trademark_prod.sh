#!/usr/bin/env bash
# Production smoke for the Trademark module. Run by hand after a deploy:
#
#   WARDEN_SMOKE_API_KEY=... TSDR_SMOKE_SERIAL=<8-digit serial> scripts/smoke_trademark_prod.sh
#
# Use a TEST tenant's key that owns at least one store. The key is read from the
# environment and handed to curl on stdin, so it is never in argv, a log or the output.
#
#   a) a JSON body carrying NaN is a 422 (the 500 fixed in #876)
#   b) one real TSDR lookup for a known serial is a 200 with tsdr.status "found"
#      (proves the live TSDR_API_KEY works). It spends one live TSDR call and writes
#      one metadata-only history row, which this script deletes again.
#      A cached answer proves nothing about the key, so only tsdr.cache_source
#      "TSDR_LIVE" passes; a cache hit is INCONCLUSIVE (exit 3) - pick a serial
#      nobody looked up in the last 12 hours.
set -u
BASE="${WARDEN_BASE_URL:-https://api.shadow-warden-ai.com}"
KEY="${WARDEN_SMOKE_API_KEY:-}"
SERIAL="${TSDR_SMOKE_SERIAL:-}"
[ -n "$KEY" ] || { echo "set WARDEN_SMOKE_API_KEY (a test tenant's key)"; exit 2; }
[ -n "$SERIAL" ] || { echo "set TSDR_SMOKE_SERIAL (an 8-digit US serial known to exist)"; exit 2; }
case "$SERIAL" in [0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]) ;; *) echo "TSDR_SMOKE_SERIAL must be 8 digits"; exit 2;; esac

fail=0
call() {  # call METHOD PATH [BODY] -> prints "<status>\n<body>"
  local method="$1" path="$2" body="${3:-}"
  printf 'header = "X-API-Key: %s"\n' "$KEY" | curl -sS -K - -X "$method" \
    -H 'content-type: application/json' ${body:+--data-binary "$body"} \
    -w '\n%{http_code}' --max-time 30 "$BASE$path"
}
status() { tail -n1; }
body()   { sed '$d'; }

# a) NaN is refused with a 422, never a 500
out=$(call POST /m2m-store/stores/smoke-no-such-store/trademark-check \
      '{"channel": "email", "amounts_usd": [NaN]}')
code=$(printf '%s' "$out" | status)
if [ "$code" = "422" ]; then echo "PASS a) NaN body -> 422"; else echo "FAIL a) NaN body -> $code (want 422)"; fail=1; fi

# b) a real TSDR lookup
out=$(call GET /m2m-store/stores)
code=$(printf '%s' "$out" | status)
[ "$code" = "200" ] || { echo "FAIL b) listing stores -> $code (is the key a store owner's?)"; exit 1; }
SID=$(printf '%s' "$out" | body | python -c 'import json,sys; d=json.load(sys.stdin); d=d if isinstance(d,list) else d.get("stores",[]); print(d[0]["id"] if d else "")')
[ -n "$SID" ] || { echo "FAIL b) the test tenant has no store; create one first"; exit 1; }

out=$(call POST "/m2m-store/stores/$SID/trademark-check" \
      "{\"channel\": \"email\", \"serial_number\": \"$SERIAL\"}")
code=$(printf '%s' "$out" | status)
res=$(printf '%s' "$out" | body | python -c 'import json,sys; d=json.load(sys.stdin); t=d.get("tsdr") or {}; print(t.get("status","") or "-", t.get("cache_source","") or "-", d.get("check_id","") or "-")' 2>/dev/null)
read -r tsdr_status cache_source check_id <<EOF2
${res:-- - -}
EOF2
if [ "$code" = "200" ] && [ "$tsdr_status" = "found" ] && [ "$cache_source" = "TSDR_LIVE" ]; then
  echo "PASS b) TSDR lookup -> 200, tsdr.status=found, cache_source=TSDR_LIVE"
elif [ "$code" = "200" ] && [ "$tsdr_status" = "found" ]; then
  echo "INCONCLUSIVE b) answered from cache ($cache_source), the live key was not exercised; use an uncached serial"
  [ "$fail" = "0" ] && fail=3
elif [ "$code" = "429" ]; then
  echo "FAIL b) 429: this store spent its TSDR allowance; wait a minute and retry"; fail=1
else
  echo "FAIL b) status $code, tsdr.status='${tsdr_status}' (want 200 / found; 'not_configured' = TSDR_API_KEY unset)"; fail=1
fi
if [ "$check_id" != "-" ]; then
  del=$(call DELETE "/m2m-store/trademark-checks/$check_id" | status)
  if [ "$del" = "204" ]; then echo "PASS cleanup: history row $check_id deleted"
  else echo "FAIL cleanup: DELETE history row $check_id -> ${del:-no response} (want 204)"; fail=1; fi
fi
# c) the query builder (no USPTO call, no quota)
out=$(call POST "/m2m-store/stores/$SID/trademarks/search/build-queries"       '{"brand_name": "Smoke Test", "nice_classes": [9]}')
code=$(printf '%s' "$out" | status)
exact=$(printf '%s' "$out" | body | python -c 'import json,sys; d=json.load(sys.stdin); print(next((q["query"] for q in d.get("queries",[]) if q["id"]=="exact"), ""))' 2>/dev/null)
if [ "$code" = "200" ] && [ "$exact" = 'CM:"smoke test" AND LD:true' ]; then
  echo "PASS c) build-queries -> 200, exact pass is valid"
else
  echo "FAIL c) build-queries -> $code, exact='${exact}'"; fail=1
fi
exit $fail
