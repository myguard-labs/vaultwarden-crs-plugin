#!/bin/bash
# Absent-Content-Type checks for rule 9530225.
#
# WHY THIS IS NOT A go-ftw TEST: go-ftw injects a default Content-Type on every
# request it sends (testoverride), so the "header is entirely absent" case
# cannot be expressed in a .yaml test -- a yaml case written for it would pass
# for the wrong reason. The request has to go over a raw socket. This script is
# the executable record of that check.
#
# A missing header is rejected on JSON routes. Verified bodyless routes can
# omit it when there is no transfer coding and the declared length is zero
# or absent. A nonzero length with no Content-Type is still rejected.
#
# Requires the integration stack up:
#   docker compose -f tests/integration/docker-compose.yml up -d
# Run from the repo root:  ./tests/absent-content-type-probe.sh
#
# Note: the CI backend answers 200 to almost everything and CRS runs in
# DetectionOnly there, so the HTTP STATUS IS NOT THE SIGNAL. The audit log is.
#
# Checks both engines by default. Pass `apache` or `nginx` to check only one --
# the per-engine CI jobs bring up only their own container, so they scope it.
set -u

case "${1:-both}" in
  apache) ENGINES="apache:8001" ;;
  nginx)  ENGINES="nginx:8002" ;;
  both)   ENGINES="apache:8001 nginx:8002" ;;
  *) echo "usage: $0 [apache|nginx|both]" >&2; exit 2 ;;
esac

fail=0
check_request() {
  local desc=$1 expectation=$2 method=$3 uri=$4 framing=$5 body=$6
  local host=${7:-ci.local}

  sudo truncate -s 0 "$log" 2>/dev/null || : > "$log"

  printf '%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: OWASP CRS\r\nAccept: */*\r\nConnection: close\r\n%b\r\n%s' \
    "$method" "$uri" "$host" "$framing" "$body" | timeout 5 nc localhost "$port" >/dev/null 2>&1
  sleep 1
  sudo chmod -R a+rX tests/logs 2>/dev/null || :

  if ! sudo grep -Fq "$method $uri HTTP/1.1" "$log" 2>/dev/null; then
    echo "FAIL $name: $desc (request missing from audit log)"
    fail=1
    return
  fi

  local actual=pass
  if sudo grep -q '\[id "9530225"\]' "$log" 2>/dev/null; then
    actual=deny
  fi
  if [ "$actual" = "$expectation" ]; then
    echo "PASS $name: $desc"
  else
    echo "FAIL $name: $desc (expected $expectation, got $actual)"
    fail=1
  fi
}

for eng in $ENGINES; do
  name=${eng%%:*}; port=${eng##*:}
  log="tests/logs/$name/audit.log"

  check_request 'JSON route with a body and no Content-Type' deny \
    POST /api/ciphers 'Content-Length: 3\r\n' 'x=1'
  check_request 'JSON route rejects two identical Content-Type fields' deny \
    POST /api/ciphers 'Content-Length: 2\r\nContent-Type: application/json\r\nContent-Type: application/json\r\n' '{}'
  check_request 'Empty JSON route still requires Content-Type' deny \
    POST /api/sends/file/v2 'Content-Length: 0\r\n' ''
  check_request 'Bodyless POST with zero Content-Length' pass \
    POST /api/sends/access 'Content-Length: 0\r\n' ''
  check_request 'Bodyless POST without Content-Length' pass \
    POST /api/sends/access/file/a1 '' ''
  check_request 'Bodyless attachment deletion without Content-Type' pass \
    POST /api/ciphers/a1/attachment/b2/delete '' ''
  check_request 'Mounted bodyless admin attachment deletion' pass \
    POST /Vault/api/ciphers/a1/attachment/b2/delete-admin 'Content-Length: 0\r\n' '' mixed-case-basepath.local
  check_request 'A payload on attachment deletion still requires Content-Type' deny \
    POST /api/ciphers/a1/attachment/b2/delete 'Content-Length: 2\r\n' '{}'
  check_request 'Bodyless PUT with zero Content-Length' pass \
    PUT /api/organizations/a1/users/revoke-self 'Content-Length: 0\r\n' ''
  check_request 'Payload on a bodyless route still requires Content-Type' deny \
    POST /api/sends/access 'Content-Length: 3\r\n' 'x=1'
  check_request 'Chunked framing on a bodyless route still requires Content-Type' deny \
    POST /api/sends/access 'Transfer-Encoding: chunked\r\n' $'0\r\n\r\n'
  check_request 'Bodyless Send POST accepts Content-Length 00' pass \
    POST /Vault/api/sends/access/file/a1 'Content-Length: 00\r\n' '' mixed-case-basepath.local
  check_request 'Mixed-case mount accepts a bodyless organization PUT' pass \
    PUT /Vault/api/organizations/a1/users/revoke-self '' '' mixed-case-basepath.local
  check_request 'Bodyless exception still requires the exact app route casing' deny \
    POST /Vault/api/Sends/access/file/a1 'Content-Length: 0\r\n' '' mixed-case-basepath.local
done

exit "$fail"
