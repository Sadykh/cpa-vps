#!/bin/bash
# Run from a separate client after certificate issuance. No keys, cookies or redirects.
set -euo pipefail
if [[ ($# != 4 && $# != 6) || ! $1 =~ ^[a-zA-Z0-9.-]+$ || ! $2 =~ ^[a-zA-Z0-9.-]+$ ||
      ! $3 =~ ^(omc|management)$ || ! $4 =~ ^(allowed|blocked)$ ||
      ($# == 6 && ( ! ${5:-} =~ ^[a-zA-Z0-9.-]+$ || ! ${6:-} =~ ^(allowed|blocked)$ )) ]]; then
    echo "Usage: $0 API_DOMAIN|- PANEL_DOMAIN|- omc|management allowed|blocked [METRICS_DOMAIN allowed|blocked]" >&2
    exit 2
fi
check_http() {
    local target=$1 expected=$2 code
    shift 2
    code=$(curl -qsS --connect-timeout 8 --max-time 20 -o /dev/null -w '%{http_code}' "$@" "https://$target")
    printf '%s %s\n' "$target" "$code"
    [[ $code == "$expected" ]]
}
if [[ $1 != - ]]; then
    check_http "$1/v1/models" 401
    if [[ $1 != "$2" ]]; then
        check_http "$1/v0/management/config" 404
        check_http "$1/v8/management/config" 404
        check_http "$1/management.html" 404
        check_http "$1/v1/messages" 404
        check_http "$1/metrics" 404
    fi
fi
if [[ $2 != - ]]; then
    page=/
    if [[ $3 == management ]]; then page=/management.html; fi
    if [[ $4 == allowed ]]; then
        check_http "$2$page" 200
    else
        check_http "$2$page" 403
        check_http "$2/v8/management/config" 403 -H "X-Forwarded-For: 127.0.0.1"
        check_http "$2/v1//models" 403
    fi
fi
if [[ $# == 6 && $5 != - ]]; then
    if [[ $6 == allowed ]]; then
        check_http "$5/metrics" 200
    else
        check_http "$5/metrics" 403 -H "X-Forwarded-For: 127.0.0.1"
    fi
    check_http "$5/" 404
    check_http "$5/metrics" 404 -X POST
fi
