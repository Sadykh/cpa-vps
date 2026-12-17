#!/bin/bash
# Run from a client after certificate issuance. No keys or redirects.
set -euo pipefail
if [[ $# != 4 || ! $1 =~ ^[a-zA-Z0-9.-]+$ || ! $2 =~ ^[a-zA-Z0-9.-]+$ || ! $3 =~ ^(omc|management)$ || ! $4 =~ ^(allowed|blocked)$ ]]; then
    echo "Usage: $0 API_DOMAIN|- PANEL_DOMAIN|- omc|management allowed|blocked" >&2
    exit 2
fi
check_http() {
    local code
    code=$(curl -qsS --connect-timeout 8 --max-time 20 -o /dev/null -w '%{http_code}' "https://$1")
    printf '%s %s\n' "$1" "$code"
    [[ $code == "$2" ]]
}
if [[ $1 != - ]]; then
    check_http "$1/v1/models" 401
    check_http "$1/v0/management/config" 404
    check_http "$1/v8/management/config" 404
    check_http "$1/management.html" 404
fi
if [[ $2 != - ]]; then
    page=/
    if [[ $3 == management ]]; then page=/management.html; fi
    if [[ $4 == allowed ]]; then
        check_http "$2$page" 200
    else
        check_http "$2$page" 403
        if [[ $3 == management ]]; then check_http "$2/v8/management/config" 403; fi
    fi
fi
