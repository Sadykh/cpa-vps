#!/bin/sh
# Run after preparing the pinned arm64 or amd64 build inputs via host.install.
set -eu
cd "$(dirname "$0")/.."
image=$(docker build -q -f Dockerfile.cpa .)
docker run --rm --network none --read-only --cap-drop ALL --tmpfs /tmp:mode=1777 \
    -v "$PWD/settings.py:/src/settings.py:ro" -v "$PWD/checks.py:/src/checks.py:ro" \
    -v "$PWD/tests/linux_panels.py:/src/smoke.py:ro" -v "$PWD/management.Caddyfile:/src/management.Caddyfile:ro" \
    -v "$PWD/build/omc/app:/src/build/omc/app:ro" -v "$PWD/build/caddy/app:/src/build/caddy/app:ro" \
    -v "$PWD/build/management/management.html:/srv/management.html:ro" \
    --entrypoint python3 "$image" -B /src/smoke.py
docker run --rm --network none --read-only --cap-drop ALL --tmpfs /tmp:mode=1777 \
    -v "$PWD/settings.py:/src/settings.py:ro" -v "$PWD/checks.py:/src/checks.py:ro" \
    -v "$PWD/tests:/tests:ro" -v "$PWD/build/xray/app:/src/build/xray/app:ro" \
    --entrypoint python3 "$image" -B /tests/linux_accounts.py
