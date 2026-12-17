#!/bin/sh
set -eu
cd "$(dirname "$0")"
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH
exec python3 -I -B -c 'import sys; sys.path.insert(0, "."); import deploy; deploy.main()' "$@"
