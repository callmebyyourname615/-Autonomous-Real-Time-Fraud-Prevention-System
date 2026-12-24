#!/usr/bin/env bash
set +x
set -euo pipefail
umask 077
cd -- "$(dirname -- "$0")"
if [ -f SHA256SUMS ]; then
  sha256sum -c SHA256SUMS
fi
exec python3 -I -B ./analyze-mariadb-tsv.py "$@"
