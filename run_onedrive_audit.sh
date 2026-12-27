#!/usr/bin/env bash
# Run from any working directory. Parameters and reports stay local.
set -euo pipefail
umask 077
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
exec python3 "$SCRIPT_DIR/run_audit.py" "$@"
