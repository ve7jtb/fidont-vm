#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
exec ./fixture.sh "${1:-regression}" "${2:-$(cat /proc/sys/kernel/random/uuid)}"
