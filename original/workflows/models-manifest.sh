#!/bin/bash
# Pin the SHA-256 of every model file (C16). The hashes (not the models) are committed; start-vehicle.sh refuses a file that differs.
#   original/workflows/models-manifest.sh [model dir]   -> original/config/models.sha256
set -eu
D=${1:-$HOME/models}; OUT=$(cd "$(dirname "$0")/../.." && pwd)/original/config/models.sha256
( cd "$D" && sha256sum *.gguf ) > "$OUT"; cat "$OUT"
