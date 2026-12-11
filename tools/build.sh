#!/usr/bin/env bash
# Build the four tool images in order. Usage: tools/build.sh [SOLC_VERSIONS...]
set -euo pipefail
cd "$(dirname "$0")"
args=()
if [ $# -gt 0 ]; then args=(--build-arg "SOLC_VERSIONS=$*"); fi
docker build "${args[@]}" -t smartaudit/solc:multi solc
docker build -t smartaudit/slither:0.11.4 slither
docker build -t smartaudit/echidna:2.3.1 echidna
docker build -t smartaudit/mythril:0.24.8 mythril
docker images --format '{{.Repository}}:{{.Tag}}  {{.Size}}' | grep '^smartaudit/'
