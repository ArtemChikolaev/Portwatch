#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../agent"
mkdir -p ../.build/agents
for arch in arm64 amd64; do
  CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -buildvcs=false -trimpath \
    -ldflags="-s -w -X main.version=$(cat ../VERSION)" \
    -o "../.build/agents/portwatch-agent-$arch" .
done
