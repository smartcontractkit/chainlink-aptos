#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"
NODE_PORT="${APTOS_LOCAL_NODE_PORT:-18080}"
FAUCET_PORT="${APTOS_LOCAL_FAUCET_PORT:-18081}"
# The official image is amd64-only, so use the arm64 fork on arm64 hosts.
case "$(uname -m)" in
  arm64 | aarch64)
    DEFAULT_IMAGE="ghcr.io/friedemannf/aptos-tools:aptos-node-v1.42.1@sha256:65441942e2dc9765af3c597fc4287d8b30439d6b6aa6a02b1e5b7f8e1291f97f"
    ;;
  *)
    DEFAULT_IMAGE="aptoslabs/tools:aptos-node-v1.42.1"
    ;;
esac
IMAGE="${APTOS_LOCAL_IMAGE:-$DEFAULT_IMAGE}"
CONTAINER="data-feeds-mcms-${RANDOM}-$$"
LOG_DIR="$(mktemp -d "${TMPDIR:-/tmp}/data-feeds-mcms.XXXXXX")"

cleanup() {
  docker logs "$CONTAINER" > "$LOG_DIR/node.log" 2>&1 || true
  docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
  echo "Local node log: $LOG_DIR/node.log"
}
trap cleanup EXIT

docker run -d --name "$CONTAINER" \
  -p "127.0.0.1:$NODE_PORT:8080" \
  -p "127.0.0.1:$FAUCET_PORT:8081" \
  "$IMAGE" aptos node run-local-testnet --with-faucet --no-txn-stream --assume-yes >/dev/null

export APTOS_LOCAL_NODE_URL="http://127.0.0.1:$NODE_PORT/v1"
export APTOS_LOCAL_FAUCET_URL="http://127.0.0.1:$FAUCET_PORT"
for ((attempt = 0; attempt < 180; attempt++)); do
  if curl --fail --silent --max-time 2 "$APTOS_LOCAL_NODE_URL" >/dev/null &&
    curl --fail --silent --max-time 2 "$APTOS_LOCAL_FAUCET_URL/" >/dev/null; then
    break
  fi
  if [[ "$(docker inspect -f '{{.State.Running}}' "$CONTAINER")" != true ]]; then
    docker logs "$CONTAINER"
    exit 1
  fi
  if ((attempt == 179)); then
    echo "Local node or faucet did not become ready."
    exit 1
  fi
  sleep 1
done

cd "$REPO_ROOT/integration-tests"
DATA_FEEDS_MCMS_E2E=1 CGO_ENABLED=0 go test ./data_feeds \
  -run '^TestMCMSMigration$' -count=1 -v -timeout 30m
