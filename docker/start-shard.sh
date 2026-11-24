#!/usr/bin/env bash
set -euo pipefail

DATA_DIR="${DATA_DIR:-/data}"
EPOCH_DURATION_MS="${EPOCH_DURATION_MS:-60000}"
COMMITTEE_SIZE="${COMMITTEE_SIZE:-1}"

mkdir -p "$DATA_DIR"

if [ ! -f "$DATA_DIR/genesis.blob" ]; then
    echo "==> Initializing genesis in $DATA_DIR (epoch=${EPOCH_DURATION_MS}ms, committee=${COMMITTEE_SIZE})..."
    iota-localnet genesis \
        --working-dir "$DATA_DIR" \
        --with-faucet \
        --epoch-duration-ms "$EPOCH_DURATION_MS" \
        --committee-size "$COMMITTEE_SIZE"
fi

echo "==> Starting iota-localnet from $DATA_DIR..."
exec iota-localnet start \
    --network.config "$DATA_DIR" \
    --with-faucet=0.0.0.0:9123
