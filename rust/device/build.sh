#!/bin/sh
# Rebuilds the browser module that the server hands out. Run after changing assistant, ground, secrets or verdict.
set -e
cd "$(dirname "$0")"
cargo build --release --target wasm32-unknown-unknown
gzip -9 -n -c target/wasm32-unknown-unknown/release/helperbot_device.wasm > ../web/vendor/device.wasm.gz
