#!/bin/sh
# Builds the engine for browsers into ../web/vendor/engine.wasm.gz. Needs Rust with the wasm32-wasip1 target,
# clang 16 or newer, and the WASI C library (on Ubuntu: wasi-libc, libclang-rt-18-dev-wasm32, binaryen).
set -e
cd "$(dirname "$0")"
inc=${WASI_INCLUDE:-/usr/include/wasm32-wasi} lib=${WASI_LIB:-/usr/lib/wasm32-wasi}
export CC_wasm32_wasip1="${CC:-clang}" AR_wasm32_wasip1="${AR:-llvm-ar}" CFLAGS_wasm32_wasip1="--target=wasm32-wasi -isystem $inc"
# 32 MB of stack for deeply nested code; it only costs memory once it is used.
export RUSTFLAGS="-C link-arg=-zstack-size=33554432 -L $lib"
cargo build --release --target wasm32-wasip1 --target-dir "${TARGET:-target}"
out="${TARGET:-target}/wasm32-wasip1/release/helperbot_browser.wasm"
if command -v wasm-opt >/dev/null; then wasm-opt -O2 --enable-bulk-memory --enable-sign-ext --enable-mutable-globals --enable-nontrapping-float-to-int --strip-debug "$out" -o "$out.small"; else cp "$out" "$out.small"; fi
gzip -9 -n -c "$out.small" > ../web/vendor/engine.wasm.gz
ls -l "$out" "$out.small" ../web/vendor/engine.wasm.gz
