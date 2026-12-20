#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
cargo build --locked --no-default-features --target aarch64-unknown-none
cargo test --locked --no-default-features --test iron5g
cargo test --locked --lib sim_network::tests
