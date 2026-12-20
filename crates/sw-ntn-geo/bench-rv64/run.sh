#!/bin/sh
# Build the RV64IMAC bare-metal benchmark of the UE-side NTN maths and run it under QEMU with -icount, which makes
# `instret` an exact retired-instruction count (one instruction per cycle is NOT a timing claim). SKIPs without
# qemu-system-riscv64 or the riscv64imac-unknown-none-elf target. Linker script = modem VM layout (docs/modem-fw.md).
set -eu
cd "$(dirname "$0")"
command -v qemu-system-riscv64 >/dev/null 2>&1 || { echo "SKIP: qemu-system-riscv64 not installed"; exit 0; }
rustup target list --installed 2>/dev/null | grep -q '^riscv64imac-unknown-none-elf$' || { echo "SKIP: riscv64imac-unknown-none-elf not installed"; exit 0; }
T="${CARGO_TARGET_DIR:-${TMPDIR:-/tmp}/ntn-geo-rvbench-target}"
RUSTFLAGS="-C target-cpu=generic-rv64 -C relocation-model=static -C link-arg=-Tlink.ld" CARGO_TARGET_DIR="$T" \
  cargo build --offline --release --target riscv64imac-unknown-none-elf
timeout 120 qemu-system-riscv64 -M virt -bios none -nographic -serial stdio -monitor none -icount shift=0 \
  -kernel "$T/riscv64imac-unknown-none-elf/release/ntn-geo-rvbench"
