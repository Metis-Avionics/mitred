#!/usr/bin/env bash
# The bash cells of wgpu-proof-colab.ipynb, concatenated for audit.
# Generated from the same sources the notebook was built from;
# verified byte-identical to the notebook cells by extraction diff.
# NOT a standalone script: cells assume Colab session state between them.

# ===== notebook cell: cell2_rustup.sh =====
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
if ! command -v cargo >/dev/null 2>&1; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable --profile minimal
fi
rustc --version
cargo --version

# ===== notebook cell: cell3_acquire.sh =====
set -euo pipefail
if [ -d wgpu-proof ]; then
  echo "crate already present (pack-in path)"
elif [ -f wgpu-proof.tar.gz ]; then
  tar xzf wgpu-proof.tar.gz
  echo "crate unpacked from uploaded wgpu-proof.tar.gz (keyless pack-in path)"
else
  echo "crate not uploaded; anonymous clone of the public repo (no token, read-only)"
  git clone --depth 1 --branch snapshot/finishing-2026-12-25 https://github.com/Metis-Avionics/mitred.git mitred-pack
  cp -r mitred-pack/tools/wgpu-colab-harness-2026-12-30/wgpu-proof ./wgpu-proof
fi
ls wgpu-proof

# ===== notebook cell: cell4_vulkan.sh =====
set -uo pipefail
sudo apt-get update -qq >/dev/null 2>&1 || apt-get update -qq >/dev/null 2>&1 || true
sudo apt-get install -y -qq libvulkan1 vulkan-tools >/dev/null 2>&1 || apt-get install -y -qq libvulkan1 vulkan-tools >/dev/null 2>&1 || true
vulkaninfo --summary 2>/dev/null | head -40 || echo "vulkaninfo unavailable; wgpu will report what it finds"
exit 0

# ===== notebook cell: cell5_test.sh =====
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
mkdir -p results
cd wgpu-proof
cargo test --release 2>&1 | tee ../results/cpu-oracle-tests.log

# ===== notebook cell: cell6_run.sh =====
set -uo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
cd wgpu-proof
cargo run --release -- --out ../results 2>&1 | tee ../results/proof-run.log
code=${PIPESTATUS[0]}
echo "$code" > ../results/proof-exit-code.txt
echo "proof exit code: $code (0=PROVEN, 2=REFUTED, 3=NO_GPU)"
exit 0

