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
mkdir -p results
{
  echo "=== Vulkan setup (notebook v2) ==="
  date -u +"utc: %Y-%m-%dT%H:%M:%SZ"
  if command -v sudo >/dev/null 2>&1; then SUDO=sudo; else SUDO=""; fi
  echo "--- apt: vulkan-tools + libvulkan1 ---"
  $SUDO apt-get update -qq
  $SUDO apt-get install -y -qq vulkan-tools libvulkan1
  command -v vulkaninfo || echo "WARNING: vulkaninfo still missing after apt install"
  echo "--- locating the NVIDIA Vulkan ICD ---"
  ICD=""
  for cand in \
    /usr/share/vulkan/icd.d/nvidia_icd.json \
    /etc/vulkan/icd.d/nvidia_icd.json \
    /usr/local/nvidia/vulkan/icd.d/nvidia_icd.json \
    /usr/lib/x86_64-linux-gnu/GL/vulkan/icd.d/nvidia_icd.json \
    ; do
    if [ -f "$cand" ]; then ICD="$cand"; echo "found ICD: $cand"; break; fi
  done
  if [ -z "$ICD" ]; then
    found=$(find /usr /etc /opt /usr/local -name 'nvidia_icd*.json' 2>/dev/null | head -1)
    if [ -n "$found" ]; then ICD="$found"; echo "found ICD (filesystem search): $found"; fi
  fi
  # Persist for later cells: each %%bash cell is a fresh shell, so
  # exports do not survive; the proof-run cell sources this file.
  : > results/vulkan-env.sh
  if [ -n "$ICD" ]; then
    echo "export VK_ICD_FILENAMES=$ICD" >> results/vulkan-env.sh
    export VK_ICD_FILENAMES="$ICD"
    echo "VK_ICD_FILENAMES=$ICD (also persisted to results/vulkan-env.sh)"
  else
    echo "NO NVIDIA ICD FOUND (searched /usr/share/vulkan/icd.d, /etc/vulkan/icd.d, Colab driver mount paths, then find over /usr /etc /opt /usr/local)"
  fi
  echo "--- vulkaninfo --summary (hard diagnostic) ---"
  if command -v vulkaninfo >/dev/null 2>&1; then
    vulkaninfo --summary 2>&1 | tee results/vulkaninfo-summary.txt
  else
    echo "vulkaninfo unavailable: apt install of vulkan-tools failed" | tee results/vulkaninfo-summary.txt
  fi
  echo "--- Vulkan diagnostic verdict ---"
  if grep -qiE 'nvidia|tesla|geforce|quadro' results/vulkaninfo-summary.txt; then
    echo "VULKAN_DIAGNOSTIC: NVIDIA_VULKAN_DEVICE_PRESENT" | tee results/vulkan-diagnostic.txt
  else
    echo "VULKAN_DIAGNOSTIC: NO_NVIDIA_VULKAN_DEVICE - vulkaninfo shows no NVIDIA device; the proof run will return NO_GPU and this diagnostic is attached to the results. Nothing is forced." | tee results/vulkan-diagnostic.txt
  fi
} 2>&1 | tee results/vulkan-setup.log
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
# Pick up the Vulkan ICD selection persisted by the setup cell
# (each %%bash cell is a fresh shell; exports do not carry over).
if [ -f results/vulkan-env.sh ]; then . results/vulkan-env.sh; fi
echo "VK_ICD_FILENAMES=${VK_ICD_FILENAMES:-<unset>}"
cd wgpu-proof
cargo run --release -- --out ../results 2>&1 | tee ../results/proof-run.log
code=${PIPESTATUS[0]}
echo "$code" > ../results/proof-exit-code.txt
echo "proof exit code: $code (0=PROVEN, 2=REFUTED, 3=NO_GPU)"
exit 0
