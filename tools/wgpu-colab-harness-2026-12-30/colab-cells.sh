#!/usr/bin/env bash
# The bash cells of wgpu-proof-colab.ipynb, concatenated for audit.
# Generated from the same sources the notebook was built from;
# verified byte-identical to the notebook cells by extraction diff.
# NOT a standalone script: cells assume Colab session state between them.

# ===== notebook cell: cell1_preflight.sh =====
set -uo pipefail
mkdir -p results
{
  echo "=== wgpu pre-flight gate (notebook v3) ==="
  date -u +"utc: %Y-%m-%dT%H:%M:%SZ"
  if command -v sudo >/dev/null 2>&1; then SUDO=sudo; else SUDO=""; fi

  echo "--- package step: neutralise broken apt sources, then install ---"
  # Run 2 lesson: the Colab image ships a CRAN apt source pointing at
  # r2u.stat.illinois.edu whose noble InRelease is broken; it poisons
  # apt-get update for everything else. Disable any source file that
  # mentions it BEFORE the first update. The original is backed up
  # into results/ and renamed in place, never deleted.
  for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; do
    [ -f "$f" ] || continue
    if grep -q 'r2u.stat.illinois.edu' "$f" 2>/dev/null; then
      echo "disabling broken apt source: $f (mentions r2u.stat.illinois.edu)"
      $SUDO cp "$f" "results/apt-source-backup-$(basename "$f")" 2>/dev/null || true
      $SUDO mv "$f" "$f.disabled-by-wgpu-preflight" 2>/dev/null \
        || $SUDO sed -i 's/^/# disabled-by-wgpu-preflight: /' "$f" || true
    fi
  done
  $SUDO apt-get update -qq 2>&1 | tail -5 || echo "WARNING: apt-get update returned non-zero even after source cleanup"
  for pkg in libvulkan1 vulkan-tools mesa-utils; do
    if $SUDO apt-get install -y -qq "$pkg"; then
      echo "apt installed: $pkg"
    else
      echo "apt install FAILED: $pkg"
    fi
  done
  if command -v vulkaninfo >/dev/null 2>&1 && ldconfig -p 2>/dev/null | grep -q 'libvulkan\.so\.1'; then
    PKG_ROUTE="apt"
  else
    echo "--- apt route incomplete: direct .deb fallback from the Ubuntu archive ---"
    # Resolve the exact pool paths from the noble package indexes at
    # runtime (no hardcoded versions: pools prune superseded files).
    mkdir -p /tmp/wgpu-debs
    resolve_deb() {
      local pkg="$1" suite comp idx fn
      for suite in noble noble-updates; do
        for comp in main universe; do
          idx="/tmp/wgpu-debs/Packages-$suite-$comp.gz"
          curl -fsSL -o "$idx" "http://archive.ubuntu.com/ubuntu/dists/$suite/$comp/binary-amd64/Packages.gz" 2>/dev/null || continue
          fn=$(zcat "$idx" 2>/dev/null | awk -v pkg="$pkg" '/^Package: /{p=($2==pkg)} /^Filename: /{if(p){print $2; exit}}')
          if [ -n "$fn" ]; then echo "$fn"; return 0; fi
        done
      done
      return 1
    }
    dl_ok=1
    for pkg in libvulkan1 vulkan-tools; do
      fn=$(resolve_deb "$pkg") || fn=""
      if [ -n "$fn" ] && curl -fsSL -o "/tmp/wgpu-debs/$(basename "$fn")" "http://archive.ubuntu.com/ubuntu/$fn"; then
        echo "downloaded: $fn"
      else
        echo "deb download FAILED: $pkg"
        dl_ok=0
      fi
    done
    if [ "$dl_ok" = 1 ]; then
      $SUDO dpkg -i /tmp/wgpu-debs/libvulkan1_*.deb /tmp/wgpu-debs/vulkan-tools_*.deb \
        || $SUDO apt-get install -y -f -qq || true
    fi
    if command -v vulkaninfo >/dev/null 2>&1; then PKG_ROUTE="deb-fallback"; else PKG_ROUTE="FAILED"; fi
  fi
  echo "PACKAGE_ROUTE: $PKG_ROUTE" | tee results/package-route.txt
  command -v vulkaninfo >/dev/null 2>&1 || echo "WARNING: vulkaninfo still missing (package route: $PKG_ROUTE)"

  echo "--- NVIDIA driver hunt: ICD json + libraries (full filesystem) ---"
  {
    echo "[driver mounts]"
    ls -la /usr/lib64-nvidia /usr/local/nvidia /opt/nvidia 2>&1 | head -40
    echo "ICD_FIND_BEGIN"
    timeout 120 find / -name '*nvidia*icd*.json' 2>/dev/null
    echo "ICD_FIND_END"
    echo "[ICD jsons whose contents mention nvidia]"
    grep -ril 'nvidia' /usr/share/vulkan/icd.d /etc/vulkan/icd.d 2>/dev/null
    echo "[NVIDIA libraries: GLX / EGL / Vulkan layers / cores]"
    timeout 120 find / \( -name 'libGLX_nvidia.so*' -o -name 'libEGL_nvidia.so*' -o -name 'libVkLayer*.so*' -o -name 'libnvidia-glcore.so*' -o -name 'libnvidia-eglcore.so*' -o -name 'libnvidia-vulkan-producer.so*' \) 2>/dev/null | head -40
    echo "EGL_VENDOR_BEGIN"
    timeout 60 find / -path '*egl_vendor.d*' -name '*.json' 2>/dev/null | head -20
    echo "EGL_VENDOR_END"
    echo "[ldconfig view of nvidia libraries]"
    ldconfig -p 2>/dev/null | grep -i 'nvidia' | head -20
  } > results/icd-hunt.log 2>&1
  cat results/icd-hunt.log

  # NVIDIA EGL vendor json (glvnd): the file that lets the GL stack
  # pick the NVIDIA driver instead of Mesa/llvmpipe.
  EGL_JSON=""
  while IFS= read -r j; do
    if [ -n "$j" ] && grep -qi 'nvidia' "$j" 2>/dev/null; then EGL_JSON="$j"; break; fi
  done <<EOF
$(sed -n '/EGL_VENDOR_BEGIN/,/EGL_VENDOR_END/p' results/icd-hunt.log | grep '^/')
EOF
  [ -n "$EGL_JSON" ] && echo "NVIDIA EGL vendor json: $EGL_JSON"

  GL_EVIDENCE=0
  if grep -qE 'lib(EGL|GLX)_nvidia\.so' results/icd-hunt.log; then GL_EVIDENCE=1; fi
  echo "GL_EVIDENCE: $GL_EVIDENCE (1 = NVIDIA EGL/GL libraries present on disk)"

  if command -v eglinfo >/dev/null 2>&1; then
    eglinfo -B > results/eglinfo.txt 2>&1 || true
    echo "--- eglinfo -B (first 30 lines; full output in results/eglinfo.txt) ---"
    head -30 results/eglinfo.txt
  fi

  echo "--- locating the NVIDIA Vulkan ICD ---"
  ICD=""
  for cand in \
    /usr/share/vulkan/icd.d/nvidia_icd.json \
    /etc/vulkan/icd.d/nvidia_icd.json \
    /usr/local/nvidia/vulkan/icd.d/nvidia_icd.json \
    /usr/lib64-nvidia/vulkan/icd.d/nvidia_icd.json \
    /opt/nvidia/vulkan/icd.d/nvidia_icd.json \
    /usr/lib/x86_64-linux-gnu/GL/vulkan/icd.d/nvidia_icd.json \
    ; do
    if [ -f "$cand" ]; then ICD="$cand"; echo "found ICD: $cand"; break; fi
  done
  if [ -z "$ICD" ]; then
    ICD=$(sed -n '/ICD_FIND_BEGIN/,/ICD_FIND_END/p' results/icd-hunt.log | grep '^/' | head -1)
    [ -n "$ICD" ] && echo "found ICD (filesystem search): $ICD"
  fi
  if [ -z "$ICD" ]; then
    ICD=$(grep -ril 'nvidia' /usr/share/vulkan/icd.d /etc/vulkan/icd.d 2>/dev/null | head -1)
    [ -n "$ICD" ] && echo "found ICD (contents search): $ICD"
  fi
  [ -z "$ICD" ] && echo "NO NVIDIA VULKAN ICD FOUND anywhere on the filesystem"

  echo "--- vulkaninfo test (with the ICD selection, if any) ---"
  : > results/gpu-env.sh
  if [ -n "$ICD" ]; then
    echo "export VK_ICD_FILENAMES=$ICD" >> results/gpu-env.sh
    export VK_ICD_FILENAMES="$ICD"
  fi
  VULKAN_OK=0
  if command -v vulkaninfo >/dev/null 2>&1; then
    vulkaninfo --summary > results/vulkaninfo-summary.txt 2>&1 || true
    head -60 results/vulkaninfo-summary.txt
    if grep -qiE 'nvidia|tesla|geforce|quadro' results/vulkaninfo-summary.txt; then VULKAN_OK=1; fi
  else
    echo "vulkaninfo unavailable (package route: $PKG_ROUTE)" | tee results/vulkaninfo-summary.txt
  fi
  echo "VULKAN_NVIDIA: $VULKAN_OK"
  if [ "$VULKAN_OK" = 1 ]; then
    echo "VULKAN_DIAGNOSTIC: NVIDIA_VULKAN_DEVICE_PRESENT" > results/vulkan-diagnostic.txt
  else
    echo "VULKAN_DIAGNOSTIC: NO_NVIDIA_VULKAN_DEVICE" > results/vulkan-diagnostic.txt
  fi

  echo "--- PRE-FLIGHT VERDICT ---"
  if [ "$VULKAN_OK" = 1 ]; then
    VERDICT="VULKAN_NVIDIA_OK"
  elif [ "$GL_EVIDENCE" = 1 ]; then
    VERDICT="GL_NVIDIA_OK"
    # GL path: the Vulkan ICD (if any) did not yield a device, so it
    # is deliberately NOT exported for the proof run; the NVIDIA EGL
    # vendor selection is exported instead.
    : > results/gpu-env.sh
    echo "# pre-flight: GL path (NVIDIA EGL); Vulkan ICD not exported" >> results/gpu-env.sh
    [ -n "$EGL_JSON" ] && echo "export __EGL_VENDOR_LIBRARY_FILENAMES=$EGL_JSON" >> results/gpu-env.sh
    echo "export WGPU_BACKEND=gl" >> results/gpu-env.sh
  else
    VERDICT="NO_GPU_PATH"
    : > results/gpu-env.sh
  fi
  {
    echo "PREFLIGHT_VERDICT: $VERDICT"
    echo "evidence: package_route=$PKG_ROUTE icd=${ICD:-<none>} vulkan_nvidia=$VULKAN_OK gl_evidence=$GL_EVIDENCE egl_vendor_json=${EGL_JSON:-<none>}"
    echo "detail: results/preflight.log, results/icd-hunt.log, results/vulkaninfo-summary.txt, results/package-route.txt"
  } | tee results/preflight-verdict.txt
  if [ "$VERDICT" = "VULKAN_NVIDIA_OK" ]; then GPU_PATH=vulkan;
  elif [ "$VERDICT" = "GL_NVIDIA_OK" ]; then GPU_PATH=gl;
  else GPU_PATH=none; fi
  {
    echo "GPU_PATH=$GPU_PATH"
    echo "GL_EVIDENCE=$GL_EVIDENCE"
    echo "EGL_JSON=$EGL_JSON"
    echo "ICD=$ICD"
  } > results/preflight.env
  echo "gpu-env.sh (sourced by the proof-run cell):"
  cat results/gpu-env.sh
} 2>&1 | tee results/preflight.log
exit 0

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

# ===== notebook cell: cell4_test.sh =====
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
mkdir -p results
cd wgpu-proof
cargo test --release 2>&1 | tee ../results/cpu-oracle-tests.log

# ===== notebook cell: cell5_run.sh =====
set -uo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
# Environment chosen by the pre-flight gate: the Vulkan ICD selection
# (VULKAN_NVIDIA_OK) or the NVIDIA EGL vendor selection for the
# labelled GL attempt (GL_NVIDIA_OK). Each %%bash cell is a fresh
# shell, so the pre-flight cell persisted it to files; source them.
if [ -f results/gpu-env.sh ]; then . results/gpu-env.sh; fi
if [ -f results/preflight.env ]; then . results/preflight.env; fi
echo "GPU_PATH=${GPU_PATH:-unknown} VK_ICD_FILENAMES=${VK_ICD_FILENAMES:-<unset>} WGPU_BACKEND=${WGPU_BACKEND:-<unset>} __EGL_VENDOR_LIBRARY_FILENAMES=${__EGL_VENDOR_LIBRARY_FILENAMES:-<unset>}"
if [ "${GPU_PATH:-}" = "gl" ]; then
  echo "LABELLED GL ATTEMPT: pre-flight found NVIDIA EGL/GL libraries but no working Vulkan ICD, so this run uses wgpu's GL backend against the NVIDIA EGL vendor. An NVIDIA adapter with device_type != Cpu is real GPU evidence; llvmpipe never counts."
fi
cd wgpu-proof
cargo run --release -- --out ../results 2>&1 | tee ../results/proof-run.log
code=${PIPESTATUS[0]}
echo "$code" > ../results/proof-exit-code.txt
echo "proof exit code: $code (0=PROVEN, 2=REFUTED, 3=NO_GPU)"
# Labelled secondary GL attempt: only when the primary run found no
# GPU, the primary was not itself the GL attempt, and pre-flight
# recorded NVIDIA EGL/GL evidence. Its outputs live in
# results/gl-attempt/ and never overwrite the primary verdict.
if [ "$code" = "3" ] && [ "${GPU_PATH:-}" != "gl" ] && [ "${GL_EVIDENCE:-0}" = "1" ]; then
  echo "--- secondary labelled GL attempt (NVIDIA EGL) ---"
  mkdir -p ../results/gl-attempt
  GLENV=(WGPU_BACKEND=gl)
  if [ -n "${EGL_JSON:-}" ]; then GLENV+=(__EGL_VENDOR_LIBRARY_FILENAMES="$EGL_JSON"); fi
  env -u VK_ICD_FILENAMES "${GLENV[@]}" cargo run --release -- --out ../results/gl-attempt 2>&1 | tee ../results/gl-attempt/proof-run-gl.log
  gcode=${PIPESTATUS[0]}
  echo "$gcode" > ../results/gl-attempt/proof-exit-code.txt
  echo "GL attempt exit code: $gcode (0=PROVEN, 2=REFUTED, 3=NO_GPU)"
fi
exit 0
