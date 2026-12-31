%%bash
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
if ! command -v cargo >/dev/null 2>&1; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable --profile minimal
fi
rustc --version
cargo --version
%%bash
set -euo pipefail
if [ -d cuda-proof ]; then
  echo "crate already present (pack-in path)"
elif [ -f cuda-proof.tar.gz ]; then
  tar xzf cuda-proof.tar.gz
  echo "crate unpacked from uploaded cuda-proof.tar.gz (keyless pack-in path)"
else
  echo "crate not uploaded; anonymous clone of the public repo (no token, read-only)"
  git clone --depth 1 --branch snapshot/finishing-2026-12-25 https://github.com/Metis-Avionics/mitred.git mitred-pack
  cp -r mitred-pack/tools/wgpu-colab-harness-2026-12-30/cuda-proof ./cuda-proof
fi
ls cuda-proof
%%bash
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
mkdir -p results
cd cuda-proof
cargo test --release 2>&1 | tee ../results/cpu-oracle-tests.log
%%bash
set -uo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
mkdir -p results
cd cuda-proof
cargo build --release 2>&1 | tee ../results/proof-build.log
./target/release/cuda-proof --out ../results > ../results/proof-run.log 2>&1
code=$?
cat ../results/proof-run.log
echo "$code" > ../results/proof-exit-code.txt
echo "proof exit code: $code (0=PROVEN 2=REFUTED 3=NO_GPU)"
