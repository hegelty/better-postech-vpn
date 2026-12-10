#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
abi=${1:-arm64-v8a}
case "$abi" in
    arm64-v8a) target=aarch64-linux-android ;;
    x86_64) target=x86_64-linux-android ;;
    *) echo "Unsupported ABI: $abi" >&2; exit 2 ;;
esac
ndk=${ANDROID_NDK_HOME:-${ANDROID_HOME:?}/ndk/27.2.12479018}
linker="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/${target}26-clang"
cd "$root"
key=${target^^}
env "CARGO_TARGET_${key//-/_}_LINKER=$linker" \
    "CARGO_TARGET_${key//-/_}_RUSTFLAGS=-C link-arg=-Wl,-z,max-page-size=16384" \
    cargo build --locked --release -p pvpn-android --target "$target" --target-dir "$root/build/rust"
install -Dm644 "$root/build/rust/$target/release/libpvpn_android.so" \
    "$root/build/generated/jniLibs/$abi/libpvpn_android.so"
python3 "$root/scripts/rust-notices.py" "$target"
