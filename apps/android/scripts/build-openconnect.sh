#!/usr/bin/env bash
# Build upstream's LGPL Java binding and matching JNI library together.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
abi=${1:-arm64-v8a}
case "$abi" in
    arm64-v8a) arch=arm64; triplet=aarch64-linux-android ;;
    x86_64) arch=x86_64; triplet=x86_64-linux-android ;;
    *) echo "Unsupported ABI: $abi" >&2; exit 2 ;;
esac
ndk=${ANDROID_NDK_HOME:-${ANDROID_HOME:?}/ndk/27.2.12479018}
src="$root/build/vendor/$abi/openconnect"
commit=8b702bf2dbaf11302ed98629214b1df5d50a12aa
if [[ ! -d "$src/.git" ]]; then
    git clone --depth 1 --branch v9.21 https://gitlab.com/openconnect/openconnect.git "$src"
fi
test "$(git -C "$src" rev-parse HEAD)" = "$commit"
# The upstream makefile patches time.h through a symlink to the NDK. Copy
# that header first so parallel ABI builds and other projects keep a pristine SDK.
if ! grep -q "cp --remove-destination" "$src/android/Makefile"; then
    sed -i '/ln -Ls .*sysroot\/usr\/include/a\	cp --remove-destination $(TOOLCHAIN)/sysroot/usr/include/time.h $(OC_SYSROOT)/include/time.h' "$src/android/Makefile"
fi
# Supply HTTPS mirrors for upstream archives. fetch.sh checks the pinned hashes.
sed -i 's|http://ftp.gnu.org|https://ftp.gnu.org|g; s|http://www.lysator.liu.se|https://www.lysator.liu.se|g' "$src/android/fetch.sh"
sed -i 's/--disable-symvers$/--disable-symvers --disable-nls/' "$src/android/Makefile"
export GIT_DIR="$src/.git"
make -C "$src/android" -j"${JOBS:-4}" ARCH="$arch" NDK="$ndk" \
    BINDIR="$src/android/$triplet/sysroot/usr/bin" \
    EXTRA_LDFLAGS="-Wl,-z,max-page-size=16384" openconnect
out="$root/build/generated"
install -Dm644 "$src/android/$triplet/out/lib/libopenconnect.so" "$out/jniLibs/$abi/libopenconnect.so"
install -Dm644 "$src/java/src/org/infradead/libopenconnect/LibOpenConnect.java" \
    "$out/java/org/infradead/libopenconnect/LibOpenConnect.java"
install -Dm644 "$src/COPYING.LGPL" "$out/assets/licenses/OpenConnect-LGPL-2.1.txt"
for notice in libxml2-2.14.5/Copyright gmp-6.3.0/COPYING{,v3,.LESSERv3} \
    nettle-3.10/{README,COPYINGv3,COPYING.LESSERv3} gnutls-3.7.11/{LICENSE,doc/COPYING.LESSER} \
    stoken-0.93/COPYING.LIB; do
    install -Dm644 "$src/android/sources/$notice" "$out/assets/licenses/$notice"
done
install -Dm644 "$src/android/$triplet/lz4-1.10.0/lib/LICENSE" "$out/assets/licenses/lz4-1.10.0/LICENSE"
