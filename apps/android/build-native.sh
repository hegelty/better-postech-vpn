#!/usr/bin/env bash
# Build the upstream Java bindings and their matching JNI library together.
set -euo pipefail
cd "$(dirname "$0")"
root="$PWD/.native"
mkdir -p "$root/src" "$root/assets/licenses"
export ANDROID_NDK_ROOT="${ANDROID_NDK_ROOT:-${ANDROID_HOME:?Set ANDROID_HOME}/ndk/27.2.12479018}"
toolchain="$ANDROID_NDK_ROOT/toolchains/llvm/prebuilt/linux-x86_64"
export PATH="$toolchain/bin:$PATH"
jobs="${JOBS:-$(nproc)}"
# Changing the build recipe or toolchain invalidates extracted sources and object files.
recipe=$(cat "$PWD/build-native.sh" "$ANDROID_NDK_ROOT/source.properties" | sha256sum | cut -c1-16)
cache="$root/build/$recipe"
mkdir -p "$cache"

source_archive() {
    local name=$1 url=$2 digest=$3 file="$root/src/${2##*/}"
    if [[ ! -f "$file" ]]; then
        curl --fail --location --retry 3 "$url" -o "$file.part"
        mv "$file.part" "$file"
    fi
    echo "$digest  $file" | sha256sum --check
    if [[ ! -d "$cache/$name" ]]; then
        local dest
        dest=$(mktemp -d "$root/src/unpack.XXXXXX")
        tar xf "$file" -C "$dest" --strip-components=1
        mv "$dest" "$cache/$name"
    fi
}

source_archive openssl https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz 809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
source_archive libxml2 https://download.gnome.org/sources/libxml2/2.15/libxml2-2.15.4.tar.xz 98087fd181d9070724f3fbc65c7377db03038eb92bd882374daff44940138821
source_archive openconnect https://www.infradead.org/openconnect/download/openconnect-9.21.tar.gz 5b32369467db6e5f317aa1ed12cfcbb81ed00bdbc765450b6bfcbdc300944a58
cp -R "$cache/openconnect/java/src/." "$root/java/"
cp "$cache/openconnect/COPYING.LGPL" "$root/assets/licenses/openconnect.txt"
cp "$cache/openssl/LICENSE.txt" "$root/assets/licenses/openssl.txt"
cp "$cache/libxml2/Copyright" "$root/assets/licenses/libxml2.txt"

build_abi() (
    local abi=$1 triplet=$2 ssl_target=$3
    local work="$cache/$abi" prefix="$cache/$abi/prefix"
    mkdir -p "$work"/{ssl,xml,oc} "$root/jniLibs/$abi"
    cd "$work/ssl"
    if [[ ! -f "$prefix/lib/libssl.a" ]]; then
        "$cache/openssl/Configure" "$ssl_target" -D__ANDROID_API__=26 \
            no-shared no-tests no-apps no-module no-engine --libdir=lib --prefix="$prefix"
        make -j"$jobs" build_libs
        make install_dev
    fi

    export CC="${triplet}26-clang" AR=llvm-ar RANLIB=llvm-ranlib STRIP=llvm-strip
    export CFLAGS='-O2 -fPIC' PKG_CONFIG_LIBDIR="$prefix/lib/pkgconfig"
    cd "$work/xml"
    if [[ ! -f "$prefix/lib/libxml2.a" ]]; then
        "$cache/libxml2/configure" --host="$triplet" --prefix="$prefix" \
            --disable-shared --enable-static --with-minimum --with-html --with-output --without-python
        make -j"$jobs"
        make install
    fi

    cd "$work/oc"
    "$cache/openconnect/configure" --host="$triplet" --with-openssl \
        --with-java="$toolchain/sysroot/usr/include" --enable-jni-standalone \
        --without-stoken --without-libproxy --without-gssapi --disable-nls \
        --disable-static --disable-vhost-net --with-vpnc-script=/system/bin/false \
        LDFLAGS="-Wl,-z,max-page-size=16384"
    make -j"$jobs" libopenconnect.la
    llvm-strip -o "$root/jniLibs/$abi/libopenconnect.so" .libs/libopenconnect.so
)

build_abi arm64-v8a aarch64-linux-android android-arm64
build_abi x86_64 x86_64-linux-android android-x86_64
