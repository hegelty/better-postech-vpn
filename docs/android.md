# Android

The Android client supports Android 8.0 (API 26) and later on arm64-v8a and x86_64. The app uses the university's F5 gateway and the same routing policy as the desktop client. The Android workflow produces a debug-signed APK for testing.

## Connect

1. Install the APK and tap **Sign in and connect**. Accept Android's VPN permission dialog.
2. Sign in on the university page inside the app and complete any challenge the gateway presents. The foreground notification and app show the connection state after tunnel setup.
3. Leave the campus IP and domain switches enabled to send `141.223.0.0/16` and destinations learned for `*.postech.ac.kr` over the VPN. Enter additional domains, wildcard domains or IP prefixes separated by whitespace. Tap **Apply routing settings** to change rules while connected. Full mode sends internet traffic through the tunnel and retains the shared planner's local-network and gateway exceptions.
4. Disconnect in the app or from the VPN notification.

The app saves routing preferences. Android WebView renders the official HTTPS login flow with its regular Android identity. The app clears the WebView cookie jar before and after login and passes the resulting F5 cookie to the service in process memory. A new process or expired session requires a fresh sign-in. The app has no password vault.

## Routing

The foreground service uses OpenConnect's F5 protocol, verifies the gateway certificate using Android trust anchors, and protects the transport sockets. After PPP negotiation, the native engine supplies the tunnel addresses, DNS, MTU and server exclusions. Android installs the prefixes computed by `pvpn-core::plan`. In full mode Android blocks the IP family for which the gateway provides no usable address.

A Unix datagram socket stays attached to OpenConnect while the Rust bridge swaps the Android TUN descriptor. Only packets addressed to the virtual DNS server enter the smoltcp stack. DNS queries support UDP and TCP. Matching inclusion rules use the VPN DNS, and other split-mode queries use the selected underlying network's DNS. The resolver follows CNAME chains and waits for the learned routes before replying. Cached claims retain their expiry across rule changes. The bridge refreshes routes on TTL expiry and link changes.

Domain learning requires the app to see the DNS query. Encrypted DNS in another app, strict Android Private DNS, and cached answers obtained before connection can prevent learning. CIDR rules still apply. Manual sign-in is required after process death. Always-on startup, Quick Settings tiles, and per-app rules are outside this implementation.

## Build on Linux x86_64

Install JDK 17, Gradle 8.11.1, stable Rust, Python 3, Git, GNU Make, Autoconf, Automake, libtool, gettext, pkg-config, curl, patch and the Android SDK command-line tools. Set `ANDROID_HOME` to the SDK directory. From the repository root run the following commands.

```sh
sdkmanager 'ndk;27.2.12479018' 'platforms;android-35' 'build-tools;35.0.0' 'platform-tools'
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/27.2.12479018"
rustup target add aarch64-linux-android x86_64-linux-android
for abi in arm64-v8a x86_64; do
  apps/android/scripts/build-openconnect.sh "$abi"
  apps/android/scripts/build-routes.sh "$abi"
done
gradle -p apps/android assembleDebug lintDebug
adb install -r apps/android/build/outputs/apk/debug/BetterPostechVpn-debug.apk
```

Both native scripts accept a single ABI for faster local builds. Generated sources, native libraries and APKs are under `apps/android/build/`. Gradle clean removes these inputs. Rerun both scripts after a clean. Debug builds use the build machine's Android debug signing key.

## Verification

```sh
cargo test --locked -p pvpn-android -p pvpn-core -p pvpn-auth -p pvpn-daemon -- --test-threads=1
gradle -p apps/android connectedDebugAndroidTest
```

Device tests check the packaged F5 library and move packets across interface replacement with the same OpenConnect-side socket. The kernel routing test additionally requires VPN consent and an idle VPN slot. The Android CI workflow grants consent on its disposable emulator. Host tests cover DNS learning and route acknowledgement, common policy fixtures and authentication fixtures.

Live acceptance requires a POSTECH account and an authorized device. Sign in with MFA, open an internal resource, compare split and full routing, change a rule on the active session, switch between Wi-Fi and cellular, then revoke the VPN permission and verify that the tunnel disappears. A local packet test cannot certify the live gateway, mobile-network handoff or Doze behavior.

## Third-party code

The build pins OpenConnect v9.21 at commit `8b702bf2dbaf11302ed98629214b1df5d50a12aa` and builds its Java binding and JNI library together. Its Android build pins libxml2, GMP, Nettle, GnuTLS, stoken and LZ4 by archive hash. APK assets include license notices for these components and the resolved Rust dependencies. The CI artifact includes the native source archives. The scripts support rebuilding the libraries, repackaging the APK and signing it locally. [OpenConnect source](https://gitlab.com/openconnect/openconnect/-/tree/v9.21)
