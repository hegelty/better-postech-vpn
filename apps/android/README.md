# Better POSTECH VPN for Android

The app supports Android 8.0 (API 26) and later on ARM64 phones and x86-64 emulators. Open the app, choose a routing mode, and tap **학교 계정으로 연결**. After granting the Android VPN permission, sign in and complete the MFA steps shown by the university. Notification permission is optional. Use **연결 해제** in the app or notification to disconnect.

| Mode | IPv4 | IPv6 |
| --- | --- | --- |
| Campus (default) | Routes 141.223.0.0/16 and the assigned IPv4 DNS servers through the VPN. Other addresses use the underlying network. | Uses the underlying network. |
| All IPv4 | Routes 0.0.0.0/0 through the VPN. | Blocked during the connection. |

Android uses the IPv4 DNS servers assigned by the VPN for system DNS queries when supplied. Apps using their own encrypted DNS can behave differently. Desktop wildcard-domain rules, custom CIDRs and scoped DNS are currently desktop-only features.

## Build and install

On x86-64 Linux, install JDK 17, the Android SDK command-line tools, GNU Make, Perl, pkg-config, curl, tar and xz. Set `ANDROID_HOME` to the SDK directory and `JAVA_HOME` to the JDK. From the repository root run

```sh
cd apps/android
sdkmanager "platform-tools" "platforms;android-35" "build-tools;35.0.0" "ndk;27.2.12479018"
./build-native.sh
./gradlew testDebugUnitTest lintDebug assembleDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

The native build verifies and compiles pinned source releases of OpenConnect, OpenSSL and libxml2. The first build needs network access. The Gradle wrapper and native dependencies are cached for subsequent builds. `JOBS=4 ./build-native.sh` limits parallel compilation.

## Connection lifecycle

The Android WebView renders the official HTTPS portal and its MFA forms. After the portal reaches a webtop page with an F5 session cookie, the app hands the cookie to its service in process memory and clears the WebView cookies. The service uses OpenConnect's F5 transport and the Android trust store. After PPP negotiates the tunnel address, the service establishes an Android VPN interface and passes its file descriptor to OpenConnect. The service protects transport sockets from being routed back into the tunnel. Ending the session closes the interface. A fresh login is required after process death.

The APK contains the native dependency licenses under `assets/licenses/`. Source versions, download locations and SHA-256 digests are in [build-native.sh](build-native.sh).

## Verify on a device

1. On a network outside campus, select campus routing and sign in. Confirm the campus resource you need is reachable and a public IPv4 address check still reports the underlying network.
2. Disconnect, select all IPv4 traffic, and reconnect. Confirm the public IPv4 address now reflects the VPN.
3. Disconnect from the notification or Android VPN settings. Confirm the VPN icon disappears and the original route is restored.
