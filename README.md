# Better POSTECH VPN

An unofficial, open-source client for POSTECH's VPN. It connects to the
university's own official server (`vpn.postech.ac.kr`, F5 BIG-IP APM) and sends
only the traffic you choose through it — campus addresses over the VPN,
everything else direct (**split tunneling**).

> Not affiliated with or endorsed by POSTECH. No new server, proxy, or relay:
> credentials and traffic go straight to the university's own infrastructure.

- **Split tunneling** by default (`141.223.0.0/16`, `*.postech.ac.kr`) with custom
  domain/CIDR rules; optional full tunnel.
- **Desktop app** (Windows/macOS/Linux, Tauri 2 + React) and **CLI** (`pvpn`).
- **Android app** (Android 8+, ARM64 and x86-64) with campus IPv4 or full IPv4 routing.
  See the [Android build and install guide](apps/android/README.md).
- Sign in with your POSTECH ID and password. No telemetry, no external backend.

## Install

Grab the desktop installers from
[**Releases**](https://github.com/franknoh/better-postech-vpn/releases/latest),
or build from source. The Windows installer bundles OpenConnect; the Linux
packages pull it in as a dependency; on macOS run `brew install openconnect`.

- Debian/Ubuntu: `sudo apt install ./Better.POSTECH.VPN_*_amd64.deb`
- Fedora: `sudo dnf install ./Better.POSTECH.VPN-*.x86_64.rpm`
- Arch: `sudo pacman -U better-postech-vpn-*-x86_64.pkg.tar.zst`

## Build

Needs [Volta](https://volta.sh) (or Node ≥ 22 + pnpm) and Rust
(`rust-toolchain.toml`); on Linux also the WebKitGTK deps and `openconnect`.

```sh
pnpm install
pnpm build:desktop    # installers → apps/desktop/src-tauri/target/release/bundle
cargo build -p pvpn-cli --release
pnpm build:website    # static site → apps/website/out
```

## Test

```sh
cargo test --workspace
pnpm --filter @bpvpn/desktop test
pnpm --filter @bpvpn/desktop test:e2e
sudo scripts/e2e/linux-netns.sh target/debug/pvpn
```

Real HEMOS auth is verified manually — see [`docs/`](docs/).

## Layout

`crates/` — core/auth/daemon/client/CLI (Rust) · `apps/desktop` — Tauri app ·
`apps/website` — static site · `packages/ui` — shared design system.

## License

[Apache-2.0](LICENSE). Third-party notices in
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md); fonts under OFL-1.1;
the desktop app runs OpenConnect (LGPL-2.1) as a separate process. The Android
app loads its JNI library and includes the native dependency licenses in the APK.
