# VPN Gate Connect — Project Rules

## Workspace Architecture
This repository contains **three separate Cargo projects**:
1. **Root workspace** (`Cargo.toml`): `vpngate-core`, `vpngate-cli`, `vpngate-installer`, `vpngate-installer-msi-ca` (Rust edition `2024`).
2. **Desktop GUI** (`crates/vpngate-gui/Cargo.toml`): `eframe`/`egui` native app (`unsafe_code = "forbid"`, edition `2024`, separate `Cargo.lock`).
3. **Cloudflare Worker** (`web/Cargo.toml`): Isolated `workers-rs` (`wasm32-unknown-unknown`) web profile portal (edition `2021`, separate `Cargo.lock`).

## Coding & Safety Constraints
- **Pure-Rust networking & crypto**: Do not introduce OpenSSL build dependencies. Keep `rustls` and pure-Rust IKEv1/crypto crates.
- **No `unsafe` in GUI**: `crates/vpngate-gui` forbids `unsafe` code (`unsafe_code = "forbid"`).
- **No console window pop-ups on Windows**: Any subprocess spawned by `vpngate-gui` or headless `vpngate` helpers on Windows must use console-suppression flags (`CREATE_NO_WINDOW`) so no terminal window flashes.
- **Clippy & Formatting**: Workspace lints set `clippy::all = "warn"`. Always format both Rust workspaces (`cargo fmt --manifest-path Cargo.toml --all` and `cargo fmt --manifest-path crates/vpngate-gui/Cargo.toml --all`) before committing.

## Version & Release Policy
- **Version sync**: `assets/desktop-version.txt`, `Cargo.toml` (`[workspace.package].version`), `crates/vpngate-gui/Cargo.toml` (`[package].version`), and `crates/vpngate-core/src/update.rs` (`PRODUCT_VERSION`) must all match an exact `X.Y.Z` value.
- **Production-only installers**: Installer/package builds in `.github/workflows/build-installers.yml` are guarded to `refs/heads/main` and release tags on `main` history. Do not weaken `production-guard`.
- **WiX MSI policy**: `installer-packaging/windows/VpngateConnect.wxs` must package the prebuilt `VPN Gate Connect` Desktop app directly without download `CustomAction` elements.

## Validation Commands
Run the local equivalent of `.github/workflows/validate.yml` before pushing:
- `cargo fmt --manifest-path Cargo.toml --all -- --check`
- `cargo fmt --manifest-path crates/vpngate-gui/Cargo.toml --all -- --check`
- `cargo test --locked -p vpngate-installer -p vpngate-core -p vpngate-cli`
- `python -m unittest discover -s installer-packaging -p "test_package_client.py"`
- `python -m unittest discover -s installer-packaging/windows -p "test_*.py"`
