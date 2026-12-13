---
name: rust-ci-check
description: >-
  Run the full local validation suite matching .github/workflows/validate.yml,
  including rustfmt checks across both workspaces, Rust unit tests, Python
  installer tests, version metadata consistency, and WiX XML policy checks.
  Use before committing, opening a PR, or after modifying Rust or installer files.
---

# Rust & Installer CI Validation

Run these checks from the repository root (`c:\Users\warma\vpngate-connect`) in PowerShell:

## 1. Formatting Checks (Both Cargo Workspaces)
```powershell
cargo fmt --manifest-path Cargo.toml --all -- --check
cargo fmt --manifest-path crates/vpngate-gui/Cargo.toml --all -- --check
```

## 2. Clippy & Unit Tests
```powershell
cargo clippy --locked --all-targets -p vpngate-core -p vpngate-cli -p vpngate-installer
cargo clippy --manifest-path crates/vpngate-gui/Cargo.toml --locked --all-targets
cargo test --locked -p vpngate-installer -p vpngate-core -p vpngate-cli
```

## 3. Python Installer Authoring Tests
```powershell
python -m py_compile installer-packaging/package_client.py installer-packaging/test_package_client.py installer-packaging/windows/generate-payload-wxs.py installer-packaging/windows/test_generate_payload_wxs.py
python -m unittest discover -s installer-packaging -p "test_package_client.py"
python -m unittest discover -s installer-packaging/windows -p "test_*.py"
```

## 4. Version Consistency Check
Verify `assets/desktop-version.txt`, `Cargo.toml`, `crates/vpngate-gui/Cargo.toml`, and `crates/vpngate-core/src/update.rs` (`PRODUCT_VERSION`) all match the same `X.Y.Z` semver string.
