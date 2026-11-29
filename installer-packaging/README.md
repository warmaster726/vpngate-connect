# Rust installer packages

`crates/vpngate-installer` is the only active installer implementation. It provides both a GUI (no action) and a CLI (`install`, `uninstall`, `verify`) for Windows, Linux, and macOS. The platform recipes here package the installer application only. **They do not embed the compiled `vpngate` client CLI or `vpngate-gui` client executable.**

At install time, the Rust helper downloads the selected client source, validates the checkout/archive, and builds the client locally. It reuses a compatible native toolchain when available; otherwise it bootstraps an isolated temporary Rust toolchain (and a temporary MinGW toolchain on Windows when needed). Temporary build tools are removed after the build. Optional `--keep-toolchain` is an explicit CLI override.

## Outputs

The Actions workflow builds native installer packages on Windows x64, Linux x64, macOS Intel, and macOS ARM64 runners:

- **Windows x64:** WiX per-user MSI. The MSI installs the Rust installer CLI and a GUI-subsystem build, then runs the CLI to fetch/build/install the client for the current user. Its Start Menu shortcut opens the installer GUI. MSI uninstall invokes the helper to remove the per-user client before removing the helper files. No client binary is embedded in the MSI.
- **Linux x64:** self-extracting `.run` containing the Rust installer AppDir and runtime libraries. Launch with no arguments to open the GUI. `install`, `uninstall`, and `verify` CLI actions may be passed through. The GUI is per-user; system CLI changes require `sudo` and `--yes`.
- **macOS Intel and ARM64:** architecture-specific `.pkg` containing a minimal installer `.app` and a `postinstall` script. The package action downloads/builds/installs the system client; the app remains in `/Applications` for GUI maintenance. Packages are unsigned.

Artifacts are uploaded as the installer files themselves (without an outer ZIP), remain unsigned, expire after 14 days, and are not GitHub Releases. Linux/macOS workflows still need network access on the target machine. Installer packages can pass CI packaging checks without proving that every privileged host integration works on a real machine.

## Local packaging helpers

- `windows/VpngateConnect.wxs` — per-user MSI authoring and deferred client install/uninstall actions.
- `windows/generate-payload-wxs.py` — stable WiX component authoring for the staged installer-only Windows payload. It rejects client executable names and symlinks.
- `linux/create-run-installer.sh` — wraps an AppDir in a self-extracting `.run`.
- `macos/postinstall` — selects the active console user when present and invokes the system install action.

## Validation boundary

Rust formatting, installer unit tests, native builds, and package construction are checked in CI. No live privileged install, upgrade, rollback/failure, or uninstall has been performed across all operating systems. Before claiming full host-level parity, validate install/upgrade/failure/uninstall on representative Linux, Windows, and macOS machines and inspect residue such as profiles, registry values, firewall rules, packages, services, PATH, shortcuts, and caches.
