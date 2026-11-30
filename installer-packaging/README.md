# Direct Desktop platform installers

Version **0.5.4** installers embed the prebuilt `vpngate-gui` desktop application and its companion `vpngate` CLI for Windows x64, Windows ARM64, Linux x64, and macOS Apple Silicon (ARM64). Each platform installer installs those binaries directly and creates or provides the normal application entry point that launches the GUI. **The installed product is VPN Gate Connect itself—not a separate installer app.** Installation does not download a client archive, fetch source, provision a Rust/MinGW toolchain, or compile the app on the target machine.

## Installed application

- **Windows x64 and ARM64:** the MSI installs `vpngate.exe`, `vpngate-gui.exe`, and the license under `%LOCALAPPDATA%\Programs\VPN Gate Connect`. The Start Menu shortcut **VPN Gate Connect** targets `vpngate-gui.exe`; uninstall or upgrade the app through Windows Installed apps.
- **Linux x64:** make the downloaded `.run` executable in your file manager (for example, Properties → Permissions → “Allow executing file as program”), then double-click it and choose **Run** if prompted. The graphical flow installs or upgrades the embedded AppDir under `~/.local/opt/vpngate-connect`, creates the app-menu shortcut, and offers to launch the GUI. Open the installer again to upgrade/repair or uninstall. Run as the desktop user, without `sudo`. Graphical mode uses Zenity, YAD, or KDE KDialog (with `qdbus` for progress) and manages the default per-user location. CLI flags remain available for custom paths; pass the same `--install-dir PATH` when upgrading or uninstalling that install.
- **macOS Apple Silicon (ARM64):** the unsigned `.pkg` installs `VPN Gate Connect.app` in `/Applications`. The app bundle launches `vpngate-gui` and places `vpngate` beside it so the GUI can find its CLI action service. There is no postinstall helper or separate installer app. macOS Intel and Linux ARM64 assets are not published.

The Linux x64 binaries are built on Ubuntu 22.04 to keep their glibc baseline lower; older Linux distributions are not guaranteed to run them.

## Release assets

Each target still publishes its direct installer file plus an optional standalone client archive:

| Target | Installer | Optional client archive |
| --- | --- | --- |
| Windows x64 | `vpngate-installer-windows-x64.msi` | `vpngate-client-windows-x64.tar.gz` |
| Windows ARM64 | `vpngate-installer-windows-arm64.msi` | `vpngate-client-windows-arm64.tar.gz` |
| Linux x64 | `vpngate-installer-linux-x64.run` | `vpngate-client-linux-x64.tar.gz` |
| macOS Apple Silicon (ARM64) | `vpngate-installer-macos-arm64.pkg` | `vpngate-client-macos-arm64.tar.gz` |

The archives are for separate manual or tooling use; **platform installers never fetch them during installation**. Each archive contains the prebuilt CLI, GUI, icons, license, and a `package.json` manifest with the desktop version, target family, and per-file SHA-256 hashes.

The checked-in version in `assets/desktop-version.txt` is the single source for installer package versions, archive metadata, and release tags. The release tag is the bare version (`0.5.4`, without a `v` prefix). The build workflow requires the input version to match the desktop, workspace Cargo, and GUI crate versions; it does not rewrite those files.

## Build, test, and publish

`build-installers.yml` supports both manual `workflow_dispatch` and reusable `workflow_call` invocations. It builds the client binaries on native runners (including Windows ARM64 and Apple Silicon), stages the binaries directly into each installer, and also creates the optional standalone client archives. Before publishing, it validates the production packages and exercises local installation and removal without relying on a release download:

- Each Windows architecture installs and removes a smoke MSI; validation checks that the MSI contains the CLI and GUI, that the Start Menu shortcut points to the GUI, and that no separate installer executable is embedded.
- Linux exercises both the self-extracting `.run` CLI and the click-to-run dialog flow with a mocked desktop dialog backend. The smoke test checks GUI install, progress/result dialogs, app shortcut and CLI, upgrade, and managed uninstall without requiring a display server.
- macOS inspects the `.pkg` payload, installs the app bundle locally, verifies its GUI entry point and CLI binary, then removes the app. The package has no network-dependent postinstall script.

These checks validate payload delivery and install/uninstall behavior, not a live VPN connection or launching the GUI on the hosted runner's display server.

The `publish-release.yml` tag trigger calls the same reusable build/test workflow. The manual workflow defaults `dry_run` to `false`; when `dry_run: true`, it builds, validates, and uploads artifacts only, without creating or changing a tag or GitHub Release. With publishing enabled, the final job runs only after every platform gate passes, then force-updates the version tag to the exact validated source commit before creating or replacing release assets. Publishing jobs for the same version are serialized. Eight release files are expected: an installer and an optional standalone client archive for each target.

## Local packaging helpers

- `package_client.py` stages compiled platform binaries and assets into an optional versioned, hash-manifested `.tar.gz` client package.
- `windows/VpngateConnect.wxs` authors the per-user MSI, its direct prebuilt payload, and a Start Menu shortcut targeting the GUI.
- `windows/generate-payload-wxs.py` creates stable WiX components for the CLI, GUI, license, and documentation; it rejects installer-app executables and symlinks.
- `windows/validate-msi.ps1` inspects the production MSI database, builds an architecture-matched smoke MSI, and verifies direct app installation, CLI execution, shortcut targeting, uninstall, and cleanup.
- `linux/create-run-installer.sh` wraps the GUI AppDir as a self-extracting per-user `.run` installer with native Zenity/YAD/KDialog dialogs for file-manager install, upgrade, launch, and uninstall, plus `--install-dir` and `--uninstall` terminal support.

The Rust installer/maintenance crate remains available in the source tree for archive-based tooling and its tests; it is not installed or packaged as the user-facing Desktop product.
