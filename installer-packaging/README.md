# Direct Desktop platform installers

Version **0.5.6** installers embed the prebuilt `vpngate-gui` desktop application and its companion `vpngate` CLI for Windows x64, Windows ARM64, Linux x64, and macOS Apple Silicon (ARM64). Each platform installer installs those binaries directly and creates or provides the normal application entry point that launches the GUI. **The installed product is VPN Gate Connect itself—not a separate installer app.** Installation does not download a client archive, fetch source, provision a Rust/MinGW toolchain, or compile the app on the target machine.

## Installed application

- **Windows x64 and ARM64:** the MSI installs `vpngate.exe`, `vpngate-gui.exe`, and the license under `%LOCALAPPDATA%\Programs\VPN Gate Connect`. The Start Menu shortcut **VPN Gate Connect** targets the windowless `vpngate-gui.exe`; uninstall or upgrade the app through Windows Installed apps. The MSI custom action and the installer's own helpers (`reg.exe`, `netsh.exe`, `rasdial.exe`, `powershell.exe`) all run with `CREATE_NO_WINDOW`, so installing, upgrading, or uninstalling never flashes a command-line window.
- **Linux x64:** `vpngate-installer-linux-x64.AppImage` is a genuine AppImage containing the current graphical installer flow. Double-click it; if the download is not marked executable, use the file manager’s Properties → Permissions to allow execution. The dialogs install or upgrade the embedded AppDir under `~/.local/opt/vpngate-connect`, create the app-menu shortcut, offer to launch the GUI, and provide managed uninstall when the AppImage is opened again. Run as the desktop user, without `sudo`. Graphical mode uses Zenity, YAD, or KDE KDialog (with `qdbus` for progress). AppImage execution requires FUSE support on some distributions (commonly `libfuse2`). CLI flags remain available for custom paths; pass the same `--install-dir PATH` when upgrading or uninstalling that install.
- **macOS Apple Silicon (ARM64):** the unsigned `.pkg` installs `VPN Gate Connect.app` in `/Applications`. The app bundle launches `vpngate-gui` and places `vpngate` beside it so the GUI can find its CLI action service. There is no postinstall helper or separate installer app. macOS Intel and Linux ARM64 assets are not published.

The Linux x64 app binaries and AppImage installer are assembled on Ubuntu 22.04; older Linux distributions are not guaranteed to run the bundled app. Linux ARM64 and 32-bit builds are not published.

## Release assets

Each target still publishes its direct installer file plus an optional standalone client archive:

| Target | Installer | Optional client archive |
| --- | --- | --- |
| Windows x64 | `vpngate-installer-windows-x64.msi` | `vpngate-client-windows-x64.tar.gz` |
| Windows ARM64 | `vpngate-installer-windows-arm64.msi` | `vpngate-client-windows-arm64.tar.gz` |
| Linux x64 | `vpngate-installer-linux-x64.AppImage` | `vpngate-client-linux-x64.tar.gz` |
| macOS Apple Silicon (ARM64) | `vpngate-installer-macos-arm64.pkg` | `vpngate-client-macos-arm64.tar.gz` |

The archives are for separate manual or tooling use; **platform installers never fetch them during installation**. Each archive contains the prebuilt CLI, GUI, icons, license, and a `package.json` manifest with the desktop version, target family, and per-file SHA-256 hashes.

The checked-in version in `assets/desktop-version.txt` is the single source for installer package versions, archive metadata, and release tags. The release tag is the bare version (`0.5.6`, without a `v` prefix). The build workflow requires the input version to match the desktop, workspace Cargo, and GUI crate versions; it does not rewrite those files.

## Build, test, and publish

`build-installers.yml` supports both manual `workflow_dispatch` and reusable `workflow_call` invocations, but only for production refs: its first job (`production-guard`) refuses any run that is not a manual dispatch on `refs/heads/main` or a bare release tag sitting on `main` history, and every build job checks out exactly the ref that guard approved. Non-production branches are validated only by `validate.yml` (formatting, tests, authoring/version/policy checks) and never build, tag, or publish packages. The workflow builds the client binaries on native runners (including Windows ARM64 and Apple Silicon), stages the binaries directly into each installer, and also creates the optional standalone client archives. Before publishing, it validates the production packages and exercises local installation and removal without relying on a release download:

- Each Windows architecture installs and removes a smoke MSI; validation checks that the MSI contains the CLI and GUI, that the Start Menu shortcut points to the GUI, and that no separate installer executable is embedded.
- Linux exercises the genuine AppImage runtime and the click-to-run dialog flow with a mocked desktop dialog backend. The smoke test checks AppImage startup, GUI install, progress/result dialogs, app shortcut and CLI, upgrade, and managed uninstall without requiring a display server.
- macOS inspects the `.pkg` payload, installs the app bundle locally, verifies its GUI entry point and CLI binary, then removes the app. The package has no network-dependent postinstall script.

These checks validate payload delivery and install/uninstall behavior, not a live VPN connection or launching the GUI on the hosted runner's display server.

The `publish-release.yml` tag trigger calls the same reusable build/test workflow. The manual workflow defaults `dry_run` to `false`; when `dry_run: true`, it builds, validates, and uploads artifacts only, without creating or changing a tag or GitHub Release. With publishing enabled, the final job runs only after every platform gate passes, then force-updates the version tag to the exact validated source commit before creating or replacing release assets. Publishing jobs for the same version are serialized. Eight release files are expected: an installer and an optional standalone client archive for each target.

## Local packaging helpers

- `package_client.py` stages compiled platform binaries and assets into an optional versioned, hash-manifested `.tar.gz` client package.
- `windows/VpngateConnect.wxs` authors the per-user MSI, its direct prebuilt payload, and a Start Menu shortcut targeting the GUI.
- `windows/generate-payload-wxs.py` creates stable WiX components for the CLI, GUI, license, and documentation; it rejects installer-app executables and symlinks.
- `windows/validate-msi.ps1` inspects the production MSI database, builds an architecture-matched smoke MSI, and verifies direct app installation, CLI execution, shortcut targeting, uninstall, and cleanup.
- `linux/create-appimage-installer.sh` builds the GUI AppDir into a genuine `.AppImage` using linuxdeploy’s AppImage output plugin; pass the AppDir, output path, and executable linuxdeploy AppImage as its three arguments. Its AppRun opens the existing per-user install, upgrade, launch, and uninstall dialogs with Zenity/YAD/KDialog; CLI flags include `--install-dir` and `--uninstall`.

The Rust installer/maintenance crate remains available in the source tree for archive-based tooling and its tests; it is not installed or packaged as the user-facing Desktop product.
