# Direct Desktop platform installers

Version **0.6.0** packages embed the prebuilt `vpngate-gui` desktop application and its companion `vpngate` CLI for Windows x64, Windows ARM64, Linux x64, and macOS Apple Silicon (ARM64). Each installer installs those binaries directly and creates or provides the normal application entry point that launches the GUI. **The installed product is VPN Gate Connect itself—not a separate installer app.** Installation does not download a client archive, fetch source, provision a Rust/MinGW toolchain, or compile the app on the target machine.

## Installed application

- **Windows x64 and ARM64:** the MSI installs `vpngate.exe`, `vpngate-gui.exe`, and the license under `%LOCALAPPDATA%\Programs\VPN Gate Connect`. The Start Menu shortcut **VPN Gate Connect** targets the windowless `vpngate-gui.exe`; uninstall or upgrade the app through Windows Installed apps. The MSI custom action and the installer's own helpers (`reg.exe`, `netsh.exe`, `rasdial.exe`, `powershell.exe`) all run with `CREATE_NO_WINDOW`, so installing, upgrading, or uninstalling never flashes a command-line window.
- **Linux x64 AppImage:** `vpngate-installer-linux-x64.AppImage` is a genuine AppImage containing the current graphical installer flow. Double-click it; if the download is not marked executable, use the file manager’s Properties → Permissions to allow execution. The dialogs install or upgrade the embedded AppDir under `~/.local/opt/vpngate-connect`, create the app-menu shortcut, offer to launch the GUI, and provide managed uninstall when the AppImage is opened again. Run as the desktop user, without `sudo`. Graphical mode uses Zenity, YAD, or KDE KDialog (with `qdbus` for progress). AppImage execution requires FUSE support on some distributions (commonly `libfuse2`). CLI flags remain available for custom paths; pass the same `--install-dir PATH` when upgrading or uninstalling that install.
- **Debian and Ubuntu x64:** `vpngate-connect_<version>_amd64.deb` stages `vpngate` and `vpngate-gui` in `/usr/bin`, the desktop entry and icons under `/usr/share`, and the license under `/usr/share/doc/vpngate-connect`. Install and remove it with the distribution’s normal `apt` or `dpkg` tools. The package declares the GUI runtime libraries needed by the Ubuntu 22.04 build.
- **macOS Apple Silicon (ARM64):** `vpngate-installer-macos-arm64.pkg` installs `VPN Gate Connect.app` under `/Applications` and `vpngate` at `/usr/local/bin/vpngate`. The app bundle contains both native executables and an application icon. CI ad-hoc signs the bundle; it is not Developer ID signed or notarized. Installation requires administrator approval. To uninstall, remove `/Applications/VPN Gate Connect.app` and `/usr/local/bin/vpngate` with administrator privileges. macOS Intel packages are not published. Automated OpenVPN requires an OpenVPN 2.6+ executable on `PATH` or in a standard Homebrew location; the package does not bundle OpenVPN.

The Linux x64 app binaries and AppImage installer are assembled on Ubuntu 22.04; older Linux distributions are not guaranteed to run the bundled app. The Debian package uses the same Ubuntu 22.04 baseline. Linux ARM64, 32-bit, and macOS Intel release packages are not published.

## Release assets

Each platform publishes its direct installer package. Optional standalone client archives remain available for manual or tooling use:

| Target | Installer | Optional client archive |
| --- | --- | --- |
| Windows x64 | `vpngate-installer-windows-x64.msi` | `vpngate-client-windows-x64.tar.gz` |
| Windows ARM64 | `vpngate-installer-windows-arm64.msi` | `vpngate-client-windows-arm64.tar.gz` |
| Linux x64 | `vpngate-installer-linux-x64.AppImage` | `vpngate-client-linux-x64.tar.gz` |
| Debian/Ubuntu x64 | `vpngate-connect_<version>_amd64.deb` | Uses `vpngate-client-linux-x64.tar.gz` |
| macOS Apple Silicon | `vpngate-installer-macos-arm64.pkg` | `vpngate-client-macos-arm64.tar.gz` |

The archives contain the prebuilt CLI, GUI, icons, license, and a `package.json` manifest with the desktop version, target family, and per-file SHA-256 hashes. **Platform installers never fetch these archives during installation.** The archive resolver and `package-client` command recognize `macos-arm64`; macOS Intel remains unsupported.

The checked-in version in `assets/desktop-version.txt` is the single source for installer package versions, archive metadata, and release tags. The release tag is the bare version (`0.6.0`, without a `v` prefix). The build workflow requires the input version to match the desktop, workspace Cargo, GUI, and core crate versions; it does not rewrite those files. The independently deployed web Worker retains its own `0.4.4` Cargo/`APP_VERSION` metadata and is validated separately.

## Build, test, and publish

`build-installers.yml` supports tag pushes and manual `workflow_dispatch` invocations, but only for production refs: its first job (`production-guard`) refuses any run that is not a manual dispatch on `refs/heads/main` or a bare release tag sitting on `main` history, and every build job checks out exactly the commit approved by the guard. Non-production branches are validated only by `validate.yml` (formatting, tests, authoring/version/policy checks) and never build, tag, or publish packages. The workflow builds the client binaries on native runners, including Windows ARM64 and macOS ARM64, stages the binaries directly into each installer, and creates the optional standalone client archives.

Before publishing, it validates the production packages and exercises local package contents and removal where the runner supports it:

- Each Windows architecture installs and removes a smoke MSI; validation checks that the MSI contains the CLI and GUI, that the Start Menu shortcut points to the GUI, and that no separate installer executable is embedded.
- Linux exercises the genuine AppImage runtime and the click-to-run dialog flow with a mocked desktop dialog backend. The smoke test checks AppImage startup, GUI install, progress/result dialogs, app shortcut and CLI, upgrade, and managed uninstall without requiring a display server.
- The Debian job builds a `.deb`, inspects its control and payload metadata, extracts it into an isolated directory, and runs the extracted CLI version check.
- The macOS job creates and ad-hoc signs an app bundle, builds a component `.pkg`, expands the package into an isolated directory, checks the app/CLI payload, and runs the expanded CLI version check.

These checks validate payload delivery and package structure, not a live VPN connection or launching the GUI on a hosted runner’s display server. Native macOS installation and tunnel behavior still require a macOS host for final acceptance testing.

The tag-triggered run uses the same workflow as manual dispatch. The manual workflow defaults `dry_run` to `false`; when `dry_run: true`, it builds, validates, and uploads artifacts only, without creating or changing a tag or GitHub Release. With publishing enabled, the final job runs only after every platform gate passes, then force-updates the version tag to the exact validated source commit before creating or replacing release assets. Publishing jobs for the same version are serialized. **Nine release files are expected:** four Windows assets, two Linux AppImage/archive assets, one Debian package, and two macOS package/archive assets.

## Local packaging helpers

- `vpngate-installer package-client` stages compiled platform binaries and assets into an optional versioned, hash-manifested `.tar.gz` client package, including `macos-arm64`.
- `windows/VpngateConnect.wxs` authors the per-user MSI, its direct prebuilt payload, and a Start Menu shortcut targeting the GUI.
- `vpngate-installer generate-wix-payload` creates stable WiX components for the CLI, GUI, license, and documentation; it rejects installer-app executables and symlinks.
- `vpngate-installer validate-msi` builds an architecture-matched smoke MSI and verifies direct app installation, CLI execution, shortcut creation, uninstall, and cleanup on Windows.
- `vpngate-installer package-app-image` builds the GUI AppDir into a genuine `.AppImage` using linuxdeploy’s AppImage output plugin.
- The Debian `.deb` and macOS `.pkg` recipes are authored directly in `build-installers.yml` using `dpkg-deb`, `pkgbuild`, `pkgutil`, and Apple’s bundle/signing tools; no additional script language or downloaded installer helper is required.

The Rust installer/maintenance crate remains available in the source tree for archive-based tooling and its tests; it is not installed or packaged as the user-facing Desktop product. Its source-only `install`, `uninstall`, and `verify` host-integration commands remain Windows/Linux-only; on macOS, use the native `.pkg` for installation and remove the app/CLI with administrator privileges for removal. The `package-client` helper is available on macOS Apple Silicon for building the standalone archive.
