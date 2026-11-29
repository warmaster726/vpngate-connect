# Prebuilt client archives and platform installers

`crates/vpngate-installer` provides the Rust maintenance GUI and CLI (`install`, `verify`, `uninstall`) for Windows, Linux, and macOS. It downloads the native client archive matching its embedded desktop version from the corresponding GitHub Release. **The installer never downloads client source, provisions a Rust/MinGW build toolchain, or compiles the desktop app on the target machine.** Network access is required for the versioned client-archive download.

The `--client-package <path>` override selects a local archive instead of the release URL. CI uses this to run live installation tests before a Release exists; it is also useful when an operator has already downloaded the exact archive.

## Release assets

For each supported platform, the release contains both a user-facing installer wrapper and a native client archive:

| Target | Installer | Client archive |
| --- | --- | --- |
| Windows x64 | `vpngate-installer-windows-x64.msi` | `vpngate-client-windows-x64.tar.gz` |
| Linux x64 | `vpngate-installer-linux-x64.run` | `vpngate-client-linux-x64.tar.gz` |
| macOS Intel | `vpngate-installer-macos-x64.pkg` | `vpngate-client-macos-x64.tar.gz` |
| macOS Apple Silicon | `vpngate-installer-macos-arm64.pkg` | `vpngate-client-macos-arm64.tar.gz` |

The client archives contain the prebuilt `vpngate` CLI, `vpngate-gui`, required icons, and license. `package.json` records the desktop version, target triple family, and SHA-256 for every payload file. The helper validates the manifest, archive paths, file hashes, version, and host architecture before changing the installation. Linux ARM64 and Windows ARM64 are not packaged yet. The Linux x64 binaries are built on Ubuntu 22.04 for a lower glibc baseline; older distributions are not guaranteed to run them.

Platform wrapper details:

- **Windows x64:** WiX per-user MSI installs only the Rust installer CLI/GUI and shortcut. Its deferred custom action downloads and installs the matching prebuilt client archive. Uninstall calls the helper to remove manifest-owned client files.
- **Linux x64:** self-extracting `.run` contains the installer AppDir and its GUI runtime libraries. Launch with no arguments to open the GUI; CLI actions can be forwarded to the helper.
- **macOS Intel and ARM64:** architecture-specific `.pkg` installs the maintenance application and runs its postinstall helper, which downloads and installs the matching archive. The packages are unsigned.

The desktop version in `assets/desktop-version.txt` is the single source for archive URLs and release tags; the first release tag is the bare version `0.5.3` (no `v` prefix). The tag must match the desktop version and the root/GUI Cargo versions.

## Build, test, and publish

`build-installers.yml` builds the client CLI and GUI on native runners, assembles the per-platform client archives, and constructs the installer wrappers. It then exercises a real install, manifest verification, and uninstall using the locally staged archive:

- Windows installs and removes a smoke MSI that passes the local archive to the deferred action.
- Linux installs the archive through the generated `.run`, runs `verify`, and removes it.
- macOS installs the generated `.pkg` with a CI-only local-archive/prefix override, verifies and removes the installed files, then cleans up the maintenance app.

The tests use user-scoped or isolated prefixes and skip optional OpenVPN provisioning; they validate package delivery and installer transactions, not a live VPN connection, system-wide firewall/service integration, or the GUI's display-server startup.

The `publish-release.yml` tag trigger calls the same reusable build/test workflow. Only after all platform build and live install/verify/uninstall jobs pass does its final job create a GitHub Release and attach the eight tested files. A release tag is rejected unless it exactly matches `assets/desktop-version.txt`. Thus a tag alone is not a published release; the Release appears only after the validation matrix succeeds.

## Local packaging helpers

- `package_client.py` stages compiled platform binaries and assets into a versioned, hash-manifested `.tar.gz` client package.
- `windows/VpngateConnect.wxs` authors the per-user MSI and its deferred client install/uninstall actions.
- `windows/generate-payload-wxs.py` creates stable WiX components for the installer helper payload; it rejects compiled client executable names and symlinks.
- `windows/validate-msi.ps1` inspects the production MSI database, builds a smoke MSI with the local prebuilt archive, and verifies install, client files, manifest verification, uninstall, and cleanup.
- `linux/create-run-installer.sh` wraps the helper AppDir as a single self-extracting `.run`.
- `macos/postinstall` validates the helper architecture and installs the versioned package; CI environment overrides enable isolated live tests before release publication.
