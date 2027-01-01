# VPN Gate Connect

Censorship-resilient **SoftEther VPN Gate** desktop client engineered around a **100% pure-Rust networking & cryptography core** (`rustls`, pure-Rust `AES-256/128/3DES` + `MODP-1024` IKEv1, zero OpenSSL build dependency) for **64-bit Linux, Windows 11, and macOS Apple Silicon**.

**Architecture:** desktop is **64-bit native** — `x86_64` and ARM64 (Windows-on-ARM, aarch64 Linux, and Apple Silicon). Release packages cover Linux x64, Windows x64/ARM64, and macOS ARM64; 32-bit hosts, macOS Intel packages, and Windows-on-ARM x64 emulation are not supported. The web client remains available for mobile profile setup.

---

## Key Capabilities

- **Automatic Multi-Protocol Failover (`Auto: L2TP/IPsec -> OpenVPN UDP -> OpenVPN TCP`)**
  - **1-RTT Cryptographic Pre-Flight Verification**: Verifies SoftEther `IKEv1` Aggressive Mode `HASH_R` (`PSK == "vpn"`, zero `IKEv2`) in a single UDP round-trip before dialing, pruning dead or custom-PSK volunteer nodes automatically.
  - **Built-In Pure-Rust Linux IKEv1/XFRM Engine**: Negotiates IKEv1 Phase 1 + Quick Mode NAT-T (`UDP 4500` `ESPinUDP`) and programs Linux kernel `XFRM` Security Associations directly—no `strongswan` or `libreswan` daemon conflicts.
  - **Native Windows 11 Support**: Automates Windows 11 `RASMAN`/`IKEEXT` L2TP (`AssumeUDPEncapsulationContextOnSendRule = 2`) + headless Zero-Prompt OpenVPN Community (`OpenVPN.OpenVPN`), alongside the built-in Linux IKEv1/XFRM engine and patched OpenVPN profiles.
  - **macOS Apple Silicon Support**: Uses the native OpenVPN backend for automated connections and generates owner-only Apple `.mobileconfig` profiles for L2TP/IPsec setup. macOS does not use Linux `xl2tpd`, kernel XFRM, or NetworkManager backends; L2TP profiles are installed through macOS’s configuration UI.
- **Multi-Layer Censorship & Firewall Resilience**
  - **Official VPN Gate Daily Mirror Sites (`sites.aspx`)**: Automatically harvests, caches (`mirrors_cache.json`), probes, and fails over to Official VPN Gate Mirror Portals (`http://<mirror>:<port>/en/` & `/api/iphone/`), including ASP.NET `C_L2TP=on` / `C_OpenVPN=on` protocol tables.
  - **HTTPS Mirror & Archive Recovery**: Enriches the relay pool from 5+ HTTPS GitHub/CDN CSV mirrors plus Internet Archive CDX & `funcra` history pools (admitting archive L2TP candidates *only* if live cryptographic `PSK == "vpn"` verification succeeds right now) and backfills 100% inline `.ovpn` certificates. Every mirror feed is fetched concurrently, so one unreachable or slow source can no longer eat the whole recovery budget.
  - **Local Failures Never Hide the Relay Pool**: A relay is penalised only when the relay itself failed. A bare TCP SYN probe is advisory until something in the same run proves that volunteer TCP ports are reachable from this network, a missing or unspawnable `openvpn` binary and an unwritable cache directory are reported as host problems instead of 30-minute relay penalties, and a pool that is *entirely* on cooldown is cleared once and dialed again. `vpngate connect -r` also clears penalties, matching the documented meaning of `--refresh`.
  - **IP-Pinned Cloudflare DoH (`1.1.1.1:443`) & Leak Protection**: Bypasses ISP DNS poisoning, uses tunnel DNS from the connection plus Cloudflare (`1.1.1.1`, `1.0.0.1`) and Google (`8.8.8.8`, `8.8.4.4`) including their IPv6 counterparts, and restores host routes, `/etc/resolv.conf` / `systemd-resolved`, and IPv6 state cleanly on teardown.
  - **Ephemeral L2TP/OpenVPN Profiles**: A device that is not connected keeps no VPN Gate profile. Each attempt writes exactly one owner-only (`0600`) OpenVPN profile, and disconnecting deletes it together with the OpenVPN log and the L2TP connection object — the NetworkManager VPN connection on Linux, or the RAS/VPN entry plus cached credentials on Windows. Cancelled connects, failed attempts, watchdog failovers, and stale sessions from a crashed run all roll the same way, and a file the OS still holds open is reported as residue instead of being silently kept.
- **Native GUI with typed native operations and retained CLI compatibility**
  - `vpngate-gui` is the desktop application for Linux, Windows 11, and macOS Apple Silicon. It provides practical Connect, Relays, More actions, and System pages, light/dark themes, searchable multi-region selection, and in-layout operation progress bars.
  - Normal GUI actions construct typed operations and execute them in the app or through its private elevated worker mode; they no longer build or invoke legacy `vpngate` CLI argument lists. The `vpngate` executable remains available for scripted use and backward compatibility, and does not launch an interactive terminal dashboard.
  - The GUI uses a per-user OS-backed singleton lock; a second GUI launch receives a clear notice. GUI cancellation keeps the tunnel rollback behavior, including removal of the L2TP/OpenVPN profile; the old shared-control/observer integration is removed.

---

## Repository Branches

| Branch | Status | Description |
| :--- | :--- | :--- |
| **`main`** | **Active (Default)** | Current desktop source; release tags and platform installers match `assets/desktop-version.txt`. |
| **`develop`** | **Integration** | Integration branch for changes that have not yet been merged to `main`. |

### CI and release permissions

Installer/package builds are a **production-only** action; every other branch is validation-only.

- **`validate.yml`** runs on every branch and pull request. It checks formatting, runs Rust tests, validates installer authoring and builds the web Worker. It uploads the Worker build for the same run's gated production deployment; it never builds desktop installers or creates tags/releases. On a push to `main` with web changes, deployment uses that validated build instead of compiling it again. Local Wrangler deployments still build normally.
- **`build-installers.yml`** starts with a `production-guard` job that refuses to continue unless the run is either (a) a manual dispatch on `refs/heads/main`, or (b) a bare release tag (`X.Y.Z`) whose tag-triggered commit is on `main` history. Every later job checks out the run's source and verifies its full commit SHA against the immutable commit approved by the guard; publishing additionally requires the guard to pass. The manual `source_ref` cannot bypass the guard. Platform tests use the release profile so Cargo can reuse compatible compilation work when building the packages; test harnesses and deployable binaries are still distinct. The exact smoke-tested installer packages are uploaded and published without rebuilding.

### Manually promote the desktop version

For a release, choose the next bare `X.Y.Z` version (no `v` prefix or prerelease suffix) and update the same value in all four version sources checked by CI:

1. `assets/desktop-version.txt`
2. `Cargo.toml` → `[workspace.package].version`
3. `crates/vpngate-gui/Cargo.toml` → `[package].version` (the GUI is a separate Cargo workspace)
4. `crates/vpngate-core/src/update.rs` → `PRODUCT_VERSION`

Use the appropriate SemVer increment (patch for compatible fixes, minor for compatible features, major for breaking changes). The CLI, core, and installer inherit their Cargo version from the root workspace manifest; do not edit their package manifests individually. Keep the version bare and identical in all four places: CI rejects mismatches and version suffixes.

Refresh both lockfiles after changing the manifests, then validate the updated version and build/test the workspaces:

```sh
cargo check --workspace
cargo check --manifest-path crates/vpngate-gui/Cargo.toml
cargo fmt --manifest-path Cargo.toml --all -- --check
cargo fmt --manifest-path crates/vpngate-gui/Cargo.toml --all -- --check
cargo test --workspace --locked
cargo test --manifest-path crates/vpngate-gui/Cargo.toml --locked
```

Commit the version bump, merge it into `main`, and only then create and push a matching bare version tag. For example, replace `X.Y.Z` below with the promoted version:

```sh
git tag X.Y.Z
git push origin X.Y.Z
```

The release workflow verifies that the tag matches the checked-in version and points to `main` history before packaging or publishing. Do not tag a feature branch.

---

## Quick Installation

### Download a platform installer

Each completed release publishes **versioned GitHub Release assets** on the [latest release page](https://github.com/warmaster726/vpngate-connect/releases/latest). Release tags exactly match `assets/desktop-version.txt` (currently `0.6.0`, without a `v` prefix). Release assets do not expire after 14 days and each installer is published as a direct file rather than an extra ZIP wrapper. The macOS app bundle is ad-hoc signed by CI, but packages are not Developer ID signed or notarized.

Available installers:

- **Linux x64:** `vpngate-installer-linux-x64.AppImage` is a genuine AppImage that opens the graphical installer flow. It installs or upgrades the GUI and CLI for your user, creates an app-menu shortcut, and supports managed upgrade/uninstall when opened again. Graphical dialogs require Zenity, YAD, or KDE KDialog (with `qdbus` for progress); AppImage FUSE support may also be required. For a custom location, use `./vpngate-installer-linux-x64.AppImage --install-dir PATH` and pass the same path for upgrades or `--uninstall`. **Debian/Ubuntu x64:** `vpngate-connect_<version>_amd64.deb` provides a system package with the same GUI, CLI, desktop entry, and icons; install it with the distribution’s normal `apt`/`dpkg` workflow.
- **Windows x64:** `vpngate-installer-windows-x64.msi`; **Windows ARM64:** `vpngate-installer-windows-arm64.msi` — download and run the MSI matching the PC architecture. The per-user Start Menu shortcut **VPN Gate Connect** launches the installed desktop GUI. Uninstall or upgrade it through **Settings → Apps → Installed apps**.
- **macOS Apple Silicon (ARM64):** `vpngate-installer-macos-arm64.pkg` installs `VPN Gate Connect.app` under `/Applications` and the companion CLI at `/usr/local/bin/vpngate`. Open the app from Finder or Launchpad. Installation requires administrator approval; remove the app and CLI with administrator privileges to uninstall. macOS Intel packages are not published. Automated OpenVPN connections require OpenVPN 2.6 or newer on `PATH` or in a standard Homebrew location (for example, `brew install openvpn`); OpenVPN is not bundled in the `.pkg`.

The platform packages embed the prebuilt `vpngate-gui` desktop app and companion `vpngate` CLI and install them directly. **No separate installer app is left installed, and installation does not download a client archive or require network access.** A matching `vpngate-client-<platform>.tar.gz` remains available as an optional standalone release asset; it is not used by the platform installers. Release targets are Linux x64 (AppImage and Debian/Ubuntu `.deb`), Windows x64/ARM64, and macOS ARM64. Linux ARM64 assets are not published. The Linux x64 binaries and native ELF launcher are built on Ubuntu 22.04; the launcher requires glibc 2.34 or newer, and the bundled app may have additional runtime requirements. Older Linux distributions are not guaranteed to run them.

The web profile portal remains independently deployed at `0.4.4`; its Cargo package and `APP_VERSION` metadata are validated separately from the desktop `0.6.0` release metadata.

---

### Building Manually From Source (Rust / Cargo)

These are optional developer instructions, not part of the end-user installer flow. Platform installers include prebuilt GUI and CLI binaries and do not require a local Rust toolchain. The CLI action service uses pure-Rust TLS (`rustls`) and IKEv1 cryptography; it needs no OpenSSL headers. The native GUI is a separate eframe/egui Cargo workspace with its own lockfile. On Linux, building the GUI requires native X11/Wayland and fontconfig development libraries. A standard Rust toolchain and C linker are required for source builds.

```bash
# Option A — Install directly from Git with Cargo (64-bit host with Rust installed):
cargo install --git https://github.com/warmaster726/vpngate-connect.git --locked vpngate-cli --target x86_64-unknown-linux-gnu
# Linux ARM64:   --target aarch64-unknown-linux-gnu
# Windows x64:   --target x86_64-pc-windows-msvc   (or x86_64-pc-windows-gnu)
# Windows ARM64: --target aarch64-pc-windows-msvc
# macOS Apple Silicon: --target aarch64-apple-darwin

# Option B — Clone & compile a standalone 64-bit release binary:
git clone https://github.com/warmaster726/vpngate-connect.git
cd vpngate-connect
cargo build --release --locked -p vpngate-cli --target x86_64-unknown-linux-gnu
# Linux x64:     ./target/x86_64-unknown-linux-gnu/release/vpngate
# Linux ARM64:   ./target/aarch64-unknown-linux-gnu/release/vpngate
# Windows x64:   .\target\x86_64-pc-windows-msvc\release\vpngate.exe
# Windows ARM64: .\target\aarch64-pc-windows-msvc\release\vpngate.exe
```

---

## Native GUI and CLI compatibility

The desktop app installs the prebuilt native GUI and CLI directly from each platform package. The installed application shortcut launches `vpngate-gui`; the companion `vpngate` executable remains available for scripted use and backward compatibility. Installers do not download a client archive, fetch source, or compile the app on the target machine.

- **VPN Gate Connect GUI** — run `vpngate-gui` for the eframe/egui interface on Linux, Windows 11, or macOS Apple Silicon. It supports light/dark themes, connect, relay browsing, tools, status, diagnostics, watchdog, disconnect, Apple profile creation, and desktop update actions.
- **Typed native operations** — ordinary discovery, listing, status, and diagnostics execute in the GUI process. Privileged operations use a private request-file worker mode of the same executable, with OS elevation; the GUI does not construct legacy `vpngate` CLI argument lists. The CLI retains its command/subcommand interface for scripted use and does not open a terminal dashboard by default.
- **No command-line pop-ups** — the desktop GUI is a window-only application on Windows. Native helpers and system tools are created with console-suppression flags where applicable. The legacy CLI still accepts `--headless` for compatibility, but normal GUI actions no longer depend on it.

Only the GUI uses the per-user OS-backed singleton lock. Connect cancellation is operation-specific and retains rollback: cancelling a connection returns after VPN Gate tunnel/profile changes are rolled back or left unchanged, and `Disconnect` removes the VPN Gate L2TP/OpenVPN profile from the device.

The GUI checks for desktop updates anonymously at startup and after diagnostics. If a newer version is available, the GUI or interactive CLI offers to open the [latest GitHub Release](https://github.com/warmaster726/vpngate-connect/releases/latest); choose the installer asset matching this OS and architecture. The updater does **not** download or execute an installer automatically. Release assets remain available unless removed from GitHub; macOS packages are ad-hoc signed but not notarized. `vpngate update -y` opens the release page without a confirmation prompt. Privileged actions use Windows UAC, Linux `pkexec`/`sudo`, or macOS administrator approval through `osascript`. If a Linux system has no polkit agent, run a privileged CLI command from a terminal with `sudo` when required (for example, `sudo vpngate connect -c JP`).

The platform packages embed the prebuilt CLI and GUI and install the desktop app directly without downloading a client archive. Linux creates a native application-menu entry, Windows creates one **VPN Gate Connect** Start Menu shortcut, and macOS installs an application bundle plus `/usr/local/bin/vpngate`. No separate installer app is installed, and no GTK/VTE launcher is built. Optional standalone client archives remain separate release assets.

Build manually from a local clone:

```bash
cargo build --release --locked -p vpngate-cli
# Native GUI (separate Cargo workspace and Cargo.lock):
cargo build --release --locked --manifest-path crates/vpngate-gui/Cargo.toml --bin vpngate-gui
```

Run `vpngate-gui` to open the desktop app. For a direct GUI build, the executable is under `crates/vpngate-gui/target/release/` unless `CARGO_TARGET_DIR` is set.

---

## Usage (`vpngate`)

```bash
vpngate --help                 # Show the CLI command-service reference
vpngate                        # With no command, print help; no terminal dashboard is launched
vpngate-gui                    # Open the native VPN Gate Connect desktop GUI
vpngate countries              # View unified countries & protocol summary table
vpngate list -c JP -n 15       # List top 15 servers in Japan
vpngate connect -c JP          # Auto-connect to Japan (platform-appropriate L2TP/OpenVPN cascade)
vpngate connect -c JP -r       # Same, forcing a pool refresh that also clears relay penalties
vpngate connect -c JP,KR       # Japan and Korea, one sorted walk (repeat -c JP -c KR)
vpngate connect -c KR -p l2tp  # Linux/Windows L2TP only; macOS uses an Apple profile instead
vpngate mirrors                # Discover & live-probe Official VPNGate Mirror Sites
vpngate --mirror http://host:port/en/ refresh
vpngate cooldowns reset        # Clear failed-relay penalties without refreshing the pool
vpngate status                 # Check tunnel, watchdog & Cloudflare egress IP (XFRM on Linux)
vpngate watchdog on            # Arm 15s background Auto-Reconnect Watchdog
vpngate doctor                 # Run IKEv1 crypto, L2TP/XFRM, OpenVPN & gateway diagnostics
vpngate disconnect             # Tear down VPN, remove L2TP/OpenVPN profiles, restore routes, DNS & firewall
vpngate update                 # Check public main; open latest Release for a newer installer
vpngate upgrade                # Same as `vpngate update`
```

The GUI checks for a newer desktop at **startup** and after diagnostics. Direct CLI `doctor` commands also check when run interactively unless `--no-update-check` is supplied. Version checks use anonymous HTTPS (no GitHub account or 2FA); **GitHub raw `main` is authoritative** and jsDelivr is only a fallback. If a newer version is found, the GUI or interactive CLI doctor can open the latest GitHub Release. Download and run the installer asset matching your OS and architecture. The updater never downloads or executes an installer automatically. macOS packages are ad-hoc signed but not notarized; `vpngate update -y` opens the release page without a second prompt. Pool refresh stays `vpngate refresh`.

On macOS, `Auto` selects the available automated OpenVPN transports rather than the Linux L2TP/XFRM backend. To use L2TP/IPsec, choose **Create Apple L2TP profile** in the GUI’s More actions page, then install the generated `.mobileconfig` through macOS Settings.

---

## Workspace Layout

```text
vpngate-connect/
├── crates/
│   ├── vpngate-core/      # Pure-Rust discovery, Official Mirrors, DoH, IKEv1/XFRM & desktop tunnel engine
│   ├── vpngate-cli/       # `vpngate` scripted CLI and compatibility frontend
│   └── vpngate-gui/       # Native eframe/egui GUI (`vpngate-gui`, separate Cargo workspace)
├── crates/vpngate-installer/ # Source-only Rust maintenance utility for archive-based installs; not shipped in Desktop packages
├── installer-packaging/    # Windows MSI, Linux AppImage/Debian, and macOS package recipes
├── .github/workflows/
│   ├── build-installers.yml # Builds, tests, and publishes the platform package matrix
│   └── validate.yml         # Formatting, tests, authoring checks, and web Worker validation
├── assets/                 # Desktop app icon (gate mark, no VG glyph) — SVG / PNG / Windows ICO
├── vpngate-gui.desktop     # Native VPN Gate Connect desktop entry
└── web/                    # Isolated Cloudflare Workers Web Profile Portal (.mobileconfig & .ovpn export)
```

> **Isolation Note:** `web/` is a standalone Cloudflare Worker (`workers-rs` + the HTML/JS console in `web/assets/`). Platform packages install the prebuilt Desktop CLI/GUI directly; the source-only Rust maintenance utility does not build, run, or copy `web/`. The root Cargo workspace **excludes** it.
---

## Attribution & Academic Credit

This project is an independent open-source client designed to interoperate with public relay servers operated by volunteers of the **[VPN Gate Academic Experiment Project](https://www.vpngate.net/en/about_us.aspx)** at the **Graduate School of Systems and Information Engineering, University of Tsukuba, Japan**, built upon **[SoftEther VPN](https://www.softether.org/)** open-source software.

This repository is **not** affiliated with or endorsed by the University of Tsukuba or SoftEther Corporation.

---

## Acceptable Use, Anti-Abuse & Legal Disclaimer

1. **Compliance with Local Laws & VPN Gate Anti-Abuse Policy**: Users are solely responsible for ensuring that accessing VPN Gate mirror portals and connecting to public VPN Gate volunteer relays complies with applicable local laws, network policies, and the [VPN Gate Anti-Abuse Policy](https://www.vpngate.net/en/about_abuse.aspx).
2. **Volunteer Relay Logging Notice**: Per the VPN Gate Academic Experiment Project's anti-abuse architecture, volunteer VPN Gate relay servers maintain connection logs to prevent network abuse and cybercrime. Do **not** use public VPN Gate relays for unauthorized access, spam, copyright infringement, or unlawful activity.
3. **No Warranty**: Provided `"AS IS"` under the [MIT License](LICENSE), without warranty of any kind.
