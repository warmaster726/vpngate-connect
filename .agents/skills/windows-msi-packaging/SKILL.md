---
name: windows-msi-packaging
description: >-
  Validate and work with the Windows MSI installer authoring files in
  installer-packaging/windows/. Use when editing VpngateConnect.wxs,
  generate-wix-payload or validate-msi Rust subcommands.
---

# Windows MSI Packaging

## Key Files
- `installer-packaging/windows/VpngateConnect.wxs` — WiX v4 MSI source
- `vpngate-installer generate-wix-payload` — Generates payload component WXS
- `vpngate-installer validate-msi` — Validates and smoke-tests built MSI packages
- `crates/vpngate-installer-msi-ca/` — MSI custom action crate

## Authoring Rules
- Package name must be `VPN Gate Connect`.
- Start Menu shortcut `DesktopGuiShortcut` must target `[#GuiExecutable]`.
- Do not add download `CustomAction` elements or install a separate helper app.

## Validation Commands
```powershell
cargo test --locked -p vpngate-installer
```
If WiX v4 (`wix` CLI) is installed locally (`dotnet tool install --global wix`), use the Rust MSI validation subcommand on Windows.
