---
name: windows-msi-packaging
description: >-
  Validate and work with the Windows MSI installer authoring files in
  installer-packaging/windows/. Use when editing VpngateConnect.wxs,
  generate-payload-wxs.py, or validate-msi.ps1.
---

# Windows MSI Packaging

## Key Files
- `installer-packaging/windows/VpngateConnect.wxs` — WiX v4 MSI source
- `installer-packaging/windows/generate-payload-wxs.py` — Generates payload component WXS
- `installer-packaging/windows/validate-msi.ps1` — Validates built MSI packages
- `crates/vpngate-installer-msi-ca/` — MSI custom action crate

## Authoring Rules
- Package name must be `VPN Gate Connect`.
- Start Menu shortcut `DesktopGuiShortcut` must target `[#GuiExecutable]`.
- Do not add download `CustomAction` elements or install a separate helper app.

## Validation Commands
```powershell
python -m unittest discover -s installer-packaging/windows -p "test_*.py"
```
If WiX v4 (`wix` CLI) is installed locally (`dotnet tool install --global wix`), you can build and validate MSIs with `installer-packaging/windows/validate-msi.ps1`.
