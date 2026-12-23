# Code signing policy

**Status: releases are not signed yet.** The project intends to apply to
[SignPath Foundation](https://signpath.org/) for free open-source code signing. Until a release
says it is signed, treat every package as unsigned.

## What will be signed

Only Windows files built from this repository by its GitHub Actions release workflow:
`vpngate.exe`, `vpngate-gui.exe` and the MSI installers for x64 and ARM64. Third-party programs,
such as OpenVPN, are never signed with this project's certificate. Linux packages are not
Authenticode-signed; verify them with the checksums and build attestation below.

## Team roles

| Role | Member |
| --- | --- |
| Authors (may change the source) | [@warmaster726](https://github.com/warmaster726) |
| Reviewers (review outside contributions) | [@warmaster726](https://github.com/warmaster726) |
| Approvers (approve each signing request) | [@warmaster726](https://github.com/warmaster726) |

Each release is approved for signing by hand. Team members use multi-factor authentication for
GitHub and SignPath.

## Changes the app makes to your system

Connecting needs administrator or root rights.

- **All connections:** network routes and DNS servers change and are restored on disconnect.
- **Windows L2TP:** a VPN profile is created and later removed. The registry value
  `HKLM\SYSTEM\CurrentControlSet\Services\PolicyAgent\AssumeUDPEncapsulationContextOnSendRule` is
  set to `2`, and the IPsec services are restarted. **This value stays** after disconnecting and
  uninstalling; delete it and restart Windows to undo it.
- **Linux:** IPv6 is disabled during the connection, and L2TP/IPsec adds kernel XFRM entries.

Uninstall on Windows through **Installed apps**. On Linux, open the AppImage installer again.
Disconnect first.

## Privacy

See the [privacy statement](PRIVACY.md).

## Verifying a download

Releases from 0.6.0 include `SHA256SUMS.txt` and a GitHub build attestation:

```sh
sha256sum --check --ignore-missing SHA256SUMS.txt
gh attestation verify <downloaded-file> --repo warmaster726/vpngate-connect
```

These show where a file came from. They do not stop Windows warnings.

## Reporting a problem

Report a suspicious signed or published file through
[private vulnerability reporting](https://github.com/warmaster726/vpngate-connect/security/advisories/new).
