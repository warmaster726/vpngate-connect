# Security Policy

## Supported Versions

Security fixes are developed against the active **`main`** branch. The checked-in desktop version is **`0.5.7`** (`assets/desktop-version.txt`). Security fixes are not backported to older releases unless a release announcement explicitly says otherwise. **`develop`** and other unmerged branches are not supported security lines.

| Code line | Status | Security fixes |
| :--- | :--- | :--- |
| **`main`** (checked-in version `0.5.7`) | Active | Yes |
| **`develop`** | Integration | No, until merged to `main` |
| Older release artifacts | Unsupported by default | No, unless explicitly announced |

## Reporting a Vulnerability

Please do not publish unpatched vulnerability details or exploit instructions in public issues. This includes privilege escalation, command injection or code execution, sensitive-data exposure, installer/update-chain issues, and DNS or route leaks.

Report suspected vulnerabilities privately through [GitHub Private Vulnerability Reporting](https://github.com/warmaster726/vpngate-connect/security/advisories/new). If private reporting is unavailable, open a minimal public issue asking the maintainer for a private contact channel; do not include exploit details there.

Include the affected version or commit, operating system and architecture, reproduction steps, and impact. Do not include VPN profiles, credentials, private keys, access tokens, or unrelated personal data. No response-time SLA is promised.

## Security-Relevant Design and Limitations

- **HTTPS clients:** The Rust HTTP client is configured to use `rustls` for HTTPS. This does not replace keeping dependencies and the host operating system up to date.
- **L2TP/IPsec:** The application contains a Rust IKEv1 implementation and verifies candidate relays against VPN Gate's publicly shared `PSK = "vpn"`. The protocol support includes legacy algorithms such as AES-CBC, 3DES, SHA-1, MD5, and MODP-1024. A successful pre-flight check verifies compatibility with that shared secret; it does not authenticate a relay as trustworthy or make the protocol suitable for high-assurance confidentiality.
- **OpenVPN:** OpenVPN tunnels rely on the OpenVPN executable installed on the host. Keep that software current; its security and configuration are part of the host's trust boundary.
- **Volunteer relays:** VPN Gate relays are operated by volunteers and should be treated as untrusted. A relay can observe traffic that is not protected end-to-end. Use HTTPS/TLS for sensitive application traffic, and do not rely on VPN Gate for anonymity or trusted-endpoint guarantees.
- **Routes and DNS:** The client changes platform network state while connecting and attempts to restore it when disconnecting. Behavior depends on the operating system and network-management stack; this is not a guarantee that every system is leak-free.
- **Local files:** Some Unix session and instance files are created with restrictive `0600` permissions. This is not encryption, does not protect data from the administrator/root account, and should not be read as a claim that every cache or application file is secret.
- **VPN profiles:** L2TP and OpenVPN profiles are connection-scoped. Disconnecting deletes the generated `.ovpn` profile, the OpenVPN log, any `.mobileconfig` export, the Linux NetworkManager connection, the Windows RAS/VPN entry plus cached credentials, and installed `net.vpngate.connect.*` macOS configuration profiles. Deletion is best effort: it targets those specific application-owned files, so a file held open by another process is reported as residue, and removal is not a guarantee of secure erasure on journaling, copy-on-write, or flash storage.

These notes describe the current implementation and known trust boundaries; they are not a security audit or a guarantee that the software is free of vulnerabilities.
