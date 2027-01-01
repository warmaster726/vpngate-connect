use std::sync::OnceLock;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use regex::Regex;

use crate::dns::{ovpn_dhcp_option_line, tunnel_aid_dns};
use crate::error::{CoreError, Result};
use crate::protocol::{OpenVpnCompat, TargetPlatform, VpnProtocol, WindowsOvpnDriver};
use crate::server::VpnServer;

/// Options controlling cross-platform `.ovpn` patching across Desktop and Mobile engines.
#[derive(Debug, Clone)]
pub struct OvpnPatchOptions {
    pub platform: TargetPlatform,
    pub compat: OpenVpnCompat,
    pub transport: VpnProtocol,
    pub windows_driver: WindowsOvpnDriver,
    pub dns_servers: Vec<String>,
}

impl Default for OvpnPatchOptions {
    fn default() -> Self {
        Self {
            platform: TargetPlatform::current(),
            compat: OpenVpnCompat::OpenVpn26,
            transport: VpnProtocol::OpenVpnUdp,
            windows_driver: WindowsOvpnDriver::TapWindows6,
            dns_servers: tunnel_aid_dns(),
        }
    }
}

/// Decodes and patches a raw VPN Gate `.ovpn` config for zero-prompt compatibility across
/// the desktop targets (Linux, Windows, macOS) and the mobile profile portal (Android `ics-openvpn`,
/// iOS `Partout` / `OpenVPN3`).
pub fn build_patched_ovpn(server: &VpnServer, opts: &OvpnPatchOptions) -> Result<String> {
    if server.ovpn_b64.trim().is_empty() {
        return Err(CoreError::MissingOpenVpnConfig {
            ip: server.ip.clone(),
        });
    }
    let decoded = BASE64_STD.decode(server.ovpn_b64.trim())?;
    let raw_text = String::from_utf8_lossy(&decoded);
    Ok(patch_ovpn_text(&raw_text, server, opts))
}

pub fn patch_ovpn_text(raw_text: &str, server: &VpnServer, opts: &OvpnPatchOptions) -> String {
    static RE_PROTO: OnceLock<Regex> = OnceLock::new();
    static RE_REMOTE: OnceLock<Regex> = OnceLock::new();

    let re_proto = RE_PROTO.get_or_init(|| Regex::new(r"^proto\s+").expect("regex"));
    let re_remote = RE_REMOTE.get_or_init(|| Regex::new(r"^remote\s+\S+\s+(\d+)").expect("regex"));

    let want_tcp = matches!(opts.transport, VpnProtocol::OpenVpnTcp);
    let mut lines_out = Vec::new();
    let mut in_xml_tag = false;

    for raw_ln in raw_text.replace("\r\n", "\n").lines() {
        let stripped = raw_ln.trim();
        if stripped.starts_with('<') && !stripped.starts_with("</") {
            in_xml_tag = true;
        }
        if !in_xml_tag {
            let low = stripped.to_ascii_lowercase();
            // Strip legacy / conflicting cipher & interactive auth directives
            if low.starts_with("cipher ")
                || low.starts_with("data-ciphers")
                || low.starts_with("ncp-")
                || low.starts_with("auth-user-pass")
                || low.starts_with("register-dns")
                || low.starts_with("block-outside-dns")
                || low.starts_with("windows-driver")
                || low.starts_with("comp-lzo")
                || low.starts_with("compress")
                || low.starts_with("allow-compression")
            {
                continue;
            }
            if re_proto.is_match(stripped) {
                lines_out.push(if want_tcp {
                    "proto tcp-client".to_string()
                } else {
                    "proto udp".to_string()
                });
                continue;
            }
            if let Some(cap) = re_remote.captures(stripped) {
                let fallback_port = cap[1].parse::<u16>().unwrap_or(443);
                let chosen_port = if want_tcp && server.tcp_port > 0 {
                    server.tcp_port
                } else if !want_tcp && server.udp_port > 0 {
                    server.udp_port
                } else {
                    fallback_port
                };
                lines_out.push(format!("remote {} {}", server.ip, chosen_port));
                continue;
            }
        }
        lines_out.push(raw_ln.to_string());
        if stripped.starts_with("</") {
            in_xml_tag = false;
        }
    }

    lines_out.push(String::new());
    lines_out.push("# --- Patched by vpngate-core ---".to_string());

    match opts.compat {
        OpenVpnCompat::OpenVpn26 => {
            lines_out.push(
                "data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-256-CBC:AES-128-CBC"
                    .to_string(),
            );
            lines_out.push("data-ciphers-fallback AES-128-CBC".to_string());
            if opts.platform == TargetPlatform::Linux {
                lines_out.push("disable-dco".to_string());
            }
            lines_out.push("tls-cert-profile insecure".to_string());
        }
        OpenVpnCompat::OpenVpn25 => {
            lines_out
                .push("data-ciphers AES-256-GCM:AES-128-GCM:AES-256-CBC:AES-128-CBC".to_string());
            lines_out.push("data-ciphers-fallback AES-128-CBC".to_string());
            lines_out.push("tls-cert-profile insecure".to_string());
        }
        OpenVpnCompat::OpenVpn24 => {
            lines_out.push("ncp-ciphers AES-256-GCM:AES-128-GCM".to_string());
            lines_out.push("cipher AES-128-CBC".to_string());
        }
        OpenVpnCompat::MobileCore3 => {
            // OpenVPN3 / Partout negotiates AES-CBC & AES-GCM cleanly without DCO flags
            lines_out.push("cipher AES-128-CBC".to_string());
            lines_out
                .push("data-ciphers AES-256-GCM:AES-128-GCM:AES-256-CBC:AES-128-CBC".to_string());
        }
    }

    if opts.platform == TargetPlatform::Linux {
        lines_out.push("connect-retry 2".to_string());
        lines_out.push("connect-retry-max 6".to_string());
    } else {
        lines_out.push("connect-retry-max 2".to_string());
    }
    lines_out.push("resolv-retry 10".to_string());
    lines_out.push("hand-window 20".to_string());
    lines_out.push("keepalive 10 30".to_string());

    if matches!(opts.platform, TargetPlatform::Linux | TargetPlatform::MacOs) {
        fn has_prefix(lines: &[String], prefix: &str) -> bool {
            lines.iter().any(|l| {
                l.trim()
                    .to_ascii_lowercase()
                    .starts_with(&prefix.to_ascii_lowercase())
            })
        }
        if !has_prefix(&lines_out, "persist-tun") {
            lines_out.push("persist-tun".to_string());
        }
        if !has_prefix(&lines_out, "persist-key") {
            lines_out.push("persist-key".to_string());
        }
        if !has_prefix(&lines_out, "nobind") {
            lines_out.push("nobind".to_string());
        }
        if !has_prefix(&lines_out, "redirect-gateway") {
            lines_out.push("redirect-gateway def1 bypass-dhcp".to_string());
        }
        if !has_prefix(&lines_out, "mssfix") {
            lines_out.push("mssfix 1300".to_string());
        }
        if opts.platform == TargetPlatform::Linux {
            match opts.compat {
                OpenVpnCompat::OpenVpn26 => {
                    lines_out.push("providers legacy default".to_string());
                    lines_out.push("allow-compression no".to_string());
                }
                OpenVpnCompat::OpenVpn25 => {
                    lines_out.push("allow-compression no".to_string());
                }
                OpenVpnCompat::OpenVpn24 => {
                    lines_out.push("comp-lzo no".to_string());
                }
                OpenVpnCompat::MobileCore3 => {}
            }
        }
        lines_out.push("pull-filter ignore \"comp-lzo\"".to_string());
        lines_out.push("pull-filter ignore \"compress\"".to_string());
        if !want_tcp {
            lines_out.push("explicit-exit-notify 1".to_string());
        }
    }

    // Keep any vendor `dhcp-option DNS` from the volunteer config (connection DNS),
    // then append Cloudflare + Google (or `--dns`) as extra resolvers.
    for dns in &opts.dns_servers {
        let line = ovpn_dhcp_option_line(dns);
        if !lines_out.iter().any(|l| l.eq_ignore_ascii_case(&line)) {
            lines_out.push(line);
        }
    }

    if opts.platform == TargetPlatform::Windows {
        let drv = match opts.windows_driver {
            WindowsOvpnDriver::TapWindows6 => "tap-windows6",
            WindowsOvpnDriver::WinTun => "wintun",
        };
        lines_out.push(format!("windows-driver {drv}"));
        lines_out.push("block-outside-dns".to_string());
    }

    lines_out.push(String::new());
    lines_out.join("\n")
}

fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Generates an Apple configuration profile for an L2TP/IPsec VPN Gate relay.
///
/// The profile contains the same volunteer credentials used by the other desktop
/// backends. It is intended for macOS/iOS setup through Apple's configuration UI; it
/// is not a reason to route an automated connection through Linux XFRM.
pub fn build_apple_l2tp_mobileconfig(server: &VpnServer) -> String {
    let profile_name = format!(
        "VPN Gate — {} ({})",
        xml_escape(&server.country_long),
        xml_escape(&server.ip)
    );
    let ip_esc = xml_escape(&server.ip);
    let octets: Vec<u8> = server
        .ip
        .split('.')
        .filter_map(|part| part.parse::<u8>().ok())
        .collect();
    let suffix = if octets.len() == 4 {
        format!(
            "{:02x}{:02x}{:02x}{:02x}",
            octets[0], octets[1], octets[2], octets[3]
        )
    } else {
        "00000001".to_string()
    };
    let payload_uuid = format!("56504e47-4154-4500-8001-0000{suffix}");
    let root_uuid = format!("56504e47-4154-4500-8000-0000{suffix}");
    let shared_secret_b64 = BASE64_STD.encode(b"vpn");
    let dns_xml = tunnel_aid_dns()
        .iter()
        .map(|dns| format!("                    <string>{}</string>", xml_escape(dns)))
        .collect::<Vec<_>>()
        .join("\n");

    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>PayloadContent</key>
    <array>
        <dict>
            <key>DNS</key>
            <dict>
                <key>ServerAddresses</key>
                <array>
{dns_xml}
                </array>
            </dict>
            <key>IPSec</key>
            <dict>
                <key>AuthenticationMethod</key>
                <string>SharedSecret</string>
                <key>SharedSecret</key>
                <data>{shared_secret_b64}</data>
            </dict>
            <key>IPv4</key>
            <dict>
                <key>OverridePrimary</key>
                <integer>1</integer>
            </dict>
            <key>PPP</key>
            <dict>
                <key>AuthName</key>
                <string>vpn</string>
                <key>AuthPassword</key>
                <string>vpn</string>
                <key>CommRemoteAddress</key>
                <string>{ip_esc}</string>
            </dict>
            <key>PayloadDescription</key>
            <string>Configures VPN Gate L2TP over IPsec tunnel</string>
            <key>PayloadDisplayName</key>
            <string>{profile_name}</string>
            <key>PayloadIdentifier</key>
            <string>net.vpngate.connect.l2tp.{ip_esc}</string>
            <key>PayloadType</key>
            <string>com.apple.vpn.managed</string>
            <key>PayloadUUID</key>
            <string>{payload_uuid}</string>
            <key>PayloadVersion</key>
            <integer>1</integer>
            <key>UserDefinedName</key>
            <string>{profile_name}</string>
            <key>VPNType</key>
            <string>L2TP</string>
        </dict>
    </array>
    <key>PayloadDisplayName</key>
    <string>{profile_name}</string>
    <key>PayloadIdentifier</key>
    <string>net.vpngate.connect.profile.{ip_esc}</string>
    <key>PayloadRemovalDisallowed</key>
    <false/>
    <key>PayloadType</key>
    <string>Configuration</string>
    <key>PayloadUUID</key>
    <string>{root_uuid}</string>
    <key>PayloadVersion</key>
    <integer>1</integer>
</dict>
</plist>
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_server() -> VpnServer {
        let raw_ovpn = "client\ndev tun\nproto udp\nremote 10.0.0.1 1194\ncipher AES-128-CBC\nauth-user-pass\n<ca>\nCERTDATA\n</ca>\n";
        VpnServer {
            hostname: "vpn-jp".to_string(),
            ip: "219.100.37.10".to_string(),
            score: 1_000_000,
            ping_ms: 15,
            speed_bps: 300_000_000,
            country_long: "Japan".to_string(),
            country_short: "JP".to_string(),
            sessions: 20,
            uptime_ms: 50000,
            operator: "Tsukuba".to_string(),
            l2tp: true,
            openvpn: true,
            tcp_port: 443,
            udp_port: 1195,
            ovpn_b64: BASE64_STD.encode(raw_ovpn),
            ovpn_dl_query: String::new(),
        }
    }

    #[test]
    fn patches_ovpn_for_tcp_and_strips_auth_prompt() {
        let srv = sample_server();
        let opts = OvpnPatchOptions {
            platform: TargetPlatform::Linux,
            compat: OpenVpnCompat::OpenVpn26,
            transport: VpnProtocol::OpenVpnTcp,
            ..Default::default()
        };
        let patched = build_patched_ovpn(&srv, &opts).expect("patched");
        assert!(patched.contains("proto tcp-client"));
        assert!(patched.contains("remote 219.100.37.10 443"));
        assert!(!patched.contains("auth-user-pass"));
        assert!(patched.contains("disable-dco"));
        assert!(patched.contains("redirect-gateway def1 bypass-dhcp"));
        assert!(patched.contains("mssfix 1300"));
        assert!(patched.contains("providers legacy default"));
        assert!(patched.contains("allow-compression no"));
        assert!(patched.contains("pull-filter ignore \"comp-lzo\""));
        assert!(!patched.contains("explicit-exit-notify"));
        assert!(patched.contains("dhcp-option DNS 1.1.1.1"));
        assert!(patched.contains("dhcp-option DNS 8.8.8.8"));
        assert!(patched.contains("dhcp-option DNS6 2606:4700:4700::1111"));
    }

    #[test]
    fn generates_apple_mobileconfig_for_l2tp() {
        let xml = build_apple_l2tp_mobileconfig(&sample_server());
        assert!(xml.contains("<string>com.apple.vpn.managed</string>"));
        assert!(xml.contains("<string>L2TP</string>"));
        assert!(xml.contains("<string>219.100.37.10</string>"));
        assert!(xml.contains("<data>dnBu</data>"));
        assert!(xml.contains("<string>1.1.1.1</string>"));
    }

    #[test]
    fn macos_openvpn_profile_does_not_use_linux_only_options() {
        let opts = OvpnPatchOptions {
            platform: TargetPlatform::MacOs,
            compat: OpenVpnCompat::OpenVpn26,
            transport: VpnProtocol::OpenVpnUdp,
            ..Default::default()
        };
        let patched = build_patched_ovpn(&sample_server(), &opts).expect("patched");
        assert!(patched.contains("mssfix 1300"));
        assert!(!patched.contains("disable-dco"));
        assert!(!patched.contains("providers legacy default"));
    }
}
