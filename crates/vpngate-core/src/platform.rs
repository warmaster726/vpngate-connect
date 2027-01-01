//! Desktop platform capabilities.
//!
//! Relay metadata describes what a server offers; it does not describe what the local
//! operating system can automate. Keep those two concepts separate so a platform never
//! accidentally selects a transport through another platform's backend.

use crate::protocol::{ProtocolFilter, TargetPlatform, VpnProtocol};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlatformCapabilities {
    pub target: TargetPlatform,
    pub automated_l2tp: bool,
    pub automated_openvpn: bool,
    pub network_manager: bool,
    pub builtin_xfrm: bool,
    pub apple_profiles: bool,
}

impl PlatformCapabilities {
    pub const fn supports_protocol(self, protocol: VpnProtocol) -> bool {
        match protocol {
            VpnProtocol::L2tpIpsec => self.automated_l2tp,
            VpnProtocol::OpenVpnUdp | VpnProtocol::OpenVpnTcp => self.automated_openvpn,
        }
    }

    pub const fn supports_filter(self, filter: ProtocolFilter) -> bool {
        match filter {
            ProtocolFilter::Auto => self.automated_l2tp || self.automated_openvpn,
            ProtocolFilter::OpenVpnAny => self.automated_openvpn,
            ProtocolFilter::Only(protocol) => self.supports_protocol(protocol),
        }
    }
}

pub const fn capabilities_for(target: TargetPlatform) -> PlatformCapabilities {
    match target {
        TargetPlatform::Windows => PlatformCapabilities {
            target,
            automated_l2tp: true,
            automated_openvpn: true,
            network_manager: false,
            builtin_xfrm: false,
            apple_profiles: false,
        },
        TargetPlatform::Linux => PlatformCapabilities {
            target,
            automated_l2tp: true,
            automated_openvpn: true,
            network_manager: true,
            builtin_xfrm: true,
            apple_profiles: false,
        },
        TargetPlatform::MacOs => PlatformCapabilities {
            target,
            // macOS has no Linux-style XFRM/xl2tpd backend in this release. L2TP is
            // available through an Apple configuration profile, not an automated dial.
            automated_l2tp: false,
            automated_openvpn: true,
            network_manager: false,
            builtin_xfrm: false,
            apple_profiles: true,
        },
        TargetPlatform::Android | TargetPlatform::Ios => PlatformCapabilities {
            target,
            automated_l2tp: false,
            automated_openvpn: false,
            network_manager: false,
            builtin_xfrm: false,
            apple_profiles: matches!(target, TargetPlatform::Ios),
        },
    }
}

pub const fn current_capabilities() -> PlatformCapabilities {
    capabilities_for(TargetPlatform::current())
}

/// Removes transports which the current host cannot automate. An explicitly requested
/// unsupported protocol is returned unchanged so the caller can explain the rejection;
/// `Auto` becomes the best available automatic protocol set.
pub const fn effective_protocol_filter(
    requested: ProtocolFilter,
    capabilities: PlatformCapabilities,
) -> ProtocolFilter {
    match requested {
        ProtocolFilter::Auto => {
            if capabilities.automated_l2tp && capabilities.automated_openvpn {
                ProtocolFilter::Auto
            } else if capabilities.automated_openvpn {
                ProtocolFilter::OpenVpnAny
            } else if capabilities.automated_l2tp {
                ProtocolFilter::Only(VpnProtocol::L2tpIpsec)
            } else {
                ProtocolFilter::Auto
            }
        }
        // An explicitly requested protocol is returned unchanged so the caller can
        // explain why the host cannot automate it.
        _ => requested,
    }
}

/// Retains only protocols which both the relay and the local platform support.
pub fn supported_candidates(
    servers: &[crate::server::VpnServer],
    requested: ProtocolFilter,
    capabilities: PlatformCapabilities,
) -> Vec<crate::server::VpnServer> {
    let filter = effective_protocol_filter(requested, capabilities);
    servers
        .iter()
        .filter(|server| {
            server
                .candidate_protocols(filter)
                .into_iter()
                .any(|protocol| capabilities.supports_protocol(protocol))
        })
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macos_never_selects_linux_xfrm() {
        let capabilities = capabilities_for(TargetPlatform::MacOs);
        assert!(!capabilities.automated_l2tp);
        assert!(capabilities.apple_profiles);
        assert_eq!(
            effective_protocol_filter(ProtocolFilter::Auto, capabilities),
            ProtocolFilter::OpenVpnAny
        );
        assert!(!capabilities.supports_protocol(VpnProtocol::L2tpIpsec));
    }

    #[test]
    fn linux_keeps_the_full_automatic_cascade() {
        let capabilities = capabilities_for(TargetPlatform::Linux);
        assert!(capabilities.builtin_xfrm);
        assert_eq!(
            effective_protocol_filter(ProtocolFilter::Auto, capabilities),
            ProtocolFilter::Auto
        );
    }
}
