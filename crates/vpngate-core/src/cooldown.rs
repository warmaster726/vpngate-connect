use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::protocol::VpnProtocol;

/// Default cooldown window (30 minutes) applied to failed `(ip, protocol)` pairs.
pub const DEFAULT_COOLDOWN_SECS: u64 = 1800;

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs()
}

/// Persistent + in-memory failure penalty store shared by Desktop and Mobile runtimes.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CooldownStore {
    entries: BTreeMap<String, u64>,
    #[serde(default = "default_ttl")]
    ttl_secs: u64,
}

const fn default_ttl() -> u64 {
    DEFAULT_COOLDOWN_SECS
}

impl CooldownStore {
    pub fn new(ttl_secs: u64) -> Self {
        Self {
            entries: BTreeMap::new(),
            ttl_secs,
        }
    }

    fn key(ip: &str, proto: VpnProtocol) -> String {
        format!("{}:{}", ip.trim(), proto.cooldown_bucket())
    }

    pub fn mark_failed(&mut self, ip: &str, proto: VpnProtocol) {
        self.mark_failed_at(ip, proto, now_unix_secs());
    }

    pub fn mark_failed_at(&mut self, ip: &str, proto: VpnProtocol, unix_secs: u64) {
        self.entries.insert(Self::key(ip, proto), unix_secs);
    }

    pub fn clear_server(&mut self, ip: &str) {
        let prefix = format!("{}:", ip.trim());
        self.entries.retain(|k, _| !k.starts_with(&prefix));
    }

    pub fn clear_all(&mut self) -> usize {
        let count = self.entries.len();
        self.entries.clear();
        count
    }

    pub fn active_count(&self) -> usize {
        let now = now_unix_secs();
        self.entries
            .values()
            .filter(|&&ts| now.saturating_sub(ts) < self.ttl_secs)
            .count()
    }

    pub fn is_on_cooldown(&self, ip: &str, proto: VpnProtocol) -> bool {
        self.is_on_cooldown_at(ip, proto, now_unix_secs())
    }

    pub fn is_on_cooldown_at(&self, ip: &str, proto: VpnProtocol, now_secs: u64) -> bool {
        let Some(&failed_at) = self.entries.get(&Self::key(ip, proto)) else {
            return false;
        };
        now_secs.saturating_sub(failed_at) < self.ttl_secs
    }

    pub fn prune_expired(&mut self) {
        let now = now_unix_secs();
        let ttl = self.ttl_secs;
        self.entries
            .retain(|_, &mut ts| now.saturating_sub(ts) < ttl);
    }

    pub fn load_from_path(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::new(DEFAULT_COOLDOWN_SECS));
        }
        let raw = std::fs::read_to_string(path)?;
        let mut store: Self = serde_json::from_str(&raw)?;
        store.prune_expired();
        Ok(store)
    }

    pub fn save_to_path(&mut self, path: &Path) -> Result<()> {
        self.prune_expired();
        if let Some(parent) = path.parent() {
            crate::cache::ensure_dir(parent)?;
        }
        let json = serde_json::to_string_pretty(self)?;
        crate::cache::write_file_no_follow(path, json.as_bytes(), 0o600)?;
        Ok(())
    }
}

/// Returns `true` when the whole planned pool — every `(relay IP, protocol)` slot this run
/// intends to dial — is still penalised by `store`.
///
/// A pool that is *entirely* on cooldown never means "every VPN Gate relay is down": a single
/// run in which the local side failed (hotel/corporate Wi-Fi dropping outbound SYNs to the
/// volunteer-port range, a transient NAT or resolver blip, a cancelled `sudo` prompt, an
/// IKEv1 pre-flight that could not open a socket) writes one penalty per relay and protocol.
/// Keeping those entries hides the entire relay pool for the full TTL, so callers clear them
/// and dial the pool again instead of reporting every server as unreachable.
///
/// An empty slot list (nothing to dial) returns `false`; it is not evidence of stale penalties.
pub fn all_slots_penalised<'a>(
    slots: impl IntoIterator<Item = (&'a str, VpnProtocol)>,
    store: &CooldownStore,
) -> bool {
    let mut any_slot = false;
    for (ip, proto) in slots {
        any_slot = true;
        if !store.is_on_cooldown(ip, proto) {
            return false;
        }
    }
    any_slot
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracks_and_expires_per_protocol_cooldowns() {
        let mut store = CooldownStore::new(1800);
        store.mark_failed_at("219.100.37.10", VpnProtocol::L2tpIpsec, 1_000);

        assert!(store.is_on_cooldown_at("219.100.37.10", VpnProtocol::L2tpIpsec, 2_000));
        assert!(!store.is_on_cooldown_at("219.100.37.10", VpnProtocol::OpenVpnUdp, 2_000));
        assert!(!store.is_on_cooldown_at("219.100.37.10", VpnProtocol::L2tpIpsec, 2_801));
    }

    #[test]
    fn whole_pool_penalty_is_detectable_so_it_can_be_cleared() {
        let mut store = CooldownStore::new(1800);
        let now = now_unix_secs();
        let slots = [
            ("219.100.37.10", VpnProtocol::OpenVpnTcp),
            ("219.100.37.11", VpnProtocol::OpenVpnTcp),
            ("185.30.74.243", VpnProtocol::OpenVpnUdp),
        ];

        assert!(
            !all_slots_penalised(slots, &store),
            "fresh store penalises nothing"
        );

        for (ip, proto) in slots {
            store.mark_failed_at(ip, proto, now);
        }
        assert!(all_slots_penalised(slots, &store));

        // One unpenalised slot means the run still has something real to dial.
        let mut partial = store.clone();
        partial.clear_server("185.30.74.243");
        assert!(!all_slots_penalised(slots, &partial));

        // Expired entries must not keep the pool hidden.
        let mut expired = store.clone();
        expired.mark_failed_at("219.100.37.10", VpnProtocol::OpenVpnTcp, now - 1_900);
        expired.mark_failed_at("219.100.37.11", VpnProtocol::OpenVpnTcp, now - 1_900);
        expired.mark_failed_at("185.30.74.243", VpnProtocol::OpenVpnUdp, now - 1_900);
        assert!(!all_slots_penalised(slots, &expired));
    }

    #[test]
    fn empty_pool_is_not_reported_as_fully_penalised() {
        let store = CooldownStore::new(1800);
        let no_slots: [(&str, VpnProtocol); 0] = [];
        assert!(!all_slots_penalised(no_slots, &store));
    }
}
