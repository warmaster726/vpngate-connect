//! Ephemeral VPN Gate profile storage for the desktop engines.
//!
//! Every desktop connection attempt materialises profile artefacts on the device:
//!
//! * the patched OpenVPN config (`vpngate-<cc>-<host>.ovpn`),
//! * the OpenVPN daemon log (`openvpn.log`),
//! * the Windows RAS/VPN connection object (`VPNGate-L2TP`),
//! * the NetworkManager VPN connection on Linux, and
//! * the Linux L2TP scratch directory (`ppp-options` carries the shared VPN Gate
//!   credentials, `xl2tpd.conf` carries the relay endpoint).
//!
//! None of those may outlive a disconnect: a device that is no longer tunneled through
//! VPN Gate must not keep a VPN Gate L2TP or OpenVPN profile around. This module owns the
//! naming rules and the deletion helpers so the tunnel engine, the CLI, and the desktop GUI
//! all agree on what a profile artefact is.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::cache::{AppPaths, ensure_dir, fix_owner, write_file_no_follow};

/// Prefix shared by every VPN Gate profile file and NetworkManager connection name.
pub const PROFILE_PREFIX: &str = "vpngate-";

/// OpenVPN daemon log written next to the profile (it echoes the loaded config).
pub const OVPN_LOG_FILE_NAME: &str = "openvpn.log";

/// Extension that only ever describes a VPN Gate connection profile.
const PROFILE_EXTENSION: &str = "ovpn";

/// L2TP scratch files kept in `AppPaths::l2tp_run_dir` for one attempt only.
const L2TP_SCRATCH_FILES: [&str; 3] = ["ppp-options", "xl2tpd.conf", "pppd.log"];

/// Returns `true` for file names that hold a VPN Gate connection profile.
///
/// The VPN Gate cache directory is application-owned, so an `.ovpn` entry there is always
/// ours, whatever the stem happens to be (older releases used different names). Everything
/// else is matched by the shared `vpngate-` prefix so relay caches and state files are
/// never touched.
pub fn is_profile_artifact_name(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    if name == OVPN_LOG_FILE_NAME || name.starts_with(PROFILE_PREFIX) {
        return true;
    }
    let Some(extension) = Path::new(name).extension().and_then(|ext| ext.to_str()) else {
        return false;
    };
    extension.eq_ignore_ascii_case(PROFILE_EXTENSION)
}

/// Returns `true` for the credential-bearing files of one Linux L2TP attempt.
fn is_l2tp_scratch_name(name: &str) -> bool {
    L2TP_SCRATCH_FILES.contains(&name) || name.ends_with(".log")
}

/// Cache directories that can hold VPN Gate profile artefacts.
///
/// The profile location of an earlier run is included on purpose: switching
/// `VPNGATE_CACHE_DIR`, or connecting once as `root` and once as the desktop user, must
/// not leave a disconnectable profile stranded in the other directory.
pub fn profile_artifact_dirs(paths: &AppPaths) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    let default_dir = AppPaths::default_cache_dir();
    for dir in [&paths.cache_dir, &default_dir] {
        if dir.as_os_str().is_empty() || dirs.iter().any(|known| known == dir) {
            continue;
        }
        dirs.push(dir.clone());
    }
    dirs
}

/// Deletes every VPN Gate profile artefact from the application cache directories.
///
/// Returns the files that were removed so callers can report what was cleaned up.
pub fn purge_vpn_profile_files(paths: &AppPaths) -> Vec<PathBuf> {
    purge_vpn_profile_files_in(&profile_artifact_dirs(paths))
}

/// Same as [`purge_vpn_profile_files`] for an explicit directory list.
pub fn purge_vpn_profile_files_in(dirs: &[PathBuf]) -> Vec<PathBuf> {
    let mut removed = Vec::new();
    for dir in dirs {
        removed.extend(purge_dir(dir, is_profile_artifact_name));
    }
    removed
}

/// Lists profile artefacts that are still on disk, e.g. because the OS kept them open.
pub fn find_vpn_profile_residue(paths: &AppPaths) -> Vec<PathBuf> {
    find_vpn_profile_residue_in(&profile_artifact_dirs(paths))
}

/// Same as [`find_vpn_profile_residue`] for an explicit directory list.
pub fn find_vpn_profile_residue_in(dirs: &[PathBuf]) -> Vec<PathBuf> {
    let mut residue = Vec::new();
    for dir in dirs {
        residue.extend(list_dir(dir, is_profile_artifact_name));
    }
    residue
}

/// Removes the Linux L2TP scratch files (shared-secret credentials and relay endpoint).
///
/// Call this only after `xl2tpd`/`pppd` were stopped; the pid and control files are kept
/// for the running daemons and dropped with the whole directory afterwards.
pub fn purge_l2tp_scratch_files(paths: &AppPaths) -> Vec<PathBuf> {
    purge_dir(&paths.l2tp_run_dir, is_l2tp_scratch_name)
}

/// Writes one profile exactly once with owner-only permissions.
///
/// Profiles are short-lived and contain relay keys plus VPN Gate credentials, so they are
/// created `0600` instead of inheriting the umbrella of the process umask.
pub fn write_private_profile(path: &Path, contents: &str) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        ensure_dir(parent)?;
    }
    // `mode` only applies on creation; the opened file receives the same guarantee on
    // reuse, without a pathname-based chmod that could follow a replaced symlink.
    write_file_no_follow(path, contents.as_bytes(), 0o600)?;
    fix_owner(path);
    Ok(())
}

fn list_dir(dir: &Path, matches: impl Fn(&str) -> bool) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if !matches(name) {
            continue;
        }
        // `DirEntry::metadata` does not follow symlinks, so a directory is never treated
        // as a removable profile.
        if entry.metadata().map(|meta| meta.is_dir()).unwrap_or(true) {
            continue;
        }
        found.push(entry.path());
    }
    found
}

fn purge_dir(dir: &Path, matches: impl Fn(&str) -> bool) -> Vec<PathBuf> {
    let mut removed = Vec::new();
    for path in list_dir(dir, matches) {
        // An antivirus scanner, indexer, or a still-exiting daemon can hold a freshly written
        // profile open for a moment, so a disconnect retries briefly instead of reporting
        // avoidable residue.
        for attempt in 0..3 {
            if fs::remove_file(&path).is_ok() {
                removed.push(path);
                break;
            }
            if !path.exists() || attempt == 2 {
                break;
            }
            std::thread::sleep(Duration::from_millis(40));
        }
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn temp_paths(dir: &Path) -> AppPaths {
        AppPaths::with_base_dir(dir.to_path_buf())
    }

    fn write(path: &Path, body: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent");
        }
        fs::write(path, body).expect("write fixture");
    }

    #[test]
    fn recognises_every_desktop_profile_artifact() {
        for name in [
            "vpngate-jp-219.100.37.10.ovpn",
            "vpngate-de-relay.log",
            "openvpn.log",
            "relay.ovpn",
            "relay.OVPN",
        ] {
            assert!(
                is_profile_artifact_name(name),
                "{name} should be an artifact"
            );
        }
        for name in [
            "servers_cache.json",
            "failed_servers.json",
            "active_state.json",
            "mirrors_cache.json",
            "monitor.log",
            "",
        ] {
            assert!(!is_profile_artifact_name(name), "{name} is app state");
        }
    }

    #[test]
    fn purge_removes_profiles_and_keeps_relay_cache() {
        let tmp = TempDir::new().expect("tempdir");
        let paths = temp_paths(tmp.path());
        let ovpn = paths.cache_dir.join("vpngate-jp-1.2.3.4.ovpn");
        let legacy = paths.cache_dir.join("legacy-relay.ovpn");
        let log = paths.cache_dir.join(OVPN_LOG_FILE_NAME);
        let cache = paths.cache_dir.join("servers_cache.json");
        let state = paths.cache_dir.join("active_state.json");
        for path in [&ovpn, &legacy, &log, &cache, &state] {
            write(path, "fixture");
        }

        let removed = purge_vpn_profile_files_in(&[paths.cache_dir.clone()]);

        assert_eq!(removed.len(), 3, "removed: {removed:?}");
        for path in [&ovpn, &legacy, &log] {
            assert!(!path.exists(), "{} should be gone", path.display());
        }
        for path in [&cache, &state] {
            assert!(path.exists(), "{} must be preserved", path.display());
        }
    }

    #[test]
    fn purge_reports_leftovers_instead_of_hiding_them() {
        let tmp = TempDir::new().expect("tempdir");
        let paths = temp_paths(tmp.path());
        let ovpn = paths.cache_dir.join("vpngate-us-5.6.7.8.ovpn");
        write(&ovpn, "client\n");

        let dirs = [paths.cache_dir.clone()];
        assert_eq!(find_vpn_profile_residue_in(&dirs), vec![ovpn.clone()]);

        let removed = purge_vpn_profile_files_in(&dirs);
        assert_eq!(removed, vec![ovpn]);
        assert!(find_vpn_profile_residue_in(&dirs).is_empty());
    }

    #[test]
    fn purge_is_idempotent_and_ignores_missing_directories() {
        let tmp = TempDir::new().expect("tempdir");
        let missing = tmp.path().join("does-not-exist");
        assert!(purge_vpn_profile_files_in(&[missing]).is_empty());
        let paths = temp_paths(tmp.path());
        let _ = purge_vpn_profile_files_in(&[paths.cache_dir.clone()]);
        assert!(purge_vpn_profile_files_in(&[paths.cache_dir]).is_empty());
    }

    #[test]
    fn l2tp_scratch_purge_drops_credentials_but_keeps_daemon_control() {
        let tmp = TempDir::new().expect("tempdir");
        let mut paths = temp_paths(tmp.path());
        paths.l2tp_run_dir = tmp.path().join("l2tp-run");
        let ppp = paths.l2tp_run_dir.join("ppp-options");
        let conf = paths.l2tp_run_dir.join("xl2tpd.conf");
        let pid = paths.l2tp_run_dir.join("xl2tpd.pid");
        let ctl = paths.l2tp_run_dir.join("xl2tpd-control");
        for path in [&ppp, &conf, &pid, &ctl] {
            write(path, "fixture");
        }

        let removed = purge_l2tp_scratch_files(&paths);

        assert_eq!(removed.len(), 2, "removed: {removed:?}");
        assert!(!ppp.exists());
        assert!(!conf.exists());
        assert!(pid.exists(), "a running daemon still owns its pid file");
        assert!(ctl.exists());
    }

    #[cfg(unix)]
    #[test]
    fn profiles_are_written_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().expect("tempdir");
        let profile = tmp.path().join("vpngate-jp-1.2.3.4.ovpn");
        write_private_profile(&profile, "client\n").expect("write profile");

        let mode = fs::metadata(&profile)
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "mode: {mode:o}");
        assert_eq!(fs::read_to_string(&profile).expect("read"), "client\n");

        // A pre-existing world-readable profile is tightened on rewrite as well.
        fs::set_permissions(&profile, fs::Permissions::from_mode(0o644)).expect("chmod");
        write_private_profile(&profile, "client\n").expect("rewrite profile");
        let mode = fs::metadata(&profile)
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "mode: {mode:o}");
    }

    #[cfg(unix)]
    #[test]
    fn private_profile_refuses_a_final_symlink() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().expect("tempdir");
        let target = tmp.path().join("unrelated.txt");
        let profile = tmp.path().join("vpngate-jp-1.2.3.4.ovpn");
        fs::write(&target, "do not change").expect("write target");
        symlink(&target, &profile).expect("create symlink");

        assert!(write_private_profile(&profile, "replacement").is_err());
        assert_eq!(
            fs::read_to_string(&target).expect("read target"),
            "do not change"
        );
    }

    #[cfg(unix)]
    #[test]
    fn private_profile_refuses_a_symlinked_parent() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().expect("tempdir");
        let outside = tmp.path().join("outside");
        fs::create_dir(&outside).expect("create outside");
        let target = outside.join("unrelated.txt");
        fs::write(&target, "do not change").expect("write target");
        let link = tmp.path().join("cache-link");
        symlink(&outside, &link).expect("create parent symlink");
        let profile = link.join("vpngate-jp-1.2.3.4.ovpn");

        assert!(write_private_profile(&profile, "replacement").is_err());
        assert_eq!(
            fs::read_to_string(&target).expect("read target"),
            "do not change"
        );
    }
}
