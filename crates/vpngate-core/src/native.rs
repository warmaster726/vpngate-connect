//! Internal native helper modes shared by the desktop and compatibility frontends.
//!
//! Monitor and IKEv1 modes are selected by private environment variables, not by the legacy CLI
//! subcommand language. The GUI's file-based worker uses an explicit internal argument and also
//! requires elevation. These modes are used only for processes which must outlive an operation.

use std::path::PathBuf;

pub const NATIVE_WORKER_REQUEST_ENV: &str = "VPNGATE_NATIVE_WORKER_REQUEST";
pub const NATIVE_MONITOR_ENV: &str = "VPNGATE_NATIVE_MONITOR";
pub const NATIVE_IKEV1_SERVER_ENV: &str = "VPNGATE_NATIVE_IKEV1_SERVER";
pub const NATIVE_IKEV1_STATE_ENV: &str = "VPNGATE_NATIVE_IKEV1_STATE";
pub const NATIVE_MONITOR_MARKER: &str = "native-monitor";
pub const NATIVE_IKEV1_MARKER: &str = "native-ikev1";

/// Removes private helper selectors from a child process environment.
///
/// Elevation and launcher APIs can preserve the caller's environment. Keeping this
/// operation in one place prevents an ordinary CLI/GUI invocation from accidentally
/// becoming a monitor or IKEv1 worker.
pub fn scrub_command_env(command: &mut std::process::Command) {
    for name in [
        NATIVE_WORKER_REQUEST_ENV,
        NATIVE_MONITOR_ENV,
        NATIVE_IKEV1_SERVER_ENV,
        NATIVE_IKEV1_STATE_ENV,
    ] {
        command.env_remove(name);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NativeInternalMode {
    Monitor,
    Ikev1 {
        server_ip: String,
        state_path: PathBuf,
    },
}

pub fn internal_mode_from_env() -> Option<NativeInternalMode> {
    if std::env::var_os(NATIVE_MONITOR_ENV).is_some() {
        return Some(NativeInternalMode::Monitor);
    }
    let server_ip = std::env::var(NATIVE_IKEV1_SERVER_ENV).ok()?;
    let state_path = std::env::var_os(NATIVE_IKEV1_STATE_ENV).map(PathBuf::from)?;
    if server_ip.trim().is_empty() {
        return None;
    }
    Some(NativeInternalMode::Ikev1 {
        server_ip,
        state_path,
    })
}

pub async fn run_internal_mode(mode: NativeInternalMode) -> i32 {
    match mode {
        NativeInternalMode::Monitor => {
            crate::desktop_tunnel::run_monitor_daemon(&crate::cache::AppPaths::resolve()).await
        }
        NativeInternalMode::Ikev1 {
            server_ip,
            state_path,
        } => crate::ikev1_daemon::run_ikev1_daemon(&server_ip, &state_path).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn markers_are_distinct_from_legacy_command_names() {
        assert_ne!(NATIVE_MONITOR_MARKER, "_monitor");
        assert_ne!(NATIVE_IKEV1_MARKER, "_ikev1");
    }

    #[test]
    fn scrub_removes_every_private_helper_selector() {
        let names = [
            NATIVE_WORKER_REQUEST_ENV,
            NATIVE_MONITOR_ENV,
            NATIVE_IKEV1_SERVER_ENV,
            NATIVE_IKEV1_STATE_ENV,
        ];
        let mut command = std::process::Command::new("unused");
        for name in names {
            command.env(name, "sentinel");
        }
        scrub_command_env(&mut command);
        for name in names {
            assert!(
                !command
                    .get_envs()
                    .any(|(key, value)| { key == std::ffi::OsStr::new(name) && value.is_some() })
            );
        }
    }
}
