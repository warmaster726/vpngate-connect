use std::collections::BTreeMap;
use std::env;
use std::fs;
#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::cache::{
    ActiveSessionState, AppPaths, Ikev1StateInfo, MONITOR_INTERVAL_SECONDS, PublicIpTrace,
    append_file_no_follow, atomic_write_json, ensure_dir, fix_owner, get_public_ip_trace,
    get_servers_cached, load_cooldowns, load_watchdog_pref, now_unix_secs, read_json_opt,
    save_cooldowns, write_file_no_follow,
};
use crate::cooldown::all_slots_penalised;
use crate::discovery::ProgressEvent;
use crate::dns::{
    merge_connection_and_aid_dns, parse_dhcp_option_dns, parse_nameserver_file,
    parse_resolvectl_dns_output, tunnel_aid_dns,
};
use crate::ikev1::{probe_tcp, verify_l2tp_psk_vpn};
use crate::ikev1_daemon::VPNGATE_XFRM_REQID;
use crate::ovpn_engine::{OvpnConfig, OvpnTunnel, PushReply};
use crate::platform::{current_capabilities, effective_protocol_filter, supported_candidates};
use crate::profile::{OvpnPatchOptions, build_patched_ovpn};
use crate::protocol::{
    OpenVpnCompat, ProtocolFilter, SortBy, TargetPlatform, VpnProtocol, WindowsOvpnDriver,
};
use crate::server::{VpnServer, filter_by_country, sort_servers};
use crate::vpn_profiles::{
    find_vpn_profile_residue, purge_l2tp_scratch_files, purge_vpn_profile_files,
    write_private_profile,
};

/// Prefix shared by every VPN Gate profile file and NetworkManager connection name.
pub const NM_PROFILE_PREFIX: &str = crate::vpn_profiles::PROFILE_PREFIX;
pub const WIN_VPN_PROFILE_NAME: &str = "VPNGate-L2TP";
/// Exit status when the user interrupts connect (`Ctrl+C`): rollback done, do not treat as a hard crash.
pub const INTERRUPTED_EXIT: i32 = 130;
const NFT_COMMENT_TAG: &str = "vpngate-l2tp";

#[cfg(windows)]
pub const WIN_CREATE_NO_WINDOW: u32 = 0x0800_0000;
#[cfg(windows)]
pub const WIN_CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
#[cfg(windows)]
pub const WIN_DETACHED_FLAGS: u32 =
    0x0000_0008 | WIN_CREATE_NEW_PROCESS_GROUP | WIN_CREATE_NO_WINDOW;

#[cfg(windows)]
mod win_ffi {
    use std::ffi::c_void;
    use std::ptr::null_mut;

    pub const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    pub const STILL_ACTIVE: u32 = 259;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_ELEVATION_CLASS: u32 = 20;
    const HKEY_LOCAL_MACHINE: *mut c_void = 0x8000_0002usize as *mut c_void;
    const RRF_RT_REG_DWORD: u32 = 0x0000_0010;

    #[repr(C)]
    #[derive(Default)]
    struct TokenElevation {
        token_is_elevated: u32,
    }

    #[link(name = "shell32")]
    unsafe extern "system" {
        pub fn IsUserAnAdmin() -> i32;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(
            process_handle: *mut c_void,
            desired_access: u32,
            token_handle: *mut *mut c_void,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: *mut c_void,
            token_information_class: u32,
            token_information: *mut c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
        fn RegGetValueW(
            hkey: *mut c_void,
            lp_sub_key: *const u16,
            lp_value: *const u16,
            dw_flags: u32,
            pdw_type: *mut u32,
            pv_data: *mut c_void,
            pcb_data: *mut u32,
        ) -> i32;
    }

    #[repr(C)]
    struct SystemInfo {
        w_processor_architecture: u16,
        w_reserved: u16,
        dw_page_size: u32,
        lp_minimum_application_address: *mut c_void,
        lp_maximum_application_address: *mut c_void,
        dw_active_processor_mask: usize,
        dw_number_of_processors: u32,
        dw_processor_type: u32,
        dw_allocation_granularity: u32,
        w_processor_level: u16,
        w_processor_revision: u16,
    }

    const PROCESSOR_ARCHITECTURE_AMD64: u16 = 9;
    const PROCESSOR_ARCHITECTURE_ARM64: u16 = 12;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetConsoleWindow() -> *mut c_void;
        fn FreeConsole() -> i32;
        fn GetCurrentProcess() -> *mut c_void;
        fn GetNativeSystemInfo(lp_system_info: *mut SystemInfo);
        pub fn OpenProcess(
            desired_access: u32,
            inherit_handle: i32,
            process_id: u32,
        ) -> *mut c_void;
        pub fn GetExitCodeProcess(process: *mut c_void, exit_code: *mut u32) -> i32;
        pub fn CloseHandle(object: *mut c_void) -> i32;
        fn QueryFullProcessImageNameW(
            process: *mut c_void,
            flags: u32,
            image_name: *mut u16,
            size: *mut u32,
        ) -> i32;
    }

    fn native_processor_architecture() -> u16 {
        // SAFETY: `GetNativeSystemInfo` writes a well-defined `SYSTEM_INFO` and never fails.
        unsafe {
            let mut info = SystemInfo {
                w_processor_architecture: 0,
                w_reserved: 0,
                dw_page_size: 0,
                lp_minimum_application_address: null_mut(),
                lp_maximum_application_address: null_mut(),
                dw_active_processor_mask: 0,
                dw_number_of_processors: 0,
                dw_processor_type: 0,
                dw_allocation_granularity: 0,
                w_processor_level: 0,
                w_processor_revision: 0,
            };
            GetNativeSystemInfo(&mut info);
            info.w_processor_architecture
        }
    }

    /// Detaches a console that was implicitly attached to this process (for example by a
    /// launcher, debugger or an installer that started the GUI from an existing console).
    ///
    /// Release GUI builds use the `windows` subsystem and own no console; calling this makes
    /// that guarantee explicit so a terminal window can never appear behind the application.
    pub fn detach_owned_console() {
        // SAFETY: `GetConsoleWindow` is a pure query and `FreeConsole` is only called when the
        // process really has an attached console window handle.
        unsafe {
            if !GetConsoleWindow().is_null() {
                let _ = FreeConsole();
            }
        }
    }

    pub fn native_processor_is_amd64() -> bool {
        native_processor_architecture() == PROCESSOR_ARCHITECTURE_AMD64
    }

    pub fn native_processor_is_arm64() -> bool {
        native_processor_architecture() == PROCESSOR_ARCHITECTURE_ARM64
    }

    /// Returns the executable image name for a PID, or `false` when Windows will not
    /// disclose it. This is deliberately fail-closed for PID-file authorization.
    pub fn process_image_contains(pid: u32, needle: &str) -> bool {
        if needle.is_empty() {
            return false;
        }
        // SAFETY: the handle is closed on every path and the output buffer remains alive
        // for the duration of the call.
        unsafe {
            let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if process.is_null() {
                return false;
            }
            let mut buffer = [0u16; 1024];
            let mut size = buffer.len() as u32;
            let ok = QueryFullProcessImageNameW(process, 0, buffer.as_mut_ptr(), &mut size);
            let _ = CloseHandle(process);
            if ok == 0 {
                return false;
            }
            let end = (size as usize).min(buffer.len());
            String::from_utf16_lossy(&buffer[..end])
                .to_ascii_lowercase()
                .contains(&needle.to_ascii_lowercase())
        }
    }

    pub fn is_current_process_elevated() -> bool {
        // SAFETY: Queries `TOKEN_ELEVATION` on the current process token, falling back to `IsUserAnAdmin`.
        unsafe {
            let mut h_token: *mut c_void = null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut h_token) != 0
                && !h_token.is_null()
            {
                let mut elev = TokenElevation::default();
                let mut ret_len: u32 = 0;
                let ok = GetTokenInformation(
                    h_token,
                    TOKEN_ELEVATION_CLASS,
                    (&raw mut elev).cast::<c_void>(),
                    std::mem::size_of::<TokenElevation>() as u32,
                    &mut ret_len,
                );
                let _ = CloseHandle(h_token);
                if ok != 0 {
                    return elev.token_is_elevated != 0;
                }
            }
            IsUserAnAdmin() != 0
        }
    }

    pub fn read_policy_agent_natt_rule() -> Option<u32> {
        let mut subkey: Vec<u16> = "SYSTEM\\CurrentControlSet\\Services\\PolicyAgent"
            .encode_utf16()
            .collect();
        subkey.push(0);
        let mut val_name: Vec<u16> = "AssumeUDPEncapsulationContextOnSendRule"
            .encode_utf16()
            .collect();
        val_name.push(0);
        let mut val: u32 = 0;
        let mut cb: u32 = std::mem::size_of::<u32>() as u32;
        // SAFETY: Read-only `RegGetValueW` into stack `u32` with exact byte count.
        let status = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                subkey.as_ptr(),
                val_name.as_ptr(),
                RRF_RT_REG_DWORD,
                null_mut(),
                (&raw mut val).cast::<c_void>(),
                &mut cb,
            )
        };
        if status == 0 { Some(val) } else { None }
    }
}

/// Release-build GUI helper: guarantees the desktop app owns no console window.
///
/// No-op on Linux, where a process only ever gets a terminal by inheriting one.
pub fn detach_console_window() {
    #[cfg(windows)]
    win_ffi::detach_owned_console();
}

fn quiet_cmd(program: impl AsRef<std::ffi::OsStr>) -> Command {
    #[allow(unused_mut)]
    let mut cmd = Command::new(program);
    crate::native::scrub_command_env(&mut cmd);
    #[cfg(windows)]
    {
        cmd.creation_flags(WIN_CREATE_NO_WINDOW);
    }
    cmd
}

/// Same as [`quiet_cmd`], but for long-lived helpers that must never pop a console even if the
/// desktop GUI exits immediately (POSIX) or the caller never waits on the child (Windows).
fn quiet_detached_cmd(program: impl AsRef<std::ffi::OsStr>) -> Command {
    #[allow(unused_mut)]
    let mut cmd = Command::new(program);
    // Internal modes and single-use worker requests must never leak into a detached
    // helper. Callers which intentionally spawn a monitor or IKEv1 helper set its
    // private variables again after this command is constructed.
    crate::native::scrub_command_env(&mut cmd);
    #[cfg(windows)]
    {
        // `DETACHED_PROCESS` (0x8) gives the child no console at all, so Windows can never
        // allocate (and flash) one for `xl2tpd`, OpenVPN, or a ReactOS-style wrapper.
        cmd.creation_flags(WIN_DETACHED_FLAGS);
    }
    cmd
}

/// Hidden variant of `std::process::Command` used by the browser helper.
#[cfg(any(target_os = "linux", target_os = "windows", target_os = "macos"))]
fn quiet_open_cmd(program: impl AsRef<std::ffi::OsStr>) -> Command {
    let mut cmd = quiet_cmd(program);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd
}

/// Launches `url` in the user's default browser without ever spawning a visible console window.
///
/// Windows uses `rundll32 url.dll,FileProtocolHandler` because it is a GUI-subsystem binary that
/// hands the URL to the shell; `cmd.exe start …` (which allocated a conhost window) is avoided.
pub fn open_url_hidden(url: &str) -> bool {
    #[cfg(target_os = "windows")]
    {
        quiet_open_cmd("rundll32")
            .args(["url.dll,FileProtocolHandler", url])
            .spawn()
            .is_ok()
    }
    #[cfg(target_os = "linux")]
    {
        for opener in ["xdg-open", "gio"] {
            if which_bin(opener).is_none() {
                continue;
            }
            let mut cmd = quiet_open_cmd(opener);
            if opener == "gio" {
                cmd.args(["open", url]);
            } else {
                cmd.arg(url);
            }
            if cmd.spawn().is_ok() {
                return true;
            }
        }
        false
    }
    #[cfg(target_os = "macos")]
    {
        quiet_open_cmd("open").arg(url).spawn().is_ok()
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        let _ = url;
        false
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GatewayInfo {
    pub gw: String,
    pub dev: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PinnedRouteRecord {
    pub server_ip: String,
    pub gw: String,
    pub dev: String,
}

pub fn which_bin(name: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    let exts: &[&str] = if cfg!(windows) {
        &["", ".exe", ".cmd", ".bat"]
    } else {
        &[""]
    };
    for dir in env::split_paths(&path_var) {
        for ext in exts {
            let cand = dir.join(format!("{name}{ext}"));
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

pub fn is_root_or_admin() -> bool {
    #[cfg(unix)]
    {
        // SAFETY: `geteuid` has no preconditions.
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(windows)]
    {
        win_ffi::is_current_process_elevated()
    }
}

pub fn query_windows_natt_rule() -> Option<u32> {
    #[cfg(windows)]
    {
        win_ffi::read_policy_agent_natt_rule()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

pub fn detect_host_os_label() -> String {
    if cfg!(target_os = "windows") {
        "Windows 11".to_string()
    } else if cfg!(target_os = "macos") {
        if host_matches_binary_isa() {
            "macOS (Apple Silicon)".to_string()
        } else if macos_has_arm64_cpu() {
            "macOS (Apple Silicon hardware; native ARM64 process required)".to_string()
        } else if cfg!(target_arch = "x86_64") {
            "macOS (Intel; unsupported)".to_string()
        } else {
            "macOS (unsupported host architecture)".to_string()
        }
    } else {
        if let Ok(os_rel) = fs::read_to_string("/etc/os-release") {
            for ln in os_rel.lines() {
                if let Some(val) = ln.strip_prefix("PRETTY_NAME=") {
                    return val.trim_matches('"').to_string();
                }
            }
        }
        "Linux".to_string()
    }
}

/// Native 64-bit `x86_64` or `aarch64`. Refuses 32-bit hosts and ISA emulation
/// (Windows-on-ARM x64).
pub fn assert_supported_native_host() -> Result<(), String> {
    if host_matches_binary_isa() {
        Ok(())
    } else if cfg!(target_os = "macos") {
        Err("VPN Gate Connect macOS packages require a native Apple Silicon (ARM64) process; Intel Macs and ISA emulation are not supported.".to_string())
    } else {
        Err(format!(
            "VPN Gate Connect desktop requires a native 64-bit {} process (x86_64 or ARM64). 32-bit hardware and ISA emulation (Windows-on-ARM x64) are not supported.",
            cpu_isa_label()
        ))
    }
}

pub fn cpu_isa_label() -> &'static str {
    if cfg!(target_arch = "aarch64") {
        "aarch64"
    } else {
        "x86_64"
    }
}

fn host_matches_binary_isa() -> bool {
    #[cfg(windows)]
    {
        #[cfg(target_arch = "x86_64")]
        {
            win_ffi::native_processor_is_amd64()
        }
        #[cfg(target_arch = "aarch64")]
        {
            win_ffi::native_processor_is_arm64()
        }
    }
    #[cfg(target_os = "macos")]
    {
        #[cfg(target_arch = "x86_64")]
        {
            // macOS packages are Apple-Silicon-only. In particular, do not accept a
            // native Intel x86_64 process merely because uname reports x86_64.
            false
        }
        #[cfg(target_arch = "aarch64")]
        {
            // Both checks are required. `uname` describes the process, while
            // `hw.optional.arm64` describes the hardware; a missing/failed sysctl must
            // not be bypassed by a process-reported architecture string.
            unix_uname_machine_is_aarch64() && macos_has_arm64_cpu()
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        #[cfg(target_arch = "x86_64")]
        {
            unix_uname_machine_is_x86_64()
        }
        #[cfg(target_arch = "aarch64")]
        {
            unix_uname_machine_is_aarch64()
        }
    }
    #[cfg(not(any(windows, unix)))]
    {
        false
    }
}

#[cfg(unix)]
fn unix_uname_machine() -> String {
    // SAFETY: `uname` fills a stack `utsname`; `machine` is a NUL-terminated C string.
    unsafe {
        let mut u: libc::utsname = std::mem::zeroed();
        if libc::uname(&mut u) != 0 {
            return String::new();
        }
        std::ffi::CStr::from_ptr(u.machine.as_ptr())
            .to_string_lossy()
            .to_ascii_lowercase()
    }
}

#[cfg(all(unix, target_arch = "x86_64"))]
fn unix_uname_machine_is_x86_64() -> bool {
    machine_is_x86_64(&unix_uname_machine())
}

#[cfg(all(unix, target_arch = "aarch64"))]
fn unix_uname_machine_is_aarch64() -> bool {
    machine_is_aarch64(&unix_uname_machine())
}

pub fn machine_is_x86_64(machine: &str) -> bool {
    matches!(machine, "x86_64" | "amd64")
}

pub fn machine_is_aarch64(machine: &str) -> bool {
    matches!(machine, "aarch64" | "arm64")
}

#[cfg(not(target_os = "macos"))]
fn macos_has_arm64_cpu() -> bool {
    false
}

#[cfg(target_os = "macos")]
fn macos_has_arm64_cpu() -> bool {
    let mut value: i32 = 0;
    let mut size = std::mem::size_of::<i32>() as libc::size_t;
    let Ok(name) = std::ffi::CString::new("hw.optional.arm64") else {
        return false;
    };
    // SAFETY: `sysctlbyname` writes an i32 into `value` when this key exists.
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            (&raw mut value).cast::<libc::c_void>(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    rc == 0 && value == 1
}

pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(unix)]
    {
        // SAFETY: signal 0 checks process existence without sending a signal.
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        if rc == 0 {
            return true;
        }
        std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
    #[cfg(windows)]
    {
        // SAFETY: Win32 `OpenProcess` + `GetExitCodeProcess` checks liveness with zero child process spawns.
        unsafe {
            let h = win_ffi::OpenProcess(win_ffi::PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return false;
            }
            let mut code: u32 = 0;
            let ok = win_ffi::GetExitCodeProcess(h, &mut code);
            let _ = win_ffi::CloseHandle(h);
            ok != 0 && code == win_ffi::STILL_ACTIVE
        }
    }
}

pub fn pid_matches_cmdline(pid: u32, needle: &str) -> bool {
    if !is_pid_alive(pid) {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(raw) = fs::read(format!("/proc/{pid}/cmdline")) {
            let text = String::from_utf8_lossy(&raw).to_ascii_lowercase();
            return text.contains(&needle.to_ascii_lowercase());
        }
        false
    }
    #[cfg(target_os = "macos")]
    {
        let pid_text = pid.to_string();
        let Ok(output) = quiet_cmd("ps")
            .args(["-p", pid_text.as_str(), "-o", "command="])
            .output()
        else {
            return false;
        };
        String::from_utf8_lossy(&output.stdout)
            .to_ascii_lowercase()
            .contains(&needle.to_ascii_lowercase())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = needle;
        true
    }
}

fn read_native_pid_record(path: &Path) -> Option<(u32, String)> {
    let text = fs::read_to_string(path).ok()?;
    let mut lines = text.lines();
    let pid = lines.next()?.trim().parse::<u32>().ok()?;
    let marker = lines.next().unwrap_or("").trim().to_string();
    Some((pid, marker))
}

fn pid_matches_executable(pid: u32, needle: &str) -> bool {
    if !is_pid_alive(pid) {
        return false;
    }
    #[cfg(windows)]
    {
        win_ffi::process_image_contains(pid, needle)
    }
    #[cfg(not(windows))]
    {
        pid_matches_cmdline(pid, needle)
    }
}

fn native_pid_matches(path: &Path, pid: u32, marker: &str, legacy_command_name: &str) -> bool {
    if !is_pid_alive(pid) {
        return false;
    }
    match read_native_pid_record(path) {
        Some((recorded_pid, recorded_marker))
            if recorded_pid == pid && recorded_marker == marker =>
        {
            // The new helpers deliberately have no legacy subcommand in argv. Check the
            // executable as well as the marker so a stale PID file cannot authorize
            // signaling an unrelated process after PID reuse on Unix.
            pid_matches_executable(pid, "vpngate")
        }
        // One-line PID files belong to the legacy _monitor/_ikev1 helpers.
        Some((_, recorded_marker)) if recorded_marker.is_empty() => {
            pid_matches_cmdline(pid, legacy_command_name)
        }
        _ => false,
    }
}

pub fn terminate_pid(pid: u32, force: bool) {
    if pid == 0 || pid == std::process::id() {
        return;
    }
    #[cfg(unix)]
    {
        let sig = if force { libc::SIGKILL } else { libc::SIGTERM };
        // SAFETY: sending SIGTERM/SIGKILL to verified PID.
        unsafe {
            let _ = libc::kill(pid as libc::pid_t, sig);
        }
    }
    #[cfg(windows)]
    {
        let mut args = vec!["/PID".to_string(), pid.to_string()];
        if force {
            args.insert(0, "/F".to_string());
        }
        let _ = quiet_cmd("taskkill")
            .args(&args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

pub fn get_running_monitor_pid(paths: &AppPaths) -> u32 {
    let Some((pid, _)) = read_native_pid_record(&paths.monitor_pid) else {
        return 0;
    };
    if pid != std::process::id()
        && native_pid_matches(
            &paths.monitor_pid,
            pid,
            crate::native::NATIVE_MONITOR_MARKER,
            "_monitor",
        )
    {
        pid
    } else {
        0
    }
}

pub fn get_running_openvpn_pid(paths: &AppPaths) -> u32 {
    let Ok(txt) = fs::read_to_string(&paths.ovpn_pid) else {
        return 0;
    };
    let Ok(pid) = txt.trim().parse::<u32>() else {
        return 0;
    };
    if pid != 0 && pid != std::process::id() && pid_matches_executable(pid, "openvpn") {
        pid
    } else {
        0
    }
}

pub fn stop_monitor_daemon(paths: &AppPaths) {
    let pid = get_running_monitor_pid(paths);
    if pid > 0 {
        terminate_pid(pid, false);
        for _ in 0..15 {
            if !is_pid_alive(pid) {
                break;
            }
            std::thread::sleep(Duration::from_millis(40));
        }
        if is_pid_alive(pid) {
            terminate_pid(pid, true);
        }
    }
    let _ = fs::remove_file(&paths.monitor_pid);
}

pub fn get_default_gateway() -> GatewayInfo {
    if cfg!(target_os = "linux") {
        if let Ok(out) = quiet_cmd("ip")
            .args(["-4", "route", "show", "default"])
            .output()
        {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                let dev = parts
                    .windows(2)
                    .find(|w| w[0] == "dev")
                    .map(|w| w[1])
                    .unwrap_or("");
                if dev.is_empty() || dev.starts_with("tun") || dev.starts_with("ppp") {
                    continue;
                }
                let gw = parts
                    .windows(2)
                    .find(|w| w[0] == "via")
                    .map(|w| w[1])
                    .unwrap_or("");
                return GatewayInfo {
                    gw: gw.to_string(),
                    dev: dev.to_string(),
                };
            }
        }
    } else if cfg!(target_os = "macos")
        && let Ok(out) = quiet_cmd("route")
            .args(["-n", "get", "default"])
            .output()
    {
        let mut gw = String::new();
        let mut dev = String::new();
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let line = line.trim();
            if let Some(value) = line.strip_prefix("gateway:") {
                gw = value.trim().to_string();
            } else if let Some(value) = line.strip_prefix("interface:") {
                dev = value.trim().to_string();
            }
        }
        if !dev.is_empty() && !dev.starts_with("utun") && !dev.starts_with("ppp") {
            return GatewayInfo { gw, dev };
        }
    } else if cfg!(target_os = "windows")
        && let Ok(out) = quiet_cmd("powershell")
            .args([
                "-NoProfile",
                "-Command",
                "Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1 -ExpandProperty NextHop",
            ])
            .output()
    {
        let gw = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !gw.is_empty() && gw != "0.0.0.0" {
            return GatewayInfo {
                gw,
                dev: "Ethernet/Wi-Fi".to_string(),
            };
        }
    }
    GatewayInfo::default()
}

fn query_linux_ifaces(prefixes: &[&str]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    if cfg!(target_os = "linux")
        && let Ok(out) = quiet_cmd("ip").args(["-4", "-o", "addr", "show"]).output()
    {
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 4 {
                let dev = parts[1];
                if prefixes.iter().any(|p| dev.starts_with(p))
                    && let Some(ip_part) = parts
                        .windows(2)
                        .find(|w| w[0] == "inet")
                        .map(|w| w[1].split('/').next().unwrap_or(""))
                    && !ip_part.is_empty()
                {
                    map.insert(dev.to_string(), ip_part.to_string());
                }
            }
        }
    }
    map
}

pub fn get_ppp_interfaces() -> BTreeMap<String, String> {
    if cfg!(target_os = "windows") {
        let mut map = BTreeMap::new();
        if let Ok(out) = quiet_cmd("rasdial").output() {
            let txt = String::from_utf8_lossy(&out.stdout);
            if txt.contains(WIN_VPN_PROFILE_NAME) {
                map.insert(WIN_VPN_PROFILE_NAME.to_string(), "connected".to_string());
            }
        }
        return map;
    }
    if cfg!(target_os = "macos") {
        return query_macos_ifaces(&["ppp"]);
    }
    query_linux_ifaces(&["ppp"])
}

pub fn get_tun_interfaces() -> BTreeMap<String, String> {
    if cfg!(target_os = "macos") {
        return query_macos_ifaces(&["utun", "tun", "tap"]);
    }
    query_linux_ifaces(&["tun", "tap"])
}

fn query_macos_ifaces(prefixes: &[&str]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let Ok(output) = quiet_cmd("ifconfig").output() else {
        return map;
    };
    let mut current = String::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        if !line.starts_with('\t') && !line.starts_with(' ') {
            if let Some((name, _)) = line.split_once(':') {
                current = name.to_string();
            }
        } else if prefixes.iter().any(|prefix| current.starts_with(prefix))
            && let Some(address) = line.trim().strip_prefix("inet ")
            && let Some(ip) = address.split_whitespace().next()
        {
            map.insert(current.clone(), ip.to_string());
        }
    }
    map
}

pub fn prune_stale_state_if_dead(paths: &AppPaths) {
    if !paths.active_state.exists()
        || get_running_monitor_pid(paths) > 0
        || get_running_openvpn_pid(paths) > 0
    {
        return;
    }
    if let Some(st) = read_json_opt::<ActiveSessionState>(&paths.active_state)
        && st.status == "reconnecting"
    {
        return;
    }
    if !get_ppp_interfaces().is_empty() || !get_tun_interfaces().is_empty() {
        return;
    }
    if cfg!(target_os = "linux")
        && which_bin("nmcli").is_some()
        && let Ok(out) = quiet_cmd("nmcli")
            .args(["-t", "-f", "NAME", "connection", "show", "--active"])
            .output()
        && String::from_utf8_lossy(&out.stdout)
            .lines()
            .any(|l| l.trim().starts_with(NM_PROFILE_PREFIX))
    {
        return;
    }
    let _ = fs::remove_file(&paths.active_state);
    // The recorded session is dead and no tunnel interface survives, so any VPN Gate
    // L2TP/OpenVPN profile still on disk is residue from a crashed run.
    let _ = purge_vpn_profile_files(paths);
}

pub fn find_openvpn_bin() -> Option<PathBuf> {
    if let Some(p) = which_bin("openvpn") {
        return Some(p);
    }
    if cfg!(target_os = "windows") {
        for cand in [
            r"C:\Program Files\OpenVPN\bin\openvpn.exe",
            r"C:\Program Files (x86)\OpenVPN\bin\openvpn.exe",
        ] {
            let p = PathBuf::from(cand);
            if p.is_file() {
                return Some(p);
            }
        }
    } else {
        for cand in [
            "/usr/sbin/openvpn",
            "/sbin/openvpn",
            "/usr/local/sbin/openvpn",
            "/opt/homebrew/bin/openvpn",
            "/usr/local/bin/openvpn",
            "/opt/homebrew/sbin/openvpn",
        ] {
            let p = PathBuf::from(cand);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

/// Returns `true` when an OpenVPN attempt failed because of this host rather than the relay.
///
/// A missing `openvpn` executable, a failed spawn, or an unwritable cache directory says
/// nothing about the volunteer server. Those failures used to write a 30-minute relay penalty
/// for every OpenVPN relay — and most VPN Gate relays are OpenVPN-only — so the pool looked
/// completely unreachable even after the local problem was fixed.
fn is_local_environment_failure(error: &str) -> bool {
    let low = error.to_ascii_lowercase();
    low.contains("openvpn binary")
        || low.contains("openvpn error:")
        || low.contains("openvpn --daemon exited with error")
        || low.contains("permission denied")
        || low.contains("read-only file system")
        || low.contains("no space left on device")
}

fn parse_openvpn_version(line: &str) -> Option<(u32, u32)> {
    line.split_whitespace().find_map(|token| {
        let mut parts = token.split('.');
        let major = parts.next()?.parse().ok()?;
        let minor = parts.next()?.parse().ok()?;
        Some((major, minor))
    })
}

pub fn detect_openvpn_compat(ovpn_bin: &Path) -> OpenVpnCompat {
    let Ok(out) = quiet_cmd(ovpn_bin).arg("--version").output() else {
        return OpenVpnCompat::OpenVpn26;
    };
    let line = String::from_utf8_lossy(&out.stdout);
    let first = line.lines().next().unwrap_or("");
    match parse_openvpn_version(first) {
        Some((2, minor)) if minor >= 6 => OpenVpnCompat::OpenVpn26,
        Some((2, 5)) => OpenVpnCompat::OpenVpn25,
        Some((2, _)) => OpenVpnCompat::OpenVpn24,
        _ => OpenVpnCompat::OpenVpn26,
    }
}

fn openvpn_version_at_least_26(ovpn_bin: &Path) -> bool {
    let Ok(out) = quiet_cmd(ovpn_bin).arg("--version").output() else {
        return false;
    };
    let line = String::from_utf8_lossy(&out.stdout);
    let first = line.lines().next().unwrap_or("");
    parse_openvpn_version(first)
        .is_some_and(|(major, minor)| major > 2 || (major == 2 && minor >= 6))
}

fn manage_linux_l2tp_firewall(enable: bool) {
    if !cfg!(target_os = "linux") || !is_root_or_admin() {
        return;
    }

    // Prefer native nftables first (preserves pure single-backend nftables on Kali Linux!)
    if which_bin("nft").is_some() {
        let mut used_nft = false;
        for chain in ["input", "output"] {
            let Ok(out) = quiet_cmd("nft")
                .args(["-a", "list", "chain", "inet", "filter", chain])
                .output()
            else {
                continue;
            };
            if !out.status.success() {
                continue;
            }
            used_nft = true;
            let chain_txt = String::from_utf8_lossy(&out.stdout);
            for ln in chain_txt.lines() {
                if ln.contains(NFT_COMMENT_TAG)
                    && let Some((_, handle_str)) = ln.rsplit_once("# handle ")
                    && let Ok(h) = handle_str.trim().parse::<u64>()
                {
                    let _ = quiet_cmd("nft")
                        .args([
                            "delete",
                            "rule",
                            "inet",
                            "filter",
                            chain,
                            "handle",
                            &h.to_string(),
                        ])
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status();
                }
            }
            if enable {
                let rules: &[&str] = if chain == "input" {
                    &[
                        r#"iifname "ppp*" accept comment "vpngate-l2tp""#,
                        r#"iifname "tun*" accept comment "vpngate-l2tp""#,
                        r#"meta secpath exists accept comment "vpngate-l2tp""#,
                    ]
                } else {
                    &[
                        r#"oifname "ppp*" accept comment "vpngate-l2tp""#,
                        r#"oifname "tun*" accept comment "vpngate-l2tp""#,
                    ]
                };
                for rule_expr in rules {
                    let mut args = vec!["insert", "rule", "inet", "filter", chain];
                    args.extend(rule_expr.split_whitespace());
                    let _ = quiet_cmd("nft")
                        .args(&args)
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status();
                }
            }
        }
        if used_nft {
            return;
        }
    }

    // Fallback to iptables only on distros without an active `inet filter` nftables table
    if which_bin("iptables").is_some() {
        let specs: &[(&str, &[&str])] = &[
            (
                "INPUT",
                &[
                    "-m",
                    "policy",
                    "--dir",
                    "in",
                    "--pol",
                    "ipsec",
                    "-m",
                    "comment",
                    "--comment",
                    NFT_COMMENT_TAG,
                    "-j",
                    "ACCEPT",
                ],
            ),
            (
                "INPUT",
                &[
                    "-i",
                    "ppp+",
                    "-m",
                    "comment",
                    "--comment",
                    NFT_COMMENT_TAG,
                    "-j",
                    "ACCEPT",
                ],
            ),
            (
                "INPUT",
                &[
                    "-i",
                    "tun+",
                    "-m",
                    "comment",
                    "--comment",
                    NFT_COMMENT_TAG,
                    "-j",
                    "ACCEPT",
                ],
            ),
            (
                "OUTPUT",
                &[
                    "-o",
                    "tun+",
                    "-m",
                    "comment",
                    "--comment",
                    NFT_COMMENT_TAG,
                    "-j",
                    "ACCEPT",
                ],
            ),
            (
                "OUTPUT",
                &[
                    "-o",
                    "ppp+",
                    "-m",
                    "comment",
                    "--comment",
                    NFT_COMMENT_TAG,
                    "-j",
                    "ACCEPT",
                ],
            ),
        ];
        for (chain, spec) in specs {
            if enable {
                let mut chk = vec!["-C", *chain];
                chk.extend_from_slice(spec);
                if quiet_cmd("iptables")
                    .args(&chk)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .map(|s| !s.success())
                    .unwrap_or(true)
                {
                    let mut ins = vec!["-I", *chain, "1"];
                    ins.extend_from_slice(spec);
                    let _ = quiet_cmd("iptables")
                        .args(&ins)
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status();
                }
            } else {
                let mut del = vec!["-D", *chain];
                del.extend_from_slice(spec);
                while quiet_cmd("iptables")
                    .args(&del)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false)
                {}
            }
        }
    }
}

fn snapshot_and_apply_linux_sysctls(paths: &AppPaths, _l2tp_mode: bool) {
    if !cfg!(target_os = "linux") || !is_root_or_admin() {
        return;
    }
    let keys = [
        ("net.ipv6.conf.all.disable_ipv6", "1"),
        ("net.ipv6.conf.default.disable_ipv6", "1"),
        ("net.ipv6.conf.lo.disable_ipv6", "0"),
        // Loose reverse-path so tun/ppp replies are not dropped (OpenVPN and L2TP).
        ("net.ipv4.conf.all.rp_filter", "2"),
        ("net.ipv4.conf.default.rp_filter", "2"),
    ];

    let mut snap: BTreeMap<String, String> =
        read_json_opt(&paths.sysctl_backup).unwrap_or_default();
    for (k, val) in keys {
        let proc_p = PathBuf::from("/proc/sys").join(k.replace('.', "/"));
        if !snap.contains_key(k)
            && let Ok(cur) = fs::read_to_string(&proc_p)
        {
            snap.insert(k.to_string(), cur.trim().to_string());
        }
        let _ = fs::write(&proc_p, format!("{val}\n"));
    }
    let _ = atomic_write_json(&paths.sysctl_backup, &snap);
}

/// Checks whether the running Linux kernel supports `/dev/ppp` + `XFRM ESP` (`CONFIG_INET_ESP` & `CONFIG_PPP`),
/// proactively loading modular `xfrm_user`, `esp4`, `ppp_generic`, and `l2tp_ppp` when running as root.
pub fn probe_linux_l2tp_kernel_support() -> std::result::Result<(), String> {
    if !cfg!(target_os = "linux") {
        return Ok(());
    }
    if is_root_or_admin() {
        let modprobe_bin = which_bin("modprobe").or_else(|| {
            ["/sbin/modprobe", "/usr/sbin/modprobe"]
                .into_iter()
                .map(PathBuf::from)
                .find(|p| p.is_file())
        });
        if let Some(mp) = modprobe_bin {
            for m in ["xfrm_user", "esp4", "ppp_generic", "l2tp_ppp"] {
                let _ = quiet_cmd(&mp)
                    .arg(m)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }
    }

    // Inspect `/proc/config.gz` if exposed (common on custom/WSL2/microVM kernels without loadable modules)
    if Path::new("/proc/config.gz").is_file()
        && let Ok(out) = quiet_cmd("gzip").args(["-dc", "/proc/config.gz"]).output()
        && out.status.success()
    {
        let cfg_txt = String::from_utf8_lossy(&out.stdout);
        let has_esp =
            cfg_txt.contains("CONFIG_INET_ESP=y") || cfg_txt.contains("CONFIG_INET_ESP=m");
        let has_ppp = cfg_txt.contains("CONFIG_PPP=y") || cfg_txt.contains("CONFIG_PPP=m");
        if !has_esp || !has_ppp {
            return Err(
                "kernel lacks CONFIG_INET_ESP / CONFIG_PPP (OpenVPN Auto fallback active)"
                    .to_string(),
            );
        }
    }

    if is_root_or_admin() && !Path::new("/dev/ppp").exists() {
        return Err("`/dev/ppp` character device unavailable on this kernel".to_string());
    }
    Ok(())
}

fn collect_linux_connection_dns(dev: &str) -> Vec<String> {
    let mut out = Vec::new();
    if which_bin("resolvectl").is_some()
        && let Ok(o) = quiet_cmd("resolvectl").args(["dns", dev]).output()
    {
        out.extend(parse_resolvectl_dns_output(&String::from_utf8_lossy(
            &o.stdout,
        )));
    }
    for p in [
        "/etc/ppp/resolv.conf",
        "/var/run/ppp/resolv.conf",
        "/run/ppp/resolv.conf",
    ] {
        if let Ok(txt) = fs::read_to_string(p) {
            out.extend(parse_nameserver_file(&txt));
        }
    }
    out
}

/// Sets tunnel DNS to connection-pushed resolvers plus Cloudflare/Google (or `--dns`).
fn apply_linux_tunnel_dns(
    paths: &AppPaths,
    dev: &str,
    aid_dns: &[String],
    extra_connection: &[String],
) {
    if !cfg!(target_os = "linux") || !is_root_or_admin() {
        return;
    }
    let mut connection = collect_linux_connection_dns(dev);
    connection.extend(extra_connection.iter().cloned());
    let dns_servers = merge_connection_and_aid_dns(&connection, aid_dns);
    if dns_servers.is_empty() {
        return;
    }

    let mut resolved_handled = false;
    let resolv_path = Path::new("/etc/resolv.conf");
    let is_systemd_symlink = fs::read_link(resolv_path)
        .ok()
        .map(|target| target.to_string_lossy().contains("systemd"))
        .unwrap_or(false);

    if which_bin("resolvectl").is_some() {
        let mut args = vec!["dns".to_string(), dev.to_string()];
        args.extend(dns_servers.iter().cloned());
        let ok_dns = quiet_cmd("resolvectl")
            .args(&args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        // Do not `resolvectl domain ~.` — that locks every query to this link.
        // Aid resolvers (Cloudflare/Google) sit beside relay-pushed DNS.
        if ok_dns && is_systemd_symlink {
            resolved_handled = true;
        }
    }

    if !resolved_handled && resolv_path.exists() && !resolv_path.is_symlink() {
        if !paths.l2tp_resolv_bak.exists() {
            let _ = fs::copy(resolv_path, &paths.l2tp_resolv_bak);
            fix_owner(&paths.l2tp_resolv_bak);
        }
        let mut body =
            String::from("# Managed by vpngate — original backed up to resolv.conf.bak\n");
        for ns in dns_servers {
            let trimmed = ns.trim();
            if !trimmed.is_empty() {
                body.push_str(&format!("nameserver {trimmed}\n"));
            }
        }
        let _ = fs::write(resolv_path, body);
    }
}

fn restore_linux_sysctls(paths: &AppPaths) {
    if !cfg!(target_os = "linux") || !is_root_or_admin() || !paths.sysctl_backup.exists() {
        return;
    }
    if let Some(snap) = read_json_opt::<BTreeMap<String, String>>(&paths.sysctl_backup) {
        for (k, v) in snap {
            let proc_p = PathBuf::from("/proc/sys").join(k.replace('.', "/"));
            let _ = fs::write(&proc_p, format!("{v}\n"));
        }
    }
    let _ = fs::remove_file(&paths.sysctl_backup);
}

fn stop_ikev1_daemon_and_xfrm(paths: &AppPaths) {
    if let Some((pid, _)) = read_native_pid_record(&paths.ikev1_pid)
        && native_pid_matches(
            &paths.ikev1_pid,
            pid,
            crate::native::NATIVE_IKEV1_MARKER,
            "_ikev1",
        )
    {
        terminate_pid(pid, false);
        for _ in 0..16 {
            if !is_pid_alive(pid) {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        if is_pid_alive(pid) {
            terminate_pid(pid, true);
        }
    }
    let _ = fs::remove_file(&paths.ikev1_pid);

    if cfg!(target_os = "linux") && is_root_or_admin() && which_bin("ip").is_some() {
        let _ = quiet_cmd("ip")
            .args(["xfrm", "policy", "deleteall", "priority", "1701"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = quiet_cmd("ip")
            .args(["xfrm", "state", "deleteall", "reqid", VPNGATE_XFRM_REQID])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = fs::remove_file(&paths.ikev1_state);
}

/// Deletes every VPN Gate L2TP / OpenVPN profile artefact from the app cache.
///
/// A disconnect must leave the device without a VPN Gate profile: the patched `.ovpn`
/// config and the OpenVPN log are both removed, and a file the OS still holds open is
/// reported instead of being silently kept.
fn purge_cached_vpn_profiles(
    paths: &AppPaths,
    quiet: bool,
    on_progress: &mut impl FnMut(ProgressEvent),
) {
    let removed = purge_vpn_profile_files(paths);
    if !quiet {
        for path in &removed {
            on_progress(ProgressEvent::Info(format!(
                "Removing VPN Gate profile artefact: {}",
                path.display()
            )));
        }
    }
    let residue = find_vpn_profile_residue(paths);
    if !residue.is_empty() {
        let listing = residue
            .iter()
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        on_progress(ProgressEvent::Warn(format!(
            "VPN Gate profile residue is still on disk ({} file(s)): {listing}. \
             Close any program holding it open and run `vpngate disconnect` again.",
            residue.len()
        )));
    }
}

/// Removes the Windows native L2TP connection object after rasdial disconnect.
///
/// `Remove-VpnConnection` drops the RAS phonebook entry (which stores the relay address and
/// the VPN Gate PSK), and the credential-manager sweeps delete anything a previous release
/// cached with `-RememberCredential`, so no L2TP profile or credential survives a disconnect.
fn purge_windows_l2tp_profile(quiet: bool, on_progress: &mut impl FnMut(ProgressEvent)) {
    if !cfg!(target_os = "windows") {
        return;
    }
    if !quiet {
        on_progress(ProgressEvent::Info(format!(
            "Removing Windows L2TP profile '{WIN_VPN_PROFILE_NAME}' and its saved credentials ..."
        )));
    }
    let ps = format!(
        "foreach ($scope in @($false, $true)) {{ \
           Get-VpnConnection -Name '{WIN_VPN_PROFILE_NAME}' -AllUserConnection:$scope -ErrorAction SilentlyContinue \
             | Remove-VpnConnection -Force -AllUserConnection:$scope -ErrorAction SilentlyContinue \
         }}"
    );
    let _ = quiet_cmd("powershell")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &ps])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    for target in [
        WIN_VPN_PROFILE_NAME.to_string(),
        format!("Domain:target={WIN_VPN_PROFILE_NAME}"),
        format!("RasCredentials:target={WIN_VPN_PROFILE_NAME}"),
    ] {
        let _ = quiet_cmd("cmdkey")
            .arg(format!("/delete:{target}"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// Tears down any active or partial VPN session silently.
pub fn cleanup_existing_vpn(paths: &AppPaths, full_teardown: bool, stop_monitor: bool) {
    cleanup_existing_vpn_with_progress(paths, full_teardown, stop_monitor, true, |_| {});
}

/// Tears down any active or partial VPN session and restores routes, DNS, firewall, and sysctls.
pub fn cleanup_existing_vpn_with_progress(
    paths: &AppPaths,
    full_teardown: bool,
    stop_monitor: bool,
    quiet: bool,
    mut on_progress: impl FnMut(ProgressEvent),
) {
    let _ = paths.ensure_dirs();
    if stop_monitor {
        let mon_pid = get_running_monitor_pid(paths);
        if mon_pid > 0 && !quiet {
            on_progress(ProgressEvent::Info(format!(
                "Stopping Auto-Reconnect Watchdog (PID {mon_pid}) ..."
            )));
        }
        stop_monitor_daemon(paths);
    }
    let _ = fs::remove_file(&paths.active_state);

    if cfg!(target_os = "windows") {
        if let Ok(txt) = fs::read_to_string(&paths.ovpn_pid)
            && let Ok(pid) = txt.trim().parse::<u32>()
        {
            if !quiet {
                on_progress(ProgressEvent::Info(format!(
                    "Stopping OpenVPN process (PID {pid}) ..."
                )));
            }
            terminate_pid(pid, true);
        }
        let _ = fs::remove_file(&paths.ovpn_pid);
        if !quiet {
            on_progress(ProgressEvent::Info(format!(
                "Disconnecting Windows RAS profile '{WIN_VPN_PROFILE_NAME}' ..."
            )));
        }
        let _ = quiet_cmd("rasdial")
            .args([WIN_VPN_PROFILE_NAME, "/DISCONNECT"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        purge_windows_l2tp_profile(quiet, &mut on_progress);
        if let Some(rt) = read_json_opt::<PinnedRouteRecord>(&paths.l2tp_route) {
            let _ = quiet_cmd("route")
                .args(["delete", &rt.server_ip])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            let _ = fs::remove_file(&paths.l2tp_route);
        }
        purge_cached_vpn_profiles(paths, quiet, &mut on_progress);
        return;
    }

    // NetworkManager profiles on Linux
    if cfg!(target_os = "linux")
        && which_bin("nmcli").is_some()
        && let Ok(out) = quiet_cmd("nmcli")
            .args(["-t", "-f", "UUID,NAME,TYPE", "connection", "show"])
            .output()
    {
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() >= 3 && parts[1].starts_with(NM_PROFILE_PREFIX) {
                let uuid = parts[0];
                let name = parts[1];
                if !quiet {
                    on_progress(ProgressEvent::Info(format!(
                        "Removing NetworkManager VPN profile: {name}"
                    )));
                }
                let _ = quiet_cmd("nmcli")
                    .args(["--wait", "5", "connection", "down", "uuid", uuid])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                let _ = quiet_cmd("nmcli")
                    .args(["connection", "delete", "uuid", uuid])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }
    }

    // In-process native OVPN engine pump loops.
    #[cfg(target_os = "linux")]
    stop_native_ovpn_tunnels();

    // Standalone OpenVPN daemon
    if let Ok(txt) = fs::read_to_string(&paths.ovpn_pid)
        && let Ok(pid) = txt.trim().parse::<u32>()
        && pid_matches_executable(pid, "openvpn")
    {
        if !quiet {
            on_progress(ProgressEvent::Info(format!(
                "Stopping OpenVPN daemon (PID {pid}) ..."
            )));
        }
        terminate_pid(pid, false);
        std::thread::sleep(Duration::from_millis(400));
    }
    let _ = fs::remove_file(&paths.ovpn_pid);
    purge_cached_vpn_profiles(paths, quiet, &mut on_progress);

    if cfg!(target_os = "linux") && is_root_or_admin() {
        if paths.l2tp_resolv_bak.exists() {
            let resolv = Path::new("/etc/resolv.conf");
            if !resolv.is_symlink() {
                let _ = fs::copy(&paths.l2tp_resolv_bak, resolv);
            }
            let _ = fs::remove_file(&paths.l2tp_resolv_bak);
        }

        let xl_pid_file = paths.l2tp_run_dir.join("xl2tpd.pid");
        if let Ok(txt) = fs::read_to_string(&xl_pid_file)
            && let Ok(pid) = txt.trim().parse::<u32>()
            && pid_matches_cmdline(pid, "xl2tpd")
        {
            if !quiet {
                on_progress(ProgressEvent::Info(format!(
                    "Stopping xl2tpd daemon (PID {pid}) ..."
                )));
            }
            terminate_pid(pid, false);
            std::thread::sleep(Duration::from_millis(250));
        }
        let _ = quiet_cmd("pkill")
            .args(["-9", "-x", "xl2tpd"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();

        if !quiet && (paths.ikev1_pid.exists() || paths.ikev1_state.exists()) {
            on_progress(ProgressEvent::Info(
                "Stopping built-in IKEv1/XFRM daemon & flushing kernel XFRM rules ...".to_string(),
            ));
        }
        stop_ikev1_daemon_and_xfrm(paths);

        if let Some(rt) = read_json_opt::<PinnedRouteRecord>(&paths.l2tp_route) {
            if cfg!(target_os = "linux") {
                let _ = quiet_cmd("ip")
                    .args(["-4", "route", "del", &format!("{}/32", rt.server_ip)])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
            let _ = fs::remove_file(&paths.l2tp_route);
        }
        // L2TP scratch files carry the VPN Gate credentials (`ppp-options`) and the relay
        // endpoint (`xl2tpd.conf`); they go before the (now idle) run directory is dropped.
        let _ = purge_l2tp_scratch_files(paths);
        let _ = fs::remove_dir_all(&paths.l2tp_run_dir);

        if full_teardown {
            manage_linux_l2tp_firewall(false);
            restore_linux_sysctls(paths);
        }
    }
}

/// Connects Linux L2TP/IPsec using the native pure-Rust IKEv1 helper, kernel XFRM, and `xl2tpd`.
pub async fn connect_l2tp_linux_builtin(
    paths: &AppPaths,
    server: &VpnServer,
    dns_servers: &[String],
    timeout_secs: u64,
    mut on_progress: impl FnMut(ProgressEvent),
) -> std::result::Result<String, String> {
    probe_linux_l2tp_kernel_support()?;

    let xl2tpd_bin = which_bin("xl2tpd")
        .or_else(|| {
            let p = PathBuf::from("/usr/sbin/xl2tpd");
            p.is_file().then_some(p)
        })
        .ok_or("`xl2tpd` not installed (`sudo apt install -y xl2tpd ppp`)")?;

    let gw = get_default_gateway();
    if gw.dev.is_empty() {
        return Err("No active physical IPv4 default gateway detected".to_string());
    }

    snapshot_and_apply_linux_sysctls(paths, true);
    manage_linux_l2tp_firewall(true);

    // Stop any conflicting system-wide L2TP/IKE daemons
    for svc in ["xl2tpd.service", "strongswan.service", "ipsec.service"] {
        let _ = quiet_cmd("systemctl")
            .args(["stop", svc])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    stop_ikev1_daemon_and_xfrm(paths);
    ensure_dir(&paths.l2tp_run_dir).map_err(|e| e.to_string())?;

    // Pin /32 route to VPN server via physical gateway
    let mut rt_args = vec![
        "-4".to_string(),
        "route".to_string(),
        "replace".to_string(),
        format!("{}/32", server.ip),
    ];
    if !gw.gw.is_empty() {
        rt_args.push("via".to_string());
        rt_args.push(gw.gw.clone());
    }
    rt_args.push("dev".to_string());
    rt_args.push(gw.dev.clone());
    let _ = quiet_cmd("ip")
        .args(&rt_args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = atomic_write_json(
        &paths.l2tp_route,
        &PinnedRouteRecord {
            server_ip: server.ip.clone(),
            gw: gw.gw,
            dev: gw.dev,
        },
    );

    let before_ppp = get_ppp_interfaces();

    // Spawn the native IKEv1 helper without the legacy command-line protocol.
    // Detached + console-hidden: the daemon outlives the GUI and must never allocate a
    // console window (which would flash and linger behind the desktop app).
    let _ = fs::remove_file(&paths.ikev1_state);
    let self_exe = env::current_exe().map_err(|e| e.to_string())?;
    let mut ike_child = quiet_detached_cmd(self_exe)
        .env_remove(crate::native::NATIVE_MONITOR_ENV)
        .env(crate::native::NATIVE_IKEV1_SERVER_ENV, &server.ip)
        .env(crate::native::NATIVE_IKEV1_STATE_ENV, &paths.ikev1_state)
        .env("VPNGATE_CACHE_DIR", &paths.cache_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("Failed spawning native IKEv1 daemon: {e}"))?;
    let _ = write_file_no_follow(
        &paths.ikev1_pid,
        format!(
            "{}\n{}\n",
            ike_child.id(),
            crate::native::NATIVE_IKEV1_MARKER
        )
        .as_bytes(),
        0o600,
    );
    fix_owner(&paths.ikev1_pid);

    // Wait up to 9s for Phase 1 + Quick Mode + XFRM SA installation (with live 100ms spinner)
    let total_max = timeout_secs.max(14) + 9;
    let started_all = Instant::now();
    let mut tick = 0usize;
    let ike_deadline = Instant::now() + Duration::from_secs(9);
    let mut ike_ready = false;
    while Instant::now() < ike_deadline {
        if let Some(st) = read_json_opt::<Ikev1StateInfo>(&paths.ikev1_state) {
            if st.status == "ready" {
                ike_ready = true;
                break;
            } else if st.status == "error" {
                on_progress(ProgressEvent::ClearTransient);
                let _ = ike_child.kill();
                stop_ikev1_daemon_and_xfrm(paths);
                return Err(format!("IKEv1 negotiation failed: {}", st.error));
            }
        }
        if ike_child.try_wait().ok().flatten().is_some() {
            break;
        }
        if tick.is_multiple_of(2) {
            on_progress(ProgressEvent::Transient {
                stage: "L2TP/IPsec handshake (IKEv1 Phase 1 & Quick Mode XFRM)".to_string(),
                elapsed_secs: started_all.elapsed().as_secs(),
                max_secs: total_max,
                tick: tick / 2,
            });
        }
        tick += 1;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if !ike_ready {
        on_progress(ProgressEvent::ClearTransient);
        let _ = ike_child.kill();
        stop_ikev1_daemon_and_xfrm(paths);
        return Err("IKEv1 Phase 1/2 timed out before XFRM installation".to_string());
    }

    // Write isolated ppp-options + xl2tpd.conf and dial L2TP over XFRM-protected UDP 1701
    let ppp_opts = paths.l2tp_run_dir.join("ppp-options");
    let pppd_log = paths.l2tp_run_dir.join("pppd.log");
    let _ = fs::remove_file(&pppd_log);
    write_file_no_follow(
        &ppp_opts,
        format!(
            "ipcp-accept-local\nipcp-accept-remote\nnoccp\nnoauth\nlcp-echo-interval 30\nlcp-echo-failure 4\nconnect-delay 2000\nmtu 1400\nmru 1400\nnodefaultroute\nusepeerdns\nrefuse-eap\nname \"vpn\"\npassword \"vpn\"\nlogfile {}\n",
            pppd_log.display()
        )
        .as_bytes(),
        0o600,
    )
    .map_err(|e| e.to_string())?;

    let xl_conf = paths.l2tp_run_dir.join("xl2tpd.conf");
    let xl_pid = paths.l2tp_run_dir.join("xl2tpd.pid");
    let xl_ctl = paths.l2tp_run_dir.join("xl2tpd-control");
    write_file_no_follow(
        &xl_conf,
        format!(
            "[global]\nport = 1701\naccess control = no\n\n[lac l2tp]\nlns = {}\nppp debug = yes\npppoptfile = {}\nautodial = yes\nredial = no\ntunnel rws = 8\ntx bps = 100000000\nrx bps = 100000000\n",
            server.ip,
            ppp_opts.display()
        )
        .as_bytes(),
        0o600,
    )
    .map_err(|e| e.to_string())?;

    let xl_status = quiet_detached_cmd(xl2tpd_bin)
        .arg("-c")
        .arg(&xl_conf)
        .arg("-p")
        .arg(&xl_pid)
        .arg("-C")
        .arg(&xl_ctl)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| {
            on_progress(ProgressEvent::ClearTransient);
            format!("Failed starting xl2tpd: {e}")
        })?;
    if !xl_status.success() {
        on_progress(ProgressEvent::ClearTransient);
        stop_ikev1_daemon_and_xfrm(paths);
        return Err("xl2tpd exited immediately with non-zero status".to_string());
    }

    let ppp_deadline = Instant::now() + Duration::from_secs(timeout_secs.max(14));
    let mut ppp_dev = String::new();
    while Instant::now() < ppp_deadline {
        let cur = get_ppp_interfaces();
        if let Some(new_d) = cur.keys().find(|d| !before_ppp.contains_key(*d)) {
            ppp_dev = new_d.clone();
            break;
        }
        let mut ppp_stage = "dialing xl2tpd L2TP/PPP";
        if let Ok(log_txt) = fs::read_to_string(&pppd_log) {
            let low = log_txt.to_ascii_lowercase();
            if low.contains("authentication failed")
                || low.contains("connection terminated")
                || low.contains("modem hangup")
            {
                break;
            }
            if low.contains("chap authentication succeeded") || low.contains("sent [ipcp") {
                ppp_stage = "negotiating PPP IPCP IPv4 lease";
            } else if low.contains("using interface ppp") {
                ppp_stage = "authenticating PPP session";
            }
        }
        if tick.is_multiple_of(2) {
            on_progress(ProgressEvent::Transient {
                stage: format!("L2TP/IPsec handshake ({ppp_stage})"),
                elapsed_secs: started_all.elapsed().as_secs(),
                max_secs: total_max,
                tick: tick / 2,
            });
        }
        tick += 1;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    on_progress(ProgressEvent::ClearTransient);

    if ppp_dev.is_empty() {
        let _ = quiet_cmd("pkill")
            .args(["-9", "-x", "xl2tpd"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        stop_ikev1_daemon_and_xfrm(paths);
        return Err("L2TP/PPP timed out waiting for pppX interface".to_string());
    }

    // Install split-default routes (0.0.0.0/1 + 128.0.0.0/1) & merge PPP DNS + Cloudflare/Google
    for cidr in ["0.0.0.0/1", "128.0.0.0/1"] {
        let _ = quiet_cmd("ip")
            .args(["-4", "route", "replace", cidr, "dev", &ppp_dev])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    apply_linux_tunnel_dns(paths, &ppp_dev, dns_servers, &[]);

    Ok(ppp_dev)
}

/// Connects Windows 11 Native L2TP/IPsec (`RASMAN`/`IKEEXT`, `PSK = 'vpn'`, zero IKEv2).
pub async fn connect_l2tp_windows(
    paths: &AppPaths,
    server: &VpnServer,
    dns_servers: &[String],
    timeout_secs: u64,
    mut on_progress: impl FnMut(ProgressEvent),
) -> std::result::Result<String, String> {
    let gw = get_default_gateway();
    if !gw.gw.is_empty() {
        let _ = quiet_cmd("route")
            .args([
                "add",
                &server.ip,
                "mask",
                "255.255.255.255",
                &gw.gw,
                "metric",
                "5",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = atomic_write_json(
            &paths.l2tp_route,
            &PinnedRouteRecord {
                server_ip: server.ip.clone(),
                gw: gw.gw,
                dev: gw.dev,
            },
        );
    }

    let _ = quiet_cmd("rasdial")
        .args([WIN_VPN_PROFILE_NAME, "/DISCONNECT"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    let ps_script = format!(
        "$pol = 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\PolicyAgent'; \
         $cur = (Get-ItemProperty -Path $pol -Name 'AssumeUDPEncapsulationContextOnSendRule' -ErrorAction SilentlyContinue).AssumeUDPEncapsulationContextOnSendRule; \
         if ($cur -ne 2) {{ \
             New-ItemProperty -Path $pol -Name 'AssumeUDPEncapsulationContextOnSendRule' -PropertyType DWord -Value 2 -Force -ErrorAction SilentlyContinue | Out-Null; \
             Restart-Service PolicyAgent, IKEEXT -Force -ErrorAction SilentlyContinue \
         }}; \
         Start-Service PolicyAgent, IKEEXT, RasMan -ErrorAction SilentlyContinue; \
         $ex = Get-VpnConnection -Name '{WIN_VPN_PROFILE_NAME}' -ErrorAction SilentlyContinue; \
         if ($null -ne $ex) {{ Set-VpnConnection -Name '{WIN_VPN_PROFILE_NAME}' -ServerAddress '{}' -TunnelType L2tp -L2tpPsk 'vpn' -AuthenticationMethod Pap,Chap,MSChapv2 -EncryptionLevel Optional -SplitTunneling:$false -Force | Out-Null }} \
         else {{ Add-VpnConnection -Name '{WIN_VPN_PROFILE_NAME}' -ServerAddress '{}' -TunnelType L2tp -L2tpPsk 'vpn' -AuthenticationMethod Pap,Chap,MSChapv2 -EncryptionLevel Optional -SplitTunneling:$false -Force | Out-Null }}",
        server.ip, server.ip
    );
    let _ = quiet_cmd("powershell")
        .args(["-NoProfile", "-Command", &ps_script])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    let eff_max = timeout_secs.max(30);
    let started = Instant::now();
    let mut tick = 0usize;
    let mut ras_cmd = tokio::process::Command::new("rasdial");
    ras_cmd
        .args([WIN_VPN_PROFILE_NAME, "vpn", "vpn"])
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        ras_cmd.creation_flags(WIN_CREATE_NO_WINDOW);
    }
    let mut child = ras_cmd
        .spawn()
        .map_err(|e| format!("rasdial spawn error: {e}"))?;

    let status_opt = loop {
        if let Ok(Some(st)) = child.try_wait() {
            break Some(st);
        }
        if started.elapsed() >= Duration::from_secs(eff_max) {
            let _ = child.kill().await;
            break None;
        }
        if tick.is_multiple_of(2) {
            on_progress(ProgressEvent::Transient {
                stage: "Windows 11 L2TP/IPsec RAS dial (PSK='vpn', Zero IKEv2)".to_string(),
                elapsed_secs: started.elapsed().as_secs(),
                max_secs: eff_max,
                tick: tick / 2,
            });
        }
        tick += 1;
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    on_progress(ProgressEvent::ClearTransient);

    let Some(dial) = status_opt else {
        return Err("Windows rasdial timed out".to_string());
    };
    if !dial.success() {
        return Err("Windows rasdial returned non-zero status".to_string());
    }

    if !dns_servers.is_empty() {
        let aid = dns_servers
            .iter()
            .map(|d| format!("'{d}'"))
            .collect::<Vec<_>>()
            .join(",");
        let dns_ps = format!(
            "$aid = @({aid}); \
             $cur = @(); \
             try {{ $cur = @(Get-DnsClientServerAddress -InterfaceAlias '{WIN_VPN_PROFILE_NAME}' -ErrorAction SilentlyContinue | ForEach-Object {{ $_.ServerAddresses }}) }} catch {{}}; \
             $merged = @(); \
             foreach ($x in @($cur + $aid)) {{ if ($x -and ($merged -notcontains $x)) {{ $merged += $x }} }}; \
             if ($merged.Count -eq 0) {{ $merged = $aid }}; \
             Set-DnsClientServerAddress -InterfaceAlias '{WIN_VPN_PROFILE_NAME}' -ServerAddresses $merged -ErrorAction SilentlyContinue"
        );
        let _ = quiet_cmd("powershell")
            .args(["-NoProfile", "-Command", &dns_ps])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    Ok(WIN_VPN_PROFILE_NAME.to_string())
}

fn ensure_linux_tun_device() {
    if !cfg!(target_os = "linux") || Path::new("/dev/net/tun").exists() {
        return;
    }
    if let Some(mp) = which_bin("modprobe").or_else(|| {
        ["/sbin/modprobe", "/usr/sbin/modprobe"]
            .into_iter()
            .map(PathBuf::from)
            .find(|p| p.is_file())
    }) {
        let _ = quiet_cmd(mp)
            .arg("tun")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn pin_linux_server_host_route(paths: &AppPaths, server_ip: &str) {
    if !cfg!(target_os = "linux") || !is_root_or_admin() {
        return;
    }
    let gw = get_default_gateway();
    if gw.dev.is_empty() {
        return;
    }
    let mut rt_args = vec![
        "-4".to_string(),
        "route".to_string(),
        "replace".to_string(),
        format!("{server_ip}/32"),
    ];
    if !gw.gw.is_empty() {
        rt_args.push("via".to_string());
        rt_args.push(gw.gw.clone());
    }
    rt_args.push("dev".to_string());
    rt_args.push(gw.dev.clone());
    let _ = quiet_cmd("ip")
        .args(&rt_args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = atomic_write_json(
        &paths.l2tp_route,
        &PinnedRouteRecord {
            server_ip: server_ip.to_string(),
            gw: gw.gw,
            dev: gw.dev,
        },
    );
}

fn ensure_linux_openvpn_split_default(dev: &str) {
    if !cfg!(target_os = "linux") || !is_root_or_admin() || dev.is_empty() {
        return;
    }
    for cidr in ["0.0.0.0/1", "128.0.0.0/1"] {
        let _ = quiet_cmd("ip")
            .args(["-4", "route", "replace", cidr, "dev", dev])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

// ──────────────────────────────────────────────────────────────────────────
// In-process OpenVPN engine (native)
// ──────────────────────────────────────────────────────────────────────────

/// Global registry of active native OVPN tunnels, keyed by TUN device name.
/// Each entry holds an `Arc<AtomicBool>` stop flag that `cleanup_existing_vpn`
/// can set to signal the pump loop to exit.
#[cfg(target_os = "linux")]
static NATIVE_OVPN_TUNNELS: std::sync::Mutex<std::collections::HashMap<String, Arc<std::sync::atomic::AtomicBool>>> =
    std::sync::Mutex::new(std::collections::HashMap::new());

/// Signal all active native OVPN pump loops to stop.
#[cfg(target_os = "linux")]
fn stop_native_ovpn_tunnels() {
    if let Ok(mut map) = NATIVE_OVPN_TUNNELS.lock() {
        for flag in map.values() {
            flag.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        map.clear();
    }
}

/// Apply PUSH_REPLY directives (ifconfig, routes, redirect-gateway, DNS) to
/// the TUN device using `ip` and the existing DNS helpers.
#[cfg(target_os = "linux")]
fn apply_ovpn_push_reply(
    paths: &AppPaths,
    dev: &str,
    push: &PushReply,
    dns_servers: &[String],
) {
    if !is_root_or_admin() {
        return;
    }
    // Set interface IP addresses from `ifconfig local remote`.
    if let (Some(local), Some(remote)) = (&push.ifconfig_local, &push.ifconfig_remote) {
        let _ = quiet_cmd("ip")
            .args(["-4", "addr", "add", local, "dev", dev])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = quiet_cmd("ip")
            .args(["-4", "addr", "add", remote, "dev", dev])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    // Add the TUN interface up.
    let _ = quiet_cmd("ip")
        .args(["link", "set", dev, "up"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    // Route-gateway / redirect-gateway.
    if push.redirect_gateway {
        ensure_linux_openvpn_split_default(dev);
    } else if let Some(gw) = &push.route_gateway {
        let _ = quiet_cmd("ip")
            .args(["-4", "route", "add", "default", "via", gw, "dev", dev])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    // Additional routes.
    for (dst, mask) in &push.routes {
        let cidr = if mask == "255.255.255.255" {
            dst.clone()
        } else {
            format!("{dst}/{mask}")
        };
        let _ = quiet_cmd("ip")
            .args(["-4", "route", "add", &cidr, "dev", dev])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    // DNS: use PUSH_REPLY DNS servers if present, otherwise the caller's list.
    let push_dns = if !push.dns_servers.is_empty() {
        push.dns_servers.clone()
    } else {
        dns_servers.to_vec()
    };
    apply_linux_tunnel_dns(paths, dev, &[], &push_dns);
}

/// Connect to an OpenVPN server using the built-in in-process engine.
///
/// This path creates a TUN device, establishes the TLS control channel and
/// data-channel keys in-process (no external `openvpn` binary), applies the
/// server's PUSH_REPLY routes/DNS, and starts a background pump loop that
/// forwards IP packets between the TUN device and the OpenVPN tunnel.
///
/// Returns `(tun_device_name, "native-ovpn")` on success.
#[cfg(target_os = "linux")]
pub async fn connect_openvpn_native(
    paths: &AppPaths,
    server: &VpnServer,
    transport: VpnProtocol,
    dns_servers: &[String],
    timeout_secs: u64,
    mut on_progress: impl FnMut(ProgressEvent),
) -> std::result::Result<(String, String), String> {
    use crate::ovpn_engine::TunDevice;
    use crate::ovpn_engine::pump_tun_to_ovpn;
    use std::sync::atomic::AtomicBool;

    ensure_linux_tun_device();
    snapshot_and_apply_linux_sysctls(paths, false);
    manage_linux_l2tp_firewall(true);
    pin_linux_server_host_route(paths, &server.ip);

    // Patch the profile and parse it into an OvpnConfig.
    let compat = OpenVpnCompat::OpenVpn26; // native engine assumes 2.6-compatible
    let opts = OvpnPatchOptions {
        platform: TargetPlatform::current(),
        compat,
        transport,
        windows_driver: WindowsOvpnDriver::TapWindows6,
        dns_servers: dns_servers.to_vec(),
    };
    let patched = build_patched_ovpn(server, &opts).map_err(|e| e.to_string())?;
    let cfg = OvpnConfig::parse(&patched).map_err(|e| e.to_string())?;

    // Establish the tunnel (TLS handshake + key-method-2 + AEAD key derivation).
    on_progress(ProgressEvent::Transient {
        stage: "OpenVPN TLS handshake (native engine)".to_string(),
        elapsed_secs: 0,
        max_secs: timeout_secs,
        tick: 0,
    });

    let tunnel = OvpnTunnel::connect(&cfg)
        .await
        .map_err(|e| format!("native OVPN engine: {e}"))?;

    on_progress(ProgressEvent::Transient {
        stage: "OpenVPN data channel keys negotiated".to_string(),
        elapsed_secs: 1,
        max_secs: timeout_secs,
        tick: 1,
    });

    // Create the TUN device.
    let tun_name = format!("vpngate{}", std::process::id() % 1000);
    let tun_dev = TunDevice::open(&tun_name).map_err(|e| {
        format!("TUN device creation failed: {e}")
    })?;
    let tun_file = crate::ovpn_engine::tun_file(&tun_dev);

    // Apply PUSH_REPLY routes and DNS.
    let push = tunnel.push_reply.clone();
    apply_ovpn_push_reply(paths, &tun_dev.name, &push, dns_servers);

    // Spawn the pump loop in the background.
    let mut tunnel_for_task = tunnel;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_clone = stop.clone();
    let tun_file_clone = tun_file.try_clone().map_err(|e| {
        format!("TUN file clone failed: {e}")
    })?;

    let pump_handle = tokio::spawn(async move {
        let _ = pump_tun_to_ovpn(&tun_file_clone, &mut tunnel_for_task, &stop_clone).await;
    });

    // Register the stop flag for teardown.
    {
        let mut map = NATIVE_OVPN_TUNNELS
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.insert(tun_dev.name.clone(), stop.clone());
    }

    // Wait for the tunnel to be established (data plane ready).
    let started = Instant::now();
    let mut tick = 0usize;
    while Instant::now() - started < Duration::from_secs(timeout_secs.max(20)) {
        if !tunnel.is_stopped() {
            // Check that the TUN interface is up.
            let interfaces = get_tun_interfaces();
            if interfaces.contains_key(&tun_dev.name) {
                on_progress(ProgressEvent::ClearTransient);
                return Ok((tun_dev.name, "native-ovpn".to_string()));
            }
        }
        if tick.is_multiple_of(2) {
            on_progress(ProgressEvent::Transient {
                stage: "OpenVPN native engine — waiting for TUN interface".to_string(),
                elapsed_secs: started.elapsed().as_secs(),
                max_secs: timeout_secs.max(20),
                tick: tick / 2,
            });
        }
        tick += 1;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    on_progress(ProgressEvent::ClearTransient);

    // Timed out — signal stop and clean up.
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    let _ = pump_handle.await;
    Err("OpenVPN native engine: TUN interface did not come up".to_string())
}

// ──────────────────────────────────────────────────────────────────────────

/// Connects OpenVPN on Desktop (`nmcli` optional on Linux, plus the direct `openvpn` daemon
/// on Linux, Windows, and macOS).
pub async fn connect_openvpn_desktop(
    paths: &AppPaths,
    server: &VpnServer,
    transport: VpnProtocol,
    engine: &str,
    dns_servers: &[String],
    timeout_secs: u64,
    mut on_progress: impl FnMut(ProgressEvent),
) -> std::result::Result<(String, String), String> {
    let ovpn_bin = find_openvpn_bin().ok_or("OpenVPN binary (`openvpn`) not found")?;
    if cfg!(target_os = "macos") && !openvpn_version_at_least_26(&ovpn_bin) {
        return Err(
            "OpenVPN 2.6 or newer is required on macOS; install OpenVPN 2.6+ with Homebrew and try again"
                .to_string(),
        );
    }
    let compat = detect_openvpn_compat(&ovpn_bin);

    let opts = OvpnPatchOptions {
        platform: TargetPlatform::current(),
        compat,
        transport,
        windows_driver: WindowsOvpnDriver::TapWindows6,
        dns_servers: dns_servers.to_vec(),
    };
    let patched = build_patched_ovpn(server, &opts).map_err(|e| e.to_string())?;
    let profile_name = format!(
        "{NM_PROFILE_PREFIX}{}-{}",
        server.country_short.to_ascii_lowercase(),
        server.hostname
    );
    // Profiles from an earlier attempt are never reused or left behind; the new one is the
    // only VPN Gate OpenVPN profile on the device until this tunnel is torn down.
    let _ = purge_vpn_profile_files(paths);
    let ovpn_path = paths.cache_dir.join(format!("{profile_name}.ovpn"));
    write_private_profile(&ovpn_path, &patched).map_err(|e| e.to_string())?;

    if cfg!(target_os = "linux") {
        ensure_linux_tun_device();
        snapshot_and_apply_linux_sysctls(paths, false);
        manage_linux_l2tp_firewall(true);
        pin_linux_server_host_route(paths, &server.ip);
    }

    // Try NetworkManager first on Linux if explicitly requested (`nm`)
    if cfg!(target_os = "linux")
        && engine == "nm"
        && which_bin("nmcli").is_some()
        && let Ok(imp) = quiet_cmd("nmcli")
            .args(["connection", "import", "type", "openvpn", "file"])
            .arg(&ovpn_path)
            .output()
        && imp.status.success()
    {
        let stem = ovpn_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(&profile_name);
        let dns_v4 = dns_servers
            .iter()
            .filter(|d| !d.contains(':'))
            .cloned()
            .collect::<Vec<_>>()
            .join(",");
        let mut nm_args = vec![
            "connection".into(),
            "modify".into(),
            stem.to_string(),
            "connection.id".into(),
            profile_name.clone(),
            "connection.autoconnect".into(),
            "no".into(),
            "ipv6.method".into(),
            "disabled".into(),
            "ipv4.ignore-auto-dns".into(),
            "no".into(),
            "ipv4.dns-priority".into(),
            "-50".into(),
        ];
        if !dns_v4.is_empty() {
            nm_args.extend(["ipv4.dns".into(), dns_v4]);
        }
        let _ = quiet_cmd("nmcli")
            .args(&nm_args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();

        let started_nm = Instant::now();
        let mut tick_nm = 0usize;
        if let Ok(mut nm_child) = tokio::process::Command::new("nmcli")
            .args([
                "--wait",
                &timeout_secs.to_string(),
                "connection",
                "up",
                &profile_name,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            let nm_ok = loop {
                if let Ok(Some(st)) = nm_child.try_wait() {
                    break st.success();
                }
                if started_nm.elapsed() >= Duration::from_secs(timeout_secs + 2) {
                    let _ = nm_child.kill().await;
                    break false;
                }
                if tick_nm.is_multiple_of(2) {
                    on_progress(ProgressEvent::Transient {
                        stage: "OpenVPN handshake (NetworkManager)".to_string(),
                        elapsed_secs: started_nm.elapsed().as_secs(),
                        max_secs: timeout_secs,
                        tick: tick_nm / 2,
                    });
                }
                tick_nm += 1;
                tokio::time::sleep(Duration::from_millis(100)).await;
            };
            on_progress(ProgressEvent::ClearTransient);
            if nm_ok {
                let dev = get_tun_interfaces()
                    .keys()
                    .next()
                    .cloned()
                    .unwrap_or_else(|| "tun0".to_string());
                ensure_linux_openvpn_split_default(&dev);
                apply_linux_tunnel_dns(paths, &dev, dns_servers, &[]);
                return Ok((dev, "nmcli-openvpn".to_string()));
            }
        }
        let _ = quiet_cmd("nmcli")
            .args(["connection", "delete", &profile_name])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    // Direct OpenVPN daemon with live 100ms `openvpn.log` stage inspection (`PY` parity!)
    let before_tun = get_tun_interfaces();
    let log_path = paths.cache_dir.join("openvpn.log");
    let _ = fs::remove_file(&log_path);

    // OpenVPN daemonizes on POSIX and is detached on Windows; either way it must never own a
    // console window, so the hidden launcher is used for both the `--daemon` and `spawn` paths.
    let mut cmd = quiet_detached_cmd(&ovpn_bin);
    cmd.arg("--config")
        .arg(&ovpn_path)
        .arg("--log")
        .arg(&log_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if cfg!(target_os = "linux") {
        cmd.arg("--cd").arg(&paths.cache_dir);
        if matches!(compat, OpenVpnCompat::OpenVpn26) {
            cmd.arg("--disable-dco");
        }
    }

    if !cfg!(target_os = "windows") {
        cmd.arg("--daemon").arg("--writepid").arg(&paths.ovpn_pid);
        let st = cmd.status().map_err(|e| format!("openvpn error: {e}"))?;
        if !st.success() {
            return Err("openvpn --daemon exited with error".to_string());
        }
    } else {
        // Flags were already applied by `quiet_detached_cmd`; re-applying them is a no-op.
        let child = cmd.spawn().map_err(|e| format!("openvpn spawn: {e}"))?;
        let _ = write_file_no_follow(
            &paths.ovpn_pid,
            format!("{}\n", child.id()).as_bytes(),
            0o600,
        );
    }

    let eff_timeout = if cfg!(target_os = "windows") {
        timeout_secs.max(38)
    } else if cfg!(target_os = "linux") {
        timeout_secs.max(22)
    } else {
        timeout_secs.max(15)
    };
    let started = Instant::now();
    let deadline = started + Duration::from_secs(eff_timeout);
    let mut tick = 0usize;

    let live_abort_markers = [
        "Initialization Sequence Completed With Errors",
        "There are no TAP-Windows adapters",
        "All tap-windows6 adapters",
        "All TAP-Windows adapters",
        "All wintun adapters",
        "Server did not request DATA_V2",
        "Blocking DNS failed",
        "ERROR: Exit Event",
        "Exiting due to fatal error",
    ];

    let mut established = false;
    while Instant::now() < deadline {
        let mut stage = "connecting";
        if let Ok(log_txt) = fs::read_to_string(&log_path) {
            if log_txt.contains("Initialization Sequence Completed With Errors") {
                break;
            }
            if log_txt.contains("Initialization Sequence Completed") {
                established = true;
                break;
            }
            if live_abort_markers.iter().any(|m| log_txt.contains(m)) {
                break;
            }
            if log_txt.matches("AUTH_FAILED").count() >= 2 {
                break;
            }
            if log_txt.contains("PUSH: Received control message") || log_txt.contains("open_tun") {
                stage = "configuring TUN adapter & routes";
            } else if log_txt.contains("SENT CONTROL")
                || log_txt.contains("Peer Connection Initiated")
            {
                stage = "requesting VPN IP & routes";
            } else if log_txt.contains("TLS: Initial packet from") || log_txt.contains("VERIFY OK:")
            {
                stage = "TLS handshake";
            } else if log_txt.contains("Attempting to establish TCP connection")
                || log_txt.contains("UDPv4 link remote")
            {
                stage = "contacting remote peer";
            }
        }

        if tick.is_multiple_of(2) {
            on_progress(ProgressEvent::Transient {
                stage: format!("OpenVPN handshake ({stage})"),
                elapsed_secs: started.elapsed().as_secs(),
                max_secs: eff_timeout,
                tick: tick / 2,
            });
        }
        tick += 1;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    on_progress(ProgressEvent::ClearTransient);

    if established {
        let cur = get_tun_interfaces();
        let dev = cur
            .keys()
            .find(|d| !before_tun.contains_key(*d))
            .or_else(|| cur.keys().next())
            .cloned()
            .unwrap_or_else(|| {
                if cfg!(target_os = "windows") {
                    "TAP/Wintun".to_string()
                } else {
                    "tun0".to_string()
                }
            });

        let extra = fs::read_to_string(&log_path)
            .map(|t| parse_dhcp_option_dns(&t))
            .unwrap_or_default();
        ensure_linux_openvpn_split_default(&dev);
        apply_linux_tunnel_dns(paths, &dev, dns_servers, &extra);
        return Ok((dev, "openvpn-daemon".to_string()));
    }

    // Kill failed/timed-out OpenVPN child immediately so no background retry loop lingers
    if let Ok(txt) = fs::read_to_string(&paths.ovpn_pid)
        && let Ok(pid) = txt.trim().parse::<u32>()
        && pid_matches_executable(pid, "openvpn")
    {
        terminate_pid(pid, cfg!(target_os = "windows"));
    }
    let _ = fs::remove_file(&paths.ovpn_pid);

    Err("OpenVPN handshake failed or timed out".to_string())
}

/// Verifies end-to-end tunnel routing and confirms public IPv4 egress changed from `initial_ip`.
pub async fn verify_tunnel_egress(initial_ip: &str) -> Option<PublicIpTrace> {
    verify_tunnel_egress_with_progress(initial_ip, |_| {}).await
}

/// Verifies end-to-end tunnel routing with live 100ms spinner progress (`PY` parity).
pub async fn verify_tunnel_egress_with_progress(
    initial_ip: &str,
    mut on_progress: impl FnMut(ProgressEvent),
) -> Option<PublicIpTrace> {
    let max_secs = 22u64;
    let started = Instant::now();
    let mut tick = 0usize;

    let fut = async {
        tokio::time::sleep(Duration::from_millis(1100)).await;
        for attempt in 0..4 {
            if let Some(trace) = get_public_ip_trace(Duration::from_secs(5)).await
                && !trace.ip.is_empty()
                && (initial_ip.is_empty() || trace.ip != initial_ip)
            {
                return Some(trace);
            }
            if attempt < 3 {
                tokio::time::sleep(Duration::from_millis(1300)).await;
            }
        }
        None
    };

    tokio::pin!(fut);
    let mut interval = tokio::time::interval(Duration::from_millis(100));
    let _ = interval.tick().await;
    let out = loop {
        tokio::select! {
            res = &mut fut => break res,
            _ = interval.tick() => {
                if tick.is_multiple_of(2) {
                    on_progress(ProgressEvent::Transient {
                        stage: "Tunnel up! Verifying end-to-end internet routing & egress IP".to_string(),
                        elapsed_secs: started.elapsed().as_secs(),
                        max_secs,
                        tick: tick / 2,
                    });
                }
                tick += 1;
            }
        }
    };
    on_progress(ProgressEvent::ClearTransient);
    out
}

/// Checks active VPN session link and optional data-plane egress health for the native monitor.
pub async fn is_vpn_tunnel_healthy(
    paths: &AppPaths,
    state: &ActiveSessionState,
    check_dataplane: bool,
) -> (bool, String) {
    let is_l2tp = state.protocol.contains("L2TP");
    if is_l2tp {
        if get_ppp_interfaces().is_empty() {
            return (false, "PPP interface went down".to_string());
        }
        if cfg!(target_os = "linux") {
            let Some((pid, _)) = read_native_pid_record(&paths.ikev1_pid) else {
                return (false, "built-in IKEv1/XFRM daemon exited".to_string());
            };
            if !native_pid_matches(
                &paths.ikev1_pid,
                pid,
                crate::native::NATIVE_IKEV1_MARKER,
                "_ikev1",
            ) {
                return (false, "built-in IKEv1/XFRM daemon exited".to_string());
            }
        }
    } else if cfg!(target_os = "windows") {
        if get_running_openvpn_pid(paths) == 0 {
            return (false, "OpenVPN daemon process exited".to_string());
        }
    } else if get_tun_interfaces().is_empty() {
        return (false, "TUN interface went down".to_string());
    }

    if check_dataplane {
        let Some(trace) = get_public_ip_trace(Duration::from_secs(5)).await else {
            return (false, "tunnel data-plane trace timed out".to_string());
        };
        if !state.pre_vpn_ip.is_empty() && trace.ip == state.pre_vpn_ip {
            return (
                false,
                format!("egress reverted to pre-VPN IP ({})", state.pre_vpn_ip),
            );
        }
    }
    (true, "ok".to_string())
}

pub fn spawn_auto_reconnect_monitor(paths: &AppPaths) -> u32 {
    let existing = get_running_monitor_pid(paths);
    if existing > 0 {
        return existing;
    }
    let Ok(self_exe) = env::current_exe() else {
        return 0;
    };
    // The watchdog outlives the GUI, so it is spawned fully detached and console-free.
    let mut cmd = quiet_detached_cmd(self_exe);
    cmd.env_remove(crate::native::NATIVE_IKEV1_SERVER_ENV)
        .env_remove(crate::native::NATIVE_IKEV1_STATE_ENV)
        .env(crate::native::NATIVE_MONITOR_ENV, "1")
        .env("VPNGATE_CACHE_DIR", &paths.cache_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let Ok(child) = cmd.spawn() else {
        return 0;
    };
    let pid = child.id();
    let _ = write_file_no_follow(
        &paths.monitor_pid,
        format!("{pid}\n{}\n", crate::native::NATIVE_MONITOR_MARKER).as_bytes(),
        0o600,
    );
    fix_owner(&paths.monitor_pid);
    pid
}

fn append_monitor_log(paths: &AppPaths, msg: &str) {
    let ts = now_unix_secs();
    let tod = ts % 86_400;
    let hh = tod / 3600;
    let mm = (tod % 3600) / 60;
    let ss = tod % 60;
    let line = format!("[{hh:02}:{mm:02}:{ss:02} UTC] {msg}\n");
    let _ = append_file_no_follow(&paths.monitor_log, line.as_bytes(), 0o600);
    fix_owner(&paths.monitor_log);
}

#[derive(Debug, Clone)]
pub struct ConnectSessionConfig {
    pub region_label: String,
    pub proto_filter: ProtocolFilter,
    pub sort_by: SortBy,
    pub limit: usize,
    pub timeout_secs: u64,
    pub engine: String,
    pub dns_servers: Vec<String>,
    pub start_index: usize,
    pub auto_reconnect: bool,
    pub in_monitor: bool,
    /// Optional one-operation cancellation marker supplied by a controlling GUI.
    pub cancel_file: Option<PathBuf>,
}

/// Wait for a GUI-owned, operation-specific cancellation marker. With no marker
/// configured this future remains pending, so terminal Ctrl+C stays independent.
pub async fn wait_for_cancel_file(path: Option<&Path>) {
    let Some(path) = path else {
        std::future::pending::<()>().await;
        return;
    };
    loop {
        if path.is_file() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Attempts connection across ranked `candidates` with plain text log callback.
pub async fn engage_candidates(
    paths: &AppPaths,
    candidates: &[VpnServer],
    cfg: &ConnectSessionConfig,
    mut on_log: impl FnMut(&str),
) -> i32 {
    engage_candidates_with_progress(paths, candidates, cfg, |ev| match ev {
        ProgressEvent::Info(m) | ProgressEvent::Ok(m) | ProgressEvent::Warn(m) => on_log(&m),
        ProgressEvent::AttemptBanner {
            index,
            total,
            hostname,
            ip,
            country_short,
            speed_mbps,
            ..
        } => on_log(&format!(
            "[{index}/{total}] Testing {hostname} ({ip} - {country_short}, {speed_mbps:.1} Mbps) ..."
        )),
        ProgressEvent::Transient { .. }
        | ProgressEvent::ClearTransient
        | ProgressEvent::WorkProgress { .. } => {}
    })
    .await
}

/// Attempts connection across ranked `candidates` following `L2TP/IPsec -> OVPN UDP -> OVPN TCP`
/// with rich `ProgressEvent` reporting (`PY` branch parity).
///
/// `Ctrl+C` rolls back L2TP/OpenVPN residue and returns [`INTERRUPTED_EXIT`] instead of
/// aborting the process (interactive console returns to the main menu).
pub async fn engage_candidates_with_progress(
    paths: &AppPaths,
    candidates: &[VpnServer],
    cfg: &ConnectSessionConfig,
    mut on_progress: impl FnMut(ProgressEvent),
) -> i32 {
    let capabilities = current_capabilities();
    if !capabilities.supports_filter(cfg.proto_filter) {
        on_progress(ProgressEvent::Warn(format!(
            "{} does not support an automated {:?} tunnel; choose a supported protocol or an Apple configuration profile.",
            capabilities.target.as_str(),
            cfg.proto_filter
        )));
        return 2;
    }
    let effective_filter = effective_protocol_filter(cfg.proto_filter, capabilities);
    let supported = supported_candidates(candidates, cfg.proto_filter, capabilities);
    if supported.is_empty() {
        on_progress(ProgressEvent::Warn(
            "No relay in this selection supports a tunnel protocol available on this host."
                .to_string(),
        ));
        return 1;
    }
    let effective_cfg = ConnectSessionConfig {
        proto_filter: effective_filter,
        ..cfg.clone()
    };
    let cfg = &effective_cfg;
    let candidates = supported;
    if cfg.in_monitor {
        return engage_candidates_body(paths, &candidates, cfg, on_progress).await;
    }
    let outcome = tokio::select! {
        biased;
        _ = tokio::signal::ctrl_c() => None,
        _ = wait_for_cancel_file(cfg.cancel_file.as_deref()) => None,
        rc = engage_candidates_body(paths, &candidates, cfg, &mut on_progress) => Some(rc),
    };
    match outcome {
        Some(rc) => rc,
        None => {
            on_progress(ProgressEvent::ClearTransient);
            on_progress(ProgressEvent::Warn(
                "Interrupted (Ctrl+C) — rolling back VPN Gate L2TP/OpenVPN changes ...".to_string(),
            ));
            cleanup_existing_vpn_with_progress(paths, true, true, false, &mut on_progress);
            on_progress(ProgressEvent::Ok(
                "Rolled back routes, DNS, firewall, and VPN Gate L2TP/OpenVPN profiles."
                    .to_string(),
            ));
            INTERRUPTED_EXIT
        }
    }
}

fn report_connect_work_progress(
    on_progress: &mut impl FnMut(ProgressEvent),
    completed: usize,
    total: usize,
    stage: impl Into<String>,
) {
    on_progress(ProgressEvent::WorkProgress {
        completed: completed.min(total),
        total,
        stage: stage.into(),
    });
}

fn advance_connect_work_progress(
    on_progress: &mut impl FnMut(ProgressEvent),
    completed: &mut usize,
    total: usize,
    stage: impl Into<String>,
) {
    *completed = (*completed).saturating_add(1).min(total);
    report_connect_work_progress(on_progress, *completed, total, stage);
}

async fn engage_candidates_body(
    paths: &AppPaths,
    candidates: &[VpnServer],
    cfg: &ConnectSessionConfig,
    mut on_progress: impl FnMut(ProgressEvent),
) -> i32 {
    let start_pos = cfg.start_index.saturating_sub(1);
    let mut ordered: Vec<VpnServer> = candidates.iter().skip(start_pos).cloned().collect();
    if cfg.limit > 0 && ordered.len() > cfg.limit {
        ordered.truncate(cfg.limit);
    }
    let protocol_slots_total = ordered
        .iter()
        .map(|server| server.candidate_protocols(cfg.proto_filter).len())
        .sum::<usize>();
    // One preflight step, each candidate/protocol outcome (including explicit skips), and one
    // terminal step. This is a count of tracked work units, not an elapsed-time estimate.
    let total_work_units = protocol_slots_total.saturating_add(2);
    let mut completed_work_units = 0usize;
    report_connect_work_progress(
        &mut on_progress,
        completed_work_units,
        total_work_units,
        "Relay pool ready; preparing the connection",
    );

    cleanup_existing_vpn(paths, false, !cfg.in_monitor);

    // Check pre-VPN public IP with live spinner
    let mut ip_tick = 0usize;
    let ip_started = Instant::now();
    let trace_fut = get_public_ip_trace(Duration::from_secs(4));
    tokio::pin!(trace_fut);
    let mut ip_interval = tokio::time::interval(Duration::from_millis(100));
    let _ = ip_interval.tick().await;
    let pre_trace = loop {
        tokio::select! {
            res = &mut trace_fut => break res,
            _ = ip_interval.tick() => {
                if !cfg.in_monitor && ip_tick.is_multiple_of(2) {
                    on_progress(ProgressEvent::Transient {
                        stage: "Checking current public IP before VPN".to_string(),
                        elapsed_secs: ip_started.elapsed().as_secs(),
                        max_secs: 4,
                        tick: ip_tick / 2,
                    });
                }
                ip_tick += 1;
            }
        }
    };
    on_progress(ProgressEvent::ClearTransient);

    let initial_ip = if let Some(ref tr) = pre_trace {
        if !cfg.in_monitor {
            on_progress(ProgressEvent::Info(format!(
                "Current public IP before VPN: {} ({})",
                tr.ip, tr.loc
            )));
        }
        tr.ip.clone()
    } else {
        String::new()
    };

    let mut cooldowns = load_cooldowns(paths);
    let total = ordered.len();
    let linux_l2tp_err = if cfg!(target_os = "linux") {
        probe_linux_l2tp_kernel_support().err()
    } else {
        None
    };
    let mut warned_l2tp_kernel = false;
    // Set once a relay answers a bare TCP SYN probe in this run; only then is the probe a
    // trustworthy filter instead of a local-network artifact (see the OpenVPN TCP arm below).
    let mut tcp_probe_trusted = false;
    // Reported once per run when the advisory TCP probe is ignored.
    let mut probe_notice_shown = false;
    // OpenVPN attempts that failed because of *this host* (missing/spawn-failing `openvpn`,
    // unwritable profile). They are reported once at the end so a broken local toolchain is
    // never mistaken for an unreachable VPN Gate pool.
    let mut local_failures = 0usize;

    // A pool that is *entirely* penalised says nothing about VPN Gate: it is what one run
    // leaves behind when the local side failed (outbound SYNs to volunteer ports dropped, a
    // transient NAT/DNS blip, a declined `sudo` prompt, an IKEv1 pre-flight that could not
    // open a socket). Persisting those penalties for the full TTL makes both apps report every
    // relay as unreachable long after connectivity is back, so a fully penalised pool is
    // cleared once and dialed for real instead of being skipped wholesale.
    let planned_slots: Vec<(&str, VpnProtocol)> = {
        let l2tp_blocked = linux_l2tp_err.is_some();
        ordered
            .iter()
            .flat_map(|server| {
                server
                    .candidate_protocols(cfg.proto_filter)
                    .into_iter()
                    .filter(move |proto| {
                        // Linux hosts without the L2TP/XFRM kernel support never dial L2TP, so
                        // it must not count as a salvageable slot when judging the pool.
                        !l2tp_blocked || *proto != VpnProtocol::L2tpIpsec
                    })
                    .map(move |proto| (server.ip.as_str(), proto))
            })
            .collect()
    };
    if all_slots_penalised(planned_slots.iter().copied(), &cooldowns) {
        let cleared = cooldowns.clear_all();
        save_cooldowns(paths, &mut cooldowns);
        on_progress(ProgressEvent::Warn(format!(
            "All {total} planned relay/protocol candidate(s) were still on cooldown from earlier \
             failures — clearing {cleared} stale penalit{} and retrying the VPN Gate pool.",
            if cleared == 1 { "y" } else { "ies" }
        )));
    }

    advance_connect_work_progress(
        &mut on_progress,
        &mut completed_work_units,
        total_work_units,
        "Connection preflight complete; processing planned protocols",
    );

    for (idx, srv) in ordered.iter().enumerate() {
        let mut protos = srv.candidate_protocols(cfg.proto_filter);
        let protocol_slots_for_relay = protos.len();
        if let Some(ref kerr) = linux_l2tp_err
            && protos.contains(&VpnProtocol::L2tpIpsec)
        {
            if !warned_l2tp_kernel {
                warned_l2tp_kernel = true;
                on_progress(ProgressEvent::Warn(format!(
                    "Host Linux L2TP/XFRM unavailable ({kerr}) — skipping L2TP attempts without penalizing servers."
                )));
            }
            protos.retain(|p| *p != VpnProtocol::L2tpIpsec);
        }
        for _ in 0..protocol_slots_for_relay.saturating_sub(protos.len()) {
            advance_connect_work_progress(
                &mut on_progress,
                &mut completed_work_units,
                total_work_units,
                format!("Skipped unsupported protocol option for {}", srv.hostname),
            );
        }
        if protos.is_empty() {
            continue;
        }
        on_progress(ProgressEvent::AttemptBanner {
            index: idx + 1,
            total,
            hostname: srv.hostname.clone(),
            ip: srv.ip.clone(),
            country_short: srv.country_short.clone(),
            country_long: srv.country_long.clone(),
            speed_mbps: srv.speed_mbps(),
            ping_ms: srv.ping_ms,
            score: srv.score,
        });

        for proto in protos {
            if cooldowns.is_on_cooldown(&srv.ip, proto) {
                advance_connect_work_progress(
                    &mut on_progress,
                    &mut completed_work_units,
                    total_work_units,
                    format!(
                        "Skipped {} on {} (cooldown)",
                        proto.as_label(),
                        srv.hostname
                    ),
                );
                continue;
            }
            match proto {
                VpnProtocol::L2tpIpsec => {
                    let Ok(ip_v4) = srv.ip.parse() else {
                        advance_connect_work_progress(
                            &mut on_progress,
                            &mut completed_work_units,
                            total_work_units,
                            format!("Skipped L2TP/IPsec for {} (invalid relay IP)", srv.hostname),
                        );
                        continue;
                    };
                    let pre =
                        verify_l2tp_psk_vpn(ip_v4, Duration::from_millis(1400), 2, b"vpn").await;
                    if !pre.is_verified() {
                        on_progress(ProgressEvent::Warn(format!(
                            "  -> L2TP pre-flight skipped ({pre:?})"
                        )));
                        cooldowns.mark_failed(&srv.ip, proto);
                        save_cooldowns(paths, &mut cooldowns);
                        advance_connect_work_progress(
                            &mut on_progress,
                            &mut completed_work_units,
                            total_work_units,
                            format!("L2TP/IPsec pre-flight finished for {}", srv.hostname),
                        );
                        continue;
                    }
                    on_progress(ProgressEvent::Info(if cfg!(target_os = "windows") {
                        format!(
                            "  -> Engaging Windows 11 Native L2TP/IPsec (`RASMAN`/`IKEEXT`, PSK='vpn', Zero IKEv2) on {} ...",
                            srv.ip
                        )
                    } else if cfg!(target_os = "linux") {
                        format!(
                            "  -> Engaging Built-In IKEv1/XFRM (PSK='vpn', Zero IKEv2) + xl2tpd on {} ...",
                            srv.ip
                        )
                    } else {
                        format!(
                            "  -> Automated L2TP is unavailable on {}; use an Apple profile or OpenVPN on {}",
                            current_capabilities().target.as_str(),
                            srv.ip
                        )
                    }));
                    let res = if cfg!(target_os = "windows") {
                        connect_l2tp_windows(
                            paths,
                            srv,
                            &cfg.dns_servers,
                            cfg.timeout_secs,
                            &mut on_progress,
                        )
                        .await
                        .map(|d| (d, "win-ras-l2tp".to_string()))
                    } else if cfg!(target_os = "linux") {
                        connect_l2tp_linux_builtin(
                            paths,
                            srv,
                            &cfg.dns_servers,
                            cfg.timeout_secs,
                            &mut on_progress,
                        )
                        .await
                        .map(|d| {
                            let label = format!("builtin-xfrm-{d}");
                            (d, label)
                        })
                    } else {
                        Err("Automated L2TP requires an Apple configuration profile on this host; choose OpenVPN instead".to_string())
                    };

                    match res {
                        Ok((dev, backend)) => {
                            on_progress(ProgressEvent::Info(format!(
                                "  -> L2TP interface {dev} up! Verifying end-to-end internet routing & egress IP ..."
                            )));
                            if let Some(trace) =
                                verify_tunnel_egress_with_progress(&initial_ip, &mut on_progress)
                                    .await
                            {
                                cooldowns.clear_server(&srv.ip);
                                save_cooldowns(paths, &mut cooldowns);
                                record_active_session(
                                    paths,
                                    srv,
                                    "L2TP/IPsec",
                                    &backend,
                                    &dev,
                                    &trace,
                                    &initial_ip,
                                    cfg,
                                );
                                if cfg.auto_reconnect && !cfg.in_monitor {
                                    let mon_pid = spawn_auto_reconnect_monitor(paths);
                                    if mon_pid > 0 {
                                        on_progress(ProgressEvent::Info(format!(
                                            "Auto-Reconnect Monitor armed (PID {mon_pid}, polling every {MONITOR_INTERVAL_SECONDS}s)."
                                        )));
                                    }
                                }
                                advance_connect_work_progress(
                                    &mut on_progress,
                                    &mut completed_work_units,
                                    total_work_units,
                                    format!(
                                        "Verified {} through {}",
                                        proto.as_label(),
                                        srv.hostname
                                    ),
                                );
                                let all_protocol_slots = total_work_units.saturating_sub(2);
                                let completed_protocol_slots =
                                    completed_work_units.saturating_sub(1);
                                if completed_protocol_slots < all_protocol_slots {
                                    completed_work_units = total_work_units - 1;
                                    report_connect_work_progress(
                                        &mut on_progress,
                                        completed_work_units,
                                        total_work_units,
                                        "Remaining fallback protocol checks are not needed",
                                    );
                                }
                                advance_connect_work_progress(
                                    &mut on_progress,
                                    &mut completed_work_units,
                                    total_work_units,
                                    "Tunnel verified and session recorded",
                                );
                                return 0;
                            }
                            on_progress(ProgressEvent::Warn(format!(
                                "  -> L2TP ({dev}) came up on {} but failed egress verification.",
                                srv.ip
                            )));
                            cleanup_existing_vpn(paths, false, !cfg.in_monitor);
                        }
                        Err(e) => {
                            on_progress(ProgressEvent::Warn(format!(
                                "  -> L2TP/IPsec negotiation failed on {} ({e}).",
                                srv.ip
                            )));
                            cleanup_existing_vpn(paths, false, !cfg.in_monitor);
                        }
                    }
                    cooldowns.mark_failed(&srv.ip, proto);
                    save_cooldowns(paths, &mut cooldowns);
                }
                VpnProtocol::OpenVpnUdp | VpnProtocol::OpenVpnTcp => {
                    let mut penalise = true;
                    let port = match proto {
                        VpnProtocol::OpenVpnTcp => srv.tcp_port,
                        _ => srv.udp_port,
                    };
                    if proto == VpnProtocol::OpenVpnTcp
                        && srv.tcp_port > 0
                        && let Ok(ip_v4) = srv.ip.parse()
                    {
                        let addr =
                            std::net::SocketAddr::new(std::net::IpAddr::V4(ip_v4), srv.tcp_port);
                        // A bare SYN probe only proves that *this* host can open a socket to
                        // that port right now. Censored, corporate, hotel, and mobile networks
                        // routinely drop outbound SYNs to the volunteer TCP-port range while
                        // the OpenVPN TLS handshake itself (which retries inside its own
                        // connect window) still succeeds. Most VPN Gate relays are
                        // OpenVPN-TCP-only, so letting the probe veto a relay — and then
                        // persisting a cooldown for it — is what makes the whole pool look
                        // unreachable. The probe therefore only skips a relay once this same
                        // run has already proved that relay TCP ports are reachable from here.
                        if probe_tcp(addr, Duration::from_millis(3000)).await.is_some() {
                            tcp_probe_trusted = true;
                        } else if tcp_probe_trusted {
                            on_progress(ProgressEvent::Warn(format!(
                                "  -> TCP port {} unreachable; skipping.",
                                srv.tcp_port
                            )));
                            cooldowns.mark_failed(&srv.ip, proto);
                            save_cooldowns(paths, &mut cooldowns);
                            advance_connect_work_progress(
                                &mut on_progress,
                                &mut completed_work_units,
                                total_work_units,
                                format!(
                                    "Skipped OpenVPN TCP on {} (port unreachable)",
                                    srv.hostname
                                ),
                            );
                            continue;
                        } else if !probe_notice_shown {
                            // Reported once per run: the interesting fact is that this
                            // network drops the probe at all, not that it drops it 100 times.
                            probe_notice_shown = true;
                            on_progress(ProgressEvent::Info(format!(
                                "  -> No answer to a bare TCP probe on port {}; attempting the OpenVPN handshake anyway (the probe stays advisory until a relay answers it).",
                                srv.tcp_port
                            )));
                        }
                    }
                    let port_tag = if port > 0 {
                        format!("{}:{port}", proto.as_label())
                    } else {
                        proto.as_label().to_string()
                    };
                    on_progress(ProgressEvent::Info(format!(
                        "  -> Engaging {port_tag} on {} ...",
                        srv.ip
                    )));

                    // On Linux, try the built-in in-process OpenVPN engine first
                    // (no external `openvpn` binary required). Fall back to the
                    // external daemon if the native engine fails.
                    #[cfg(target_os = "linux")]
                    let ov_result = {
                        match connect_openvpn_native(
                            paths,
                            srv,
                            proto,
                            &cfg.dns_servers,
                            cfg.timeout_secs,
                            &mut on_progress,
                        )
                        .await
                        {
                            Ok(r) => Ok(r),
                            Err(native_err) => {
                                on_progress(ProgressEvent::Warn(format!(
                                    "  -> Native OVPN engine unavailable ({native_err}); falling back to external openvpn binary ..."
                                )));
                                connect_openvpn_desktop(
                                    paths,
                                    srv,
                                    proto,
                                    &cfg.engine,
                                    &cfg.dns_servers,
                                    cfg.timeout_secs,
                                    &mut on_progress,
                                )
                                .await
                            }
                        }
                    };
                    #[cfg(not(target_os = "linux"))]
                    let ov_result = connect_openvpn_desktop(
                        paths,
                        srv,
                        proto,
                        &cfg.engine,
                        &cfg.dns_servers,
                        cfg.timeout_secs,
                        &mut on_progress,
                    )
                    .await;

                    match ov_result {
                        paths,
                        srv,
                        proto,
                        &cfg.engine,
                        &cfg.dns_servers,
                        cfg.timeout_secs,
                        &mut on_progress,
                    )
                    .await
                    {
                        Ok((dev, backend)) => {
                            on_progress(ProgressEvent::Info(
                                "  -> Tunnel up! Verifying end-to-end internet routing & egress IP ..."
                                    .to_string(),
                            ));
                            if let Some(trace) =
                                verify_tunnel_egress_with_progress(&initial_ip, &mut on_progress)
                                    .await
                            {
                                cooldowns.clear_server(&srv.ip);
                                save_cooldowns(paths, &mut cooldowns);
                                record_active_session(
                                    paths,
                                    srv,
                                    &port_tag,
                                    &backend,
                                    &dev,
                                    &trace,
                                    &initial_ip,
                                    cfg,
                                );
                                if cfg.auto_reconnect && !cfg.in_monitor {
                                    let mon_pid = spawn_auto_reconnect_monitor(paths);
                                    if mon_pid > 0 {
                                        on_progress(ProgressEvent::Info(format!(
                                            "Auto-Reconnect Monitor armed (PID {mon_pid}, polling every {MONITOR_INTERVAL_SECONDS}s)."
                                        )));
                                    }
                                }
                                advance_connect_work_progress(
                                    &mut on_progress,
                                    &mut completed_work_units,
                                    total_work_units,
                                    format!(
                                        "Verified {} through {}",
                                        proto.as_label(),
                                        srv.hostname
                                    ),
                                );
                                let all_protocol_slots = total_work_units.saturating_sub(2);
                                let completed_protocol_slots =
                                    completed_work_units.saturating_sub(1);
                                if completed_protocol_slots < all_protocol_slots {
                                    completed_work_units = total_work_units - 1;
                                    report_connect_work_progress(
                                        &mut on_progress,
                                        completed_work_units,
                                        total_work_units,
                                        "Remaining fallback protocol checks are not needed",
                                    );
                                }
                                advance_connect_work_progress(
                                    &mut on_progress,
                                    &mut completed_work_units,
                                    total_work_units,
                                    "Tunnel verified and session recorded",
                                );
                                return 0;
                            }
                            on_progress(ProgressEvent::Warn(
                                "  -> Tunnel connected but failed internet egress verification. Retrying next..."
                                    .to_string(),
                            ));
                            cleanup_existing_vpn(paths, false, !cfg.in_monitor);
                        }
                        Err(e) => {
                            on_progress(ProgressEvent::Warn(format!(
                                "  -> {port_tag} handshake failed ({e})."
                            )));
                            cleanup_existing_vpn(paths, false, !cfg.in_monitor);
                            if is_local_environment_failure(&e) {
                                // A missing `openvpn`, a spawn failure, or an unwritable
                                // profile is a problem with this host, not with the relay.
                                // Penalising it here would hide the whole pool — most VPN
                                // Gate relays are OpenVPN-only — for the full cooldown TTL.
                                local_failures += 1;
                                penalise = false;
                            }
                        }
                    }
                    if penalise {
                        cooldowns.mark_failed(&srv.ip, proto);
                        save_cooldowns(paths, &mut cooldowns);
                    }
                }
            }
            advance_connect_work_progress(
                &mut on_progress,
                &mut completed_work_units,
                total_work_units,
                format!("Completed {} check for {}", proto.as_label(), srv.hostname),
            );
        }
    }

    cleanup_existing_vpn(paths, !cfg.in_monitor, !cfg.in_monitor);
    if local_failures > 0 {
        on_progress(ProgressEvent::Warn(format!(
            "{local_failures} OpenVPN attempt(s) failed because of this host, not the relay — \
             check that the `openvpn` binary is installed and the VPN Gate cache directory is \
             writable. Those relays were not penalised."
        )));
    }
    let all_protocol_slots = total_work_units.saturating_sub(2);
    let completed_protocol_slots = completed_work_units.saturating_sub(1);
    let final_stage = if completed_protocol_slots == all_protocol_slots {
        "Candidate pass ended; cleanup complete"
    } else {
        "Candidate pass ended with uncompleted protocol checks; cleanup complete"
    };
    advance_connect_work_progress(
        &mut on_progress,
        &mut completed_work_units,
        total_work_units,
        final_stage,
    );
    1
}

#[allow(clippy::too_many_arguments)]
fn record_active_session(
    paths: &AppPaths,
    srv: &VpnServer,
    proto_label: &str,
    backend: &str,
    dev: &str,
    trace: &PublicIpTrace,
    initial_ip: &str,
    cfg: &ConnectSessionConfig,
) {
    let profile_name = format!(
        "{NM_PROFILE_PREFIX}{}-{}",
        srv.country_short.to_ascii_lowercase(),
        srv.hostname
    );
    let st = ActiveSessionState {
        status: "connected".to_string(),
        profile_name,
        protocol: proto_label.to_string(),
        backend: backend.to_string(),
        device: dev.to_string(),
        hostname: srv.hostname.clone(),
        server_ip: srv.ip.clone(),
        egress_ip: trace.ip.clone(),
        egress_loc: trace.loc.clone(),
        pre_vpn_ip: initial_ip.to_string(),
        country_short: srv.country_short.clone(),
        country_long: srv.country_long.clone(),
        region_label: cfg.region_label.clone(),
        proto_choice: cfg.proto_filter.as_cli_str().to_string(),
        sort_key: cfg.sort_by.as_cli_str().to_string(),
        engine: cfg.engine.clone(),
        dns: cfg.dns_servers.join(" "),
        timeout: cfg.timeout_secs,
        auto_reconnect: cfg.auto_reconnect || load_watchdog_pref(paths),
        connected_at: now_unix_secs(),
        last_drop_reason: String::new(),
    };
    let _ = atomic_write_json(&paths.active_state, &st);
}

/// Background Auto-Reconnect Watchdog started by the native helper environment.
pub async fn run_monitor_daemon(paths: &AppPaths) -> i32 {
    if !is_root_or_admin() {
        return 1;
    }
    let _ = paths.ensure_dirs();
    let _ = write_file_no_follow(
        &paths.monitor_pid,
        format!(
            "{}\n{}\n",
            std::process::id(),
            crate::native::NATIVE_MONITOR_MARKER
        )
        .as_bytes(),
        0o600,
    );
    fix_owner(&paths.monitor_pid);
    append_monitor_log(
        paths,
        &format!(
            "Auto-Reconnect Monitor started (PID {}).",
            std::process::id()
        ),
    );

    let mut tick = 0u64;
    loop {
        for _ in 0..MONITOR_INTERVAL_SECONDS {
            if !paths.active_state.exists() {
                append_monitor_log(paths, "State file removed; monitor exiting.");
                return 0;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }

        let Some(mut state) = read_json_opt::<ActiveSessionState>(&paths.active_state) else {
            return 0;
        };
        if !state.auto_reconnect {
            append_monitor_log(paths, "Auto-reconnect disabled; monitor exiting.");
            return 0;
        }
        if get_default_gateway().dev.is_empty() {
            append_monitor_log(paths, "Physical network gateway unavailable; waiting...");
            continue;
        }

        tick += 1;
        let (healthy, reason) = is_vpn_tunnel_healthy(paths, &state, tick.is_multiple_of(2)).await;
        if healthy {
            continue;
        }

        append_monitor_log(
            paths,
            &format!(
                "Tunnel {} ({}) dropped: {reason}. Failing over...",
                state.hostname, state.region_label
            ),
        );
        cleanup_existing_vpn(paths, false, false);
        state.status = "reconnecting".to_string();
        state.last_drop_reason = reason.clone();
        let _ = atomic_write_json(&paths.active_state, &state);

        let Ok(servers) = get_servers_cached(paths, false).await else {
            continue;
        };
        let requested_pfilter =
            ProtocolFilter::from_cli_str(&state.proto_choice).unwrap_or_default();
        let capabilities = current_capabilities();
        let pfilter = if capabilities.supports_filter(requested_pfilter) {
            requested_pfilter
        } else {
            append_monitor_log(
                paths,
                &format!(
                    "Saved protocol {:?} is unavailable on {}; falling back to the supported automatic protocols.",
                    requested_pfilter,
                    capabilities.target.as_str()
                ),
            );
            ProtocolFilter::Auto
        };
        let effective_pfilter = effective_protocol_filter(pfilter, capabilities);
        let sby = SortBy::from_cli_str(&state.sort_key).unwrap_or_default();
        let mut cands = filter_by_country(
            &supported_candidates(&servers, pfilter, capabilities),
            Some(&state.region_label),
        );
        sort_servers(&mut cands, sby, effective_pfilter);
        cands.retain(|s| s.ip != state.server_ip);

        let dns_vec: Vec<String> = state
            .dns
            .split_whitespace()
            .map(ToString::to_string)
            .collect();
        let cfg = ConnectSessionConfig {
            region_label: state.region_label.clone(),
            proto_filter: effective_pfilter,
            sort_by: sby,
            limit: 12,
            timeout_secs: state.timeout,
            engine: state.engine.clone(),
            dns_servers: if dns_vec.is_empty() {
                tunnel_aid_dns()
            } else {
                dns_vec
            },
            start_index: 1,
            auto_reconnect: true,
            in_monitor: true,
            cancel_file: None,
        };
        let _ = engage_candidates(paths, &cands, &cfg, |msg| append_monitor_log(paths, msg)).await;
    }
}

#[cfg(test)]
mod local_failure_tests {
    use super::is_local_environment_failure;

    #[test]
    fn host_side_openvpn_failures_never_penalise_a_relay() {
        for error in [
            "OpenVPN binary (`openvpn`) not found",
            "openvpn error: No such file or directory (os error 2)",
            "openvpn --daemon exited with error",
            "Permission denied (os error 13)",
            "Read-only file system (os error 30)",
            "No space left on device (os error 28)",
        ] {
            assert!(
                is_local_environment_failure(error),
                "{error} is a host problem, not a dead relay"
            );
        }
    }

    #[test]
    fn relay_side_failures_still_penalise() {
        for error in [
            "OpenVPN handshake failed or timed out",
            "Server 219.100.37.87 does not provide an OpenVPN configuration",
        ] {
            assert!(
                !is_local_environment_failure(error),
                "{error} says something about the relay"
            );
        }
    }
}

#[cfg(test)]
mod openvpn_version_tests {
    use super::parse_openvpn_version;

    #[test]
    fn parses_supported_version_boundaries() {
        assert_eq!(parse_openvpn_version("OpenVPN 2.6.12"), Some((2, 6)));
        assert_eq!(parse_openvpn_version("OpenVPN 2.5.5"), Some((2, 5)));
        assert_eq!(parse_openvpn_version("OpenVPN 3.0.0"), Some((3, 0)));
        assert_eq!(parse_openvpn_version("OpenVPN unknown"), None);
        assert_eq!(parse_openvpn_version("OpenVPN"), None);
        assert_eq!(parse_openvpn_version("OpenVPN 2"), None);
        assert_eq!(parse_openvpn_version("OpenVPN 2.x.12"), None);
    }
}

#[cfg(test)]
mod isa_tests {
    use super::{machine_is_aarch64, machine_is_x86_64};

    #[test]
    fn classifies_64bit_machine_names() {
        assert!(machine_is_x86_64("x86_64"));
        assert!(machine_is_x86_64("amd64"));
        assert!(!machine_is_x86_64("aarch64"));
        assert!(machine_is_aarch64("aarch64"));
        assert!(machine_is_aarch64("arm64"));
        assert!(!machine_is_aarch64("x86_64"));
        assert!(!machine_is_x86_64("i686"));
        assert!(!machine_is_aarch64("armv7l"));
    }
}

#[cfg(all(test, unix))]
mod console_free_spawn_tests {
    use super::{quiet_cmd, quiet_detached_cmd};

    #[test]
    fn hidden_helper_still_captures_real_output() {
        // Console suppression must never change what the caller can read: every `ip`, `nft`
        // and firewall probe in the tunnel engine depends on captured stdout.
        let mut command = quiet_cmd("/bin/sh");
        let output = command
            .args(["-c", "printf vpngate-probe"])
            .output()
            .expect("helper process should start");
        assert!(output.status.success());
        assert_eq!(String::from_utf8_lossy(&output.stdout), "vpngate-probe");
    }

    #[test]
    fn detached_helper_preserves_stdio_configuration() {
        let mut command = quiet_detached_cmd("/bin/sh");
        let output = command
            .args(["-c", "printf detached-probe"])
            .output()
            .expect("detached helper should start");
        assert!(output.status.success());
        assert_eq!(String::from_utf8_lossy(&output.stdout), "detached-probe");
    }
}

#[cfg(test)]
mod console_free_regression_tests {
    /// Every program launch in this module must go through a console-free helper; a raw
    /// `Command::new` would let Windows allocate a command-line window for the desktop app.
    ///
    /// The only raw constructors allowed are the two inside `quiet_cmd` /
    /// `quiet_detached_cmd` themselves. `tokio::process` launches set `creation_flags` inline.
    #[test]
    fn process_launches_use_console_free_helpers() {
        // Built at runtime so this test never matches its own source text.
        let needle = format!("{}{}", "Command::", "new(");
        let tokio_needle = format!("tokio::process::{needle}");
        let source = include_str!("desktop_tunnel.rs");
        let raw: Vec<&str> = source
            .lines()
            .map(str::trim)
            .filter(|line| line.contains(&needle))
            .filter(|line| !line.contains(&tokio_needle))
            .filter(|line| !line.starts_with("//"))
            .collect();
        assert_eq!(
            raw.len(),
            2,
            "unexpected raw process spawns (use quiet_cmd/quiet_detached_cmd): {raw:?}"
        );
        for line in raw {
            assert!(
                line.starts_with("let mut cmd = ") && line.ends_with("program);"),
                "unexpected raw process spawn: {line}"
            );
        }
    }
}
