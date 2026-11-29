#[cfg(target_os = "linux")]
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
#[cfg(target_os = "linux")]
use std::thread;
#[cfg(target_os = "linux")]
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};

use crate::cli::CommonArgs;
use crate::transaction::{manifest_relative_path, verify_install};

#[derive(Default)]
pub struct HostSession {
    #[cfg(target_os = "linux")]
    package_manager: Option<PackageManager>,
    #[cfg(target_os = "linux")]
    compile_packages: Vec<String>,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PackageManager {
    Apt,
    Dnf,
    Pacman,
}

#[cfg(target_os = "linux")]
impl PackageManager {
    fn program(self) -> &'static str {
        match self {
            Self::Apt => "apt-get",
            Self::Dnf => "dnf",
            Self::Pacman => "pacman",
        }
    }
}

pub fn system_prefix() -> PathBuf {
    if cfg!(target_os = "windows") {
        default_windows_prefix()
    } else {
        PathBuf::from("/usr/local")
    }
}

pub fn target_home(options: &CommonArgs) -> PathBuf {
    if let Some(home) = options
        .target_home
        .as_ref()
        .filter(|path| path.is_absolute())
    {
        return home.clone();
    }
    #[cfg(target_os = "linux")]
    if let Some(user) = env::var_os("SUDO_USER") {
        if let Some(home) = lookup_user_home(&user.to_string_lossy()) {
            return home;
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(user) = env::var_os("SUDO_USER") {
            if let Some(home) = lookup_user_home(&user.to_string_lossy()) {
                return home;
            }
        }
        if let Some(home) = active_console_home() {
            return home;
        }
    }
    user_home().unwrap_or_else(|| env::temp_dir())
}

pub fn cache_directory(options: &CommonArgs) -> PathBuf {
    if let Some(cache) = options.cache_dir.as_ref().filter(|path| path.is_absolute()) {
        return cache.clone();
    }
    let home = target_home(options);
    #[cfg(target_os = "windows")]
    {
        let local = if options
            .target_home
            .as_ref()
            .is_some_and(|target_home| target_home.is_absolute())
        {
            home.join("AppData/Local")
        } else {
            env::var_os("LOCALAPPDATA")
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join("AppData/Local"))
        };
        return local.join("vpngate");
    }
    #[cfg(target_os = "macos")]
    {
        return home.join("Library/Caches/vpngate");
    }
    #[cfg(target_os = "linux")]
    {
        home.join(".cache/vpngate")
    }
}

pub fn prepare_install<F>(options: &CommonArgs, prefix: &Path, report: &F) -> Result<HostSession>
where
    F: Fn(String) + ?Sized,
{
    let mut session = HostSession::default();
    if options.user_only && current_os() != "windows" {
        report("[skip] Per-user mode skips machine-wide host integration.".to_string());
        return Ok(session);
    }
    if !options.user_only {
        ensure_full_workflow_privileges(options)?;
    }
    cleanup_legacy(options, prefix, true, report)?;
    prepare_runtime_dependencies(options, &mut session, report)?;
    Ok(session)
}

pub fn prepare_uninstall<F>(options: &CommonArgs, prefix: &Path, report: &F) -> Result<()>
where
    F: Fn(String) + ?Sized,
{
    if options.user_only && current_os() != "windows" {
        report("[skip] Per-user mode skips machine-wide host cleanup.".to_string());
        return Ok(());
    }
    if !options.user_only {
        ensure_full_workflow_privileges(options)?;
    }
    cleanup_legacy(options, prefix, false, report)
}

pub fn finish_install<F>(
    options: &CommonArgs,
    prefix: &Path,
    mut session: HostSession,
    report: &F,
) -> Result<()>
where
    F: Fn(String) + ?Sized,
{
    if options.user_only && current_os() != "windows" {
        return Ok(());
    }
    release_compile_packages(options, &mut session, report);
    match current_os() {
        "linux" => finish_linux_install(options, prefix, report)?,
        "macos" => finish_macos_install(options, prefix, report)?,
        "windows" => finish_windows_install(options, prefix, report)?,
        _ => bail!("host integration is unsupported on this OS"),
    }
    Ok(())
}

pub fn release_build_dependencies<F>(options: &CommonArgs, session: &mut HostSession, report: &F)
where
    F: Fn(String) + ?Sized,
{
    release_compile_packages(options, session, report);
}

pub fn finish_uninstall<F>(options: &CommonArgs, prefix: &Path, report: &F) -> Result<()>
where
    F: Fn(String) + ?Sized,
{
    if options.user_only && current_os() != "windows" {
        return Ok(());
    }
    match current_os() {
        "linux" => finish_linux_uninstall(options, prefix, report),
        "macos" => finish_macos_uninstall(options, prefix, report),
        "windows" => finish_windows_uninstall(options, prefix, report),
        _ => bail!("host integration is unsupported on this OS"),
    }
}

fn current_os() -> &'static str {
    if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        "linux"
    }
}

fn default_windows_prefix() -> PathBuf {
    let local = env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| user_home().map(|home| home.join("AppData/Local")))
        .unwrap_or_else(|| PathBuf::from("C:/Users/Default/AppData/Local"));
    local.join("Programs/VPNGate")
}

fn user_home() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        env::var_os("USERPROFILE").map(PathBuf::from)
    }
    #[cfg(not(windows))]
    {
        env::var_os("HOME").map(PathBuf::from)
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn lookup_user_home(user: &str) -> Option<PathBuf> {
    let user = std::ffi::CString::new(user).ok()?;
    let entry = unsafe { libc::getpwnam(user.as_ptr()) };
    if entry.is_null() {
        return None;
    }
    let home = unsafe { std::ffi::CStr::from_ptr((*entry).pw_dir) }
        .to_string_lossy()
        .into_owned();
    let path = PathBuf::from(home);
    path.is_absolute().then_some(path)
}

#[cfg(target_os = "macos")]
fn active_console_home() -> Option<PathBuf> {
    let user = Command::new("/usr/bin/stat")
        .args(["-f", "%Su", "/dev/console"])
        .output()
        .ok()?;
    let user = String::from_utf8_lossy(&user.stdout).trim().to_string();
    if user.is_empty() || matches!(user.as_str(), "root" | "loginwindow" | "_mbsetupuser") {
        return None;
    }
    let output = Command::new("/usr/bin/dscl")
        .args([".", "-read", &format!("/Users/{user}"), "NFSHomeDirectory"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let line = String::from_utf8_lossy(&output.stdout);
    let home = line.strip_prefix("NFSHomeDirectory: ")?.trim();
    let path = PathBuf::from(home);
    path.is_absolute().then_some(path)
}

fn ensure_full_workflow_privileges(options: &CommonArgs) -> Result<()> {
    if options.dry_run {
        return Ok(());
    }
    #[cfg(unix)]
    ensure!(
        is_root(),
        "full system install requires administrator privileges; rerun with sudo or use --user-only"
    );
    #[cfg(windows)]
    if !windows_is_admin() {
        bail!(
            "full Windows host integration requires an elevated administrator session; accept the UAC prompt or use --user-only"
        );
    }
    Ok(())
}

#[cfg(unix)]
fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

#[cfg(not(unix))]
fn is_root() -> bool {
    false
}

#[cfg(windows)]
#[repr(C)]
struct TokenElevation {
    token_is_elevated: u32,
}

#[cfg(windows)]
#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenProcessToken(
        process: *mut std::ffi::c_void,
        access: u32,
        token: *mut *mut std::ffi::c_void,
    ) -> i32;
    fn GetTokenInformation(
        token: *mut std::ffi::c_void,
        information_class: u32,
        information: *mut std::ffi::c_void,
        information_length: u32,
        return_length: *mut u32,
    ) -> i32;
}

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> *mut std::ffi::c_void;
    fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
}

#[cfg(windows)]
fn windows_is_admin() -> bool {
    let mut token = std::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), 0x0008, &mut token) } == 0 || token.is_null()
    {
        return false;
    }
    let mut elevation = TokenElevation {
        token_is_elevated: 0,
    };
    let mut returned = 0u32;
    let queried = unsafe {
        GetTokenInformation(
            token,
            20,
            &mut elevation as *mut TokenElevation as *mut std::ffi::c_void,
            std::mem::size_of::<TokenElevation>() as u32,
            &mut returned,
        )
    };
    unsafe { CloseHandle(token) };
    queried != 0 && elevation.token_is_elevated != 0
}

#[cfg(not(windows))]
fn windows_is_admin() -> bool {
    false
}

fn cleanup_legacy<F>(
    options: &CommonArgs,
    prefix: &Path,
    installing: bool,
    report: &F,
) -> Result<()>
where
    F: Fn(String) + ?Sized,
{
    match current_os() {
        "linux" => cleanup_linux(options, prefix, installing, report),
        "macos" => cleanup_macos(options, prefix, installing, report),
        "windows" => cleanup_windows(options, prefix, installing, report),
        _ => bail!("host cleanup is unsupported on this OS"),
    }
}

fn cleanup_linux<F>(options: &CommonArgs, prefix: &Path, installing: bool, report: &F) -> Result<()>
where
    F: Fn(String) + ?Sized,
{
    let cache = cache_directory(options);
    let system_cli = system_prefix().join("bin/vpngate");
    if installed_client_is_safe(&system_prefix(), &system_cli) {
        let mut command = Command::new(&system_cli);
        command
            .args(["disconnect"])
            .env("VPNGATE_CACHE_DIR", &cache);
        if options.dry_run {
            report(format!(
                "[plan] Disconnect any active session using {} disconnect.",
                system_cli.display()
            ));
        } else if let Err(error) =
            run_and_report(command, "disconnect legacy VPN Gate session", report)
        {
            report(format!(
                "[warn] Legacy client disconnect did not complete: {error}"
            ));
        }
    } else if options.dry_run {
        report("[plan] Check for an existing VPN Gate CLI and disconnect its active session before cleanup.".to_string());
    }
    stop_linux_product_processes(options, report)?;
    remove_network_manager_profiles(options, report)?;
    clear_linux_xfrm_nft(options, report)?;

    let home = target_home(options);
    let mut files = vec![
        PathBuf::from("/usr/local/bin/vpngate.py"),
        PathBuf::from("/usr/local/bin/vpngate-launcher"),
        PathBuf::from("/usr/local/bin/vpngate-launcher.py"),
        PathBuf::from("/usr/share/applications/vpngate.desktop"),
        PathBuf::from("/usr/share/applications/vpngate-gui.desktop"),
        PathBuf::from("/root/.local/bin/vpngate"),
        PathBuf::from("/root/.local/bin/vpngate-gui"),
        PathBuf::from("/root/.local/bin/vpngate.py"),
        PathBuf::from("/root/.local/bin/vpngate-launcher"),
        PathBuf::from("/root/.local/bin/vpngate-launcher.py"),
        PathBuf::from("/root/.local/share/applications/vpngate.desktop"),
        PathBuf::from("/root/.local/share/applications/vpngate-gui.desktop"),
        home.join(".local/bin/vpngate"),
        home.join(".local/bin/vpngate-gui"),
        home.join(".local/bin/vpngate.py"),
        home.join(".local/bin/vpngate-launcher"),
        home.join(".local/bin/vpngate-launcher.py"),
        home.join(".local/share/applications/vpngate.desktop"),
        home.join(".local/share/applications/vpngate-gui.desktop"),
        PathBuf::from("/usr/share/icons/hicolor/scalable/apps/vpngate.svg"),
        PathBuf::from("/usr/share/pixmaps/vpngate.png"),
        PathBuf::from("/usr/local/bin/__pycache__"),
        PathBuf::from("/run/vpngate-l2tp"),
    ];
    if !manifest_path_exists(prefix) {
        files.extend(legacy_current_files(prefix));
    }
    for size in [16, 24, 32, 48, 64, 128, 256, 512] {
        files.push(PathBuf::from(format!(
            "/usr/share/icons/hicolor/{size}x{size}/apps/vpngate.png"
        )));
    }
    for path in files {
        let recursive = path.ends_with("vpngate-l2tp") || path.ends_with("__pycache__");
        remove_known_path(
            options,
            &path,
            report,
            "legacy VPN Gate artifact",
            recursive,
        );
    }
    let root_cache = PathBuf::from("/root/.cache/vpngate");
    cleanup_transient_cache(options, &cache, report);
    cleanup_transient_cache(options, &root_cache, report);

    if !installing {
        let system_prefix = system_prefix();
        let system_manifest = manifest_path_exists(&system_prefix);
        for path in [
            PathBuf::from("/usr/local/bin/vpngate"),
            PathBuf::from("/usr/local/bin/vpngate-gui"),
            PathBuf::from("/usr/local/bin/vpngate.py"),
            PathBuf::from("/usr/local/bin/vpngate-launcher"),
            PathBuf::from("/usr/local/bin/vpngate-launcher.py"),
            PathBuf::from("/usr/share/applications/vpngate.desktop"),
            PathBuf::from("/usr/share/applications/vpngate-gui.desktop"),
            PathBuf::from("/usr/share/icons/hicolor/scalable/apps/vpngate.svg"),
            PathBuf::from("/usr/share/pixmaps/vpngate.png"),
        ] {
            let is_manifest_owned_system_binary = system_manifest
                && (path == system_prefix.join("bin/vpngate")
                    || path == system_prefix.join("bin/vpngate-gui"));
            if !is_manifest_owned_system_binary {
                remove_known_path(
                    options,
                    &path,
                    report,
                    "legacy VPN Gate installation file",
                    false,
                );
            }
        }
        for size in [16, 24, 32, 48, 64, 128, 256, 512] {
            remove_known_path(
                options,
                &PathBuf::from(format!(
                    "/usr/share/icons/hicolor/{size}x{size}/apps/vpngate.png"
                )),
                report,
                "legacy VPN Gate icon",
                false,
            );
        }
        for state in [
            cache.clone(),
            target_home(options).join(".config/vpngate"),
            root_cache.clone(),
            PathBuf::from("/root/.config/vpngate"),
        ] {
            remove_known_path(options, &state, report, "VPN Gate app state", true);
        }
    }

    if !installing && options.purge_packages {
        purge_xl2tpd(options, report);
    }
    Ok(())
}

fn cleanup_macos<F>(options: &CommonArgs, prefix: &Path, installing: bool, report: &F) -> Result<()>
where
    F: Fn(String) + ?Sized,
{
    let cache = cache_directory(options);
    let root_cache = PathBuf::from("/root/.cache/vpngate");
    let markers = [
        "active_state.json",
        "openvpn.pid",
        "monitor.pid",
        "ikev1.pid",
    ];
    let has_session = Path::new("/run/vpngate-l2tp").exists()
        || [&cache, &root_cache]
            .iter()
            .any(|dir| markers.iter().any(|name| dir.join(name).exists()));
    let cli = system_prefix().join("bin/vpngate");
    if has_session && installed_client_is_safe(&system_prefix(), &cli) {
        if options.dry_run {
            report(format!(
                "[plan] Disconnect active VPN Gate session using {}.",
                cli.display()
            ));
        } else {
            let cache_env = cache.to_string_lossy().into_owned();
            match run_as_target_user(
                options,
                &cli,
                &["--cache-dir", cache_env.as_str(), "disconnect"],
                &[("VPNGATE_CACHE_DIR", cache_env.as_str())],
            ) {
                Ok(output) if output.status.success() => {
                    report_output(&output, report);
                    report(
                        "[ok] Asked the installed VPN Gate CLI to disconnect any active session."
                            .to_string(),
                    );
                }
                Ok(output) => {
                    report_output(&output, report);
                    report("[warn] Legacy client disconnect did not complete.".to_string());
                }
                Err(error) => report(format!(
                    "[warn] Legacy client disconnect did not complete: {error}"
                )),
            }
        }
    } else if options.dry_run {
        report("[plan] Check for an active VPN Gate session and disconnect it before changing installed files.".to_string());
    }

    let home = target_home(options);
    let mut files = vec![
        PathBuf::from("/usr/local/bin/vpngate.py"),
        PathBuf::from("/usr/local/bin/vpngate.ps1"),
        PathBuf::from("/usr/local/bin/vpngate-launcher"),
        PathBuf::from("/usr/local/bin/vpngate-launcher.py"),
        PathBuf::from("/root/.local/bin/vpngate"),
        PathBuf::from("/root/.local/bin/vpngate-gui"),
        PathBuf::from("/root/.local/bin/vpngate.py"),
        PathBuf::from("/root/.local/bin/vpngate-launcher"),
        PathBuf::from("/root/.local/bin/vpngate-launcher.py"),
        PathBuf::from("/root/.local/share/applications/vpngate.desktop"),
        PathBuf::from("/root/.local/share/applications/vpngate-gui.desktop"),
        home.join(".local/bin/vpngate"),
        home.join(".local/bin/vpngate-gui"),
        home.join(".local/bin/vpngate.py"),
        home.join(".local/bin/vpngate-launcher"),
        home.join(".local/bin/vpngate-launcher.py"),
        home.join(".local/share/applications/vpngate.desktop"),
        home.join(".local/share/applications/vpngate-gui.desktop"),
    ];
    if !manifest_path_exists(prefix) {
        files.extend(legacy_macos_current_files(prefix));
    }
    if installing {
        files.push(home.join(".cargo/bin/vpngate"));
    } else {
        files.extend([
            cache.clone(),
            home.join("Library/Caches/vpngate"),
            home.join(".config/vpngate"),
            root_cache.clone(),
            PathBuf::from("/root/.config/vpngate"),
        ]);
    }
    for path in files {
        let recursive = path.ends_with("vpngate") && (path == cache || path == root_cache)
            || path.ends_with("Caches/vpngate")
            || path.ends_with(".config/vpngate");
        remove_known_path(
            options,
            &path,
            report,
            "legacy VPN Gate artifact or app state",
            recursive,
        );
    }
    if installing {
        cleanup_transient_cache(options, &cache, report);
        cleanup_transient_cache(options, &root_cache, report);
    } else if options.purge_packages {
        report("[skip] --purge-packages applies to Linux xl2tpd only; macOS Homebrew packages are left installed.".to_string());
    }
    Ok(())
}

#[cfg(windows)]
fn cleanup_windows<F>(
    options: &CommonArgs,
    prefix: &Path,
    installing: bool,
    report: &F,
) -> Result<()>
where
    F: Fn(String) + ?Sized,
{
    let cache = cache_directory(options);
    if !options.user_only && windows_is_admin() {
        let cli = prefix.join("vpngate.exe");
        if installed_client_is_safe(prefix, &cli) {
            if options.dry_run {
                report(format!(
                    "[plan] Disconnect any active session using {} disconnect.",
                    cli.display()
                ));
            } else {
                let mut command = Command::new(cli);
                command
                    .args(["--uac-elevated", "--cache-dir"])
                    .arg(&cache)
                    .arg("disconnect");
                let _ = run_and_report(command, "disconnect legacy VPN Gate session", report);
            }
        }
    }
    optional_command(
        options,
        "rasdial.exe",
        &["VPNGate-L2TP", "/DISCONNECT"],
        "Disconnect VPNGate-L2TP RAS connection",
        report,
    );
    let powershell = if find_program("powershell.exe").is_some() {
        "powershell.exe"
    } else {
        "pwsh.exe"
    };
    let script = "$ErrorActionPreference='SilentlyContinue'; Get-CimInstance Win32_Process -Filter \"Name = 'openvpn.exe'\" | Where-Object { $_.CommandLine -and $_.CommandLine -match 'vpngate' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }; Get-Process -Name 'openvpn-gui' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue";
    optional_command(
        options,
        powershell,
        &["-NoProfile", "-NonInteractive", "-Command", script],
        "Stop VPN Gate OpenVPN processes",
        report,
    );

    for name in ["vpngate.py", "vpngate.ps1", "vpngate.cmd"] {
        remove_known_path(
            options,
            &prefix.join(name),
            report,
            "legacy VPN Gate shim",
            false,
        );
    }
    if !manifest_path_exists(prefix) {
        for name in [
            "vpngate.exe",
            "vpngate-gui.exe",
            "vpngate.ico",
            "vpngate-256.png",
        ] {
            remove_known_path(
                options,
                &prefix.join(name),
                report,
                "untracked legacy VPN Gate file",
                false,
            );
        }
    }
    if !installing {
        delete_vpn_profile(options, report);
        if !options.user_only && windows_is_admin() {
            remove_windows_firewall_rules(options, report);
        }
        remove_known_path(options, &cache, report, "VPN Gate local app state", true);
    } else {
        cleanup_transient_cache(options, &cache, report);
    }
    Ok(())
}

#[cfg(windows)]
#[link(name = "rasapi32")]
unsafe extern "system" {
    fn RasDeleteEntryW(phonebook: *const u16, entry: *const u16) -> u32;
}

#[cfg(windows)]
fn delete_vpn_profile<F>(options: &CommonArgs, report: &F)
where
    F: Fn(String) + ?Sized,
{
    if options.dry_run {
        report("[plan] Disconnect and remove the per-user RAS profile VPNGate-L2TP.".to_string());
        if !options.user_only && windows_is_admin() {
            report("[plan] Remove the all-user RAS profile VPNGate-L2TP.".to_string());
        }
        return;
    }

    use std::iter::once;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    let entry: Vec<u16> = "VPNGate-L2TP".encode_utf16().chain(once(0)).collect();
    let user_result = unsafe { RasDeleteEntryW(ptr::null(), entry.as_ptr()) };
    if user_result == 0 {
        report("[ok] Removed the per-user VPNGate-L2TP RAS profile.".to_string());
    }
    if !options.user_only && windows_is_admin() {
        if let Some(program_data) = env::var_os("ProgramData") {
            let phonebook =
                PathBuf::from(program_data).join("Microsoft/Network/Connections/Pbk/rasphone.pbk");
            if phonebook.is_file() {
                let path: Vec<u16> = phonebook.as_os_str().encode_wide().chain(once(0)).collect();
                let global_result = unsafe { RasDeleteEntryW(path.as_ptr(), entry.as_ptr()) };
                if global_result == 0 {
                    report("[ok] Removed the all-user VPNGate-L2TP RAS profile.".to_string());
                }
            }
        }
    }
}

#[cfg(not(windows))]
fn cleanup_windows<F>(
    _options: &CommonArgs,
    _prefix: &Path,
    _installing: bool,
    _report: &F,
) -> Result<()>
where
    F: Fn(String) + ?Sized,
{
    Ok(())
}

fn legacy_current_files(prefix: &Path) -> Vec<PathBuf> {
    let mut files = vec![
        prefix.join("bin/vpngate"),
        prefix.join("bin/vpngate-gui"),
        prefix.join("share/icons/hicolor/scalable/apps/vpngate.svg"),
        prefix.join("share/applications/vpngate-gui.desktop"),
        prefix.join("share/vpngate/LICENSE"),
    ];
    for size in [16, 24, 32, 48, 64, 128, 256, 512] {
        files.push(prefix.join(format!(
            "share/icons/hicolor/{size}x{size}/apps/vpngate.png"
        )));
    }
    files
}

fn legacy_macos_current_files(prefix: &Path) -> Vec<PathBuf> {
    vec![
        prefix.join("bin/vpngate"),
        prefix.join("bin/vpngate-gui"),
        prefix.join("share/vpngate/LICENSE"),
    ]
}

fn manifest_path_exists(prefix: &Path) -> bool {
    let path = prefix.join(manifest_relative_path(prefix));
    path.exists() || fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink())
}

fn is_executable_client(path: &Path) -> bool {
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return false;
    };
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o111 == 0 {
            return false;
        }
    }
    #[cfg(windows)]
    if !path
        .extension()
        .is_some_and(|extension| extension.to_string_lossy().eq_ignore_ascii_case("exe"))
    {
        return false;
    }
    true
}

fn installed_client_is_safe(prefix: &Path, client: &Path) -> bool {
    if !is_executable_client(client) {
        return false;
    }
    if manifest_path_exists(prefix) {
        let report = |_| {};
        verify_install(prefix, manifest_relative_path(prefix), &report).is_ok()
    } else {
        true
    }
}

fn remove_known_path<F>(
    options: &CommonArgs,
    path: &Path,
    report: &F,
    description: &str,
    recursive: bool,
) where
    F: Fn(String) + ?Sized,
{
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return;
    };
    if options.dry_run {
        report(format!("[plan] Remove {description}: {}", path.display()));
        return;
    }
    let result = if metadata.file_type().is_symlink() || metadata.is_file() {
        fs::remove_file(path)
    } else if metadata.is_dir() && recursive {
        fs::remove_dir_all(path)
    } else {
        return;
    };
    if let Err(error) = result {
        report(format!(
            "[warn] Could not remove {description} {}: {error}",
            path.display()
        ));
    } else {
        report(format!("[ok] Removed {description}: {}", path.display()));
    }
}

fn cleanup_transient_cache<F>(options: &CommonArgs, directory: &Path, report: &F)
where
    F: Fn(String) + ?Sized,
{
    let Ok(meta) = fs::symlink_metadata(directory) else {
        return;
    };
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return;
    }
    for name in [
        "active_state.json",
        "ikev1_state.json",
        "ikev1.pid",
        "openvpn.pid",
        "monitor.pid",
        "l2tp_route.json",
        "resolv.conf.bak",
        "ui_socks",
        "ui-control.json",
        "ui-control.json.lock",
        "ui-observer.log",
    ] {
        remove_known_path(
            options,
            &directory.join(name),
            report,
            "known VPN Gate cache file",
            false,
        );
    }
    if options.dry_run {
        report(format!(
            "[plan] Remove top-level VPN Gate .ovpn, .tmp, and .bak files in {}",
            directory.display()
        ));
        return;
    }
    if let Ok(entries) = fs::read_dir(directory) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().is_some_and(|extension| {
                matches!(extension.to_string_lossy().as_ref(), "ovpn" | "tmp" | "bak")
            }) {
                remove_known_path(
                    options,
                    &path,
                    report,
                    "transient VPN Gate cache file",
                    false,
                );
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn decode_proc_command(raw: &[u8]) -> String {
    raw.split(|byte| *byte == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect::<Vec<_>>()
        .join(" ")
        .trim()
        .to_string()
}

#[cfg(target_os = "linux")]
fn stop_linux_product_processes<F>(options: &CommonArgs, report: &F) -> Result<()>
where
    F: Fn(String) + ?Sized,
{
    let protected = protected_linux_pids();
    let own_name = env::current_exe()
        .ok()
        .and_then(|path| {
            path.file_name()
                .map(|name| name.to_string_lossy().to_string())
        })
        .unwrap_or_default();
    let mut matches = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let Ok(pid) = name.parse::<i32>() else {
            continue;
        };
        if protected.contains(&pid) {
            continue;
        }
        let path = entry.path().join("cmdline");
        let Ok(raw) = fs::read(path) else { continue };
        if raw.is_empty() {
            continue;
        }
        let command = decode_proc_command(&raw);
        if command.is_empty()
            || command.to_lowercase().contains("install-vpngate")
            || command.to_lowercase().contains(&own_name.to_lowercase())
        {
            continue;
        }
        let executable = command.split_whitespace().next().unwrap_or_default();
        let base = Path::new(executable)
            .file_name()
            .unwrap_or_default()
            .to_string_lossy();
        let lower = command.to_lowercase();
        let product = lower.contains("vpngate-launcher")
            || ((lower.contains(" _monitor ") || lower.contains(" _ikev1 "))
                && lower.contains("vpngate"))
            || (base == "openvpn" && (lower.contains("vpngate-") || lower.contains("/vpngate/")))
            || ((base == "xl2tpd" || base == "pppd") && lower.contains("/run/vpngate-l2tp"));
        if product {
            matches.push((pid, command));
        }
    }
    for (pid, command) in &matches {
        if options.dry_run {
            report(format!(
                "[plan] Stop product-specific process PID {pid}: {command}"
            ));
        } else if unsafe { libc::kill(*pid, libc::SIGTERM) } == 0 {
            report(format!("[ok] Sent TERM to VPN Gate process PID {pid}."));
        }
    }
    if options.dry_run {
        return Ok(());
    }
    thread::sleep(Duration::from_secs(1));
    for (pid, original) in matches {
        let Ok(raw) = fs::read(format!("/proc/{pid}/cmdline")) else {
            continue;
        };
        let current = decode_proc_command(&raw);
        if current == original && unsafe { libc::kill(pid, libc::SIGKILL) } == 0 {
            report(format!(
                "[ok] Force-stopped remaining VPN Gate process PID {pid}."
            ));
        }
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn stop_linux_product_processes<F>(_options: &CommonArgs, _report: &F) -> Result<()>
where
    F: Fn(String) + ?Sized,
{
    Ok(())
}

#[cfg(target_os = "linux")]
fn protected_linux_pids() -> BTreeSet<i32> {
    let mut result = BTreeSet::new();
    let mut current = std::process::id() as i32;
    for _ in 0..64 {
        if current <= 1 || !result.insert(current) {
            break;
        }
        let Ok(status) = fs::read_to_string(format!("/proc/{current}/status")) else {
            break;
        };
        let parent = status.lines().find_map(|line| {
            line.strip_prefix("PPid:")
                .and_then(|value| value.trim().parse::<i32>().ok())
        });
        let Some(parent) = parent else { break };
        if parent == current {
            break;
        }
        current = parent;
    }
    result
}

#[cfg(target_os = "linux")]
fn decode_nmcli_field(value: &str) -> String {
    let mut decoded = String::new();
    let mut escaped = false;
    for character in value.chars() {
        if escaped {
            decoded.push(character);
            escaped = false;
        } else if character == '\\' {
            escaped = true;
        } else {
            decoded.push(character);
        }
    }
    if escaped {
        decoded.push('\\');
    }
    decoded
}

#[cfg(target_os = "linux")]
fn parse_nmcli_fields(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut escaped = false;
    for character in line.chars() {
        if escaped {
            current.push('\\');
            current.push(character);
            escaped = false;
        } else if character == '\\' {
            escaped = true;
        } else if character == ':' {
            fields.push(decode_nmcli_field(&current));
            current.clear();
        } else {
            current.push(character);
        }
    }
    if escaped {
        current.push('\\');
    }
    fields.push(decode_nmcli_field(&current));
    fields
}

#[cfg(target_os = "linux")]
fn remove_network_manager_profiles<F>(options: &CommonArgs, report: &F) -> Result<()>
where
    F: Fn(String) + ?Sized,
{
    if options.dry_run {
        report("[plan] Find NetworkManager profiles named vpngate-*; disconnect and delete only those profiles.".to_string());
        return Ok(());
    }
    if find_program("nmcli").is_none() {
        return Ok(());
    }
    let output = Command::new("nmcli")
        .args(["-t", "-f", "UUID,NAME,TYPE", "connection", "show"])
        .output();
    let Ok(output) = output else { return Ok(()) };
    if !output.status.success() {
        return Ok(());
    }
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let fields = parse_nmcli_fields(line);
        if fields.len() < 2 || !fields[1].starts_with("vpngate-") || fields[0].is_empty() {
            continue;
        }
        let uuid = &fields[0];
        let name = &fields[1];
        optional_command(
            options,
            "nmcli",
            &["--wait", "5", "connection", "down", "uuid", uuid],
            &format!("Disconnect NetworkManager profile {name}"),
            report,
        );
        optional_command(
            options,
            "nmcli",
            &["connection", "delete", "uuid", uuid],
            &format!("Remove NetworkManager profile {name}"),
            report,
        );
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn remove_network_manager_profiles<F>(_options: &CommonArgs, _report: &F) -> Result<()>
where
    F: Fn(String) + ?Sized,
{
    Ok(())
}

#[cfg(target_os = "linux")]
fn clear_linux_xfrm_nft<F>(options: &CommonArgs, report: &F) -> Result<()>
where
    F: Fn(String) + ?Sized,
{
    if options.dry_run {
        report("[plan] Delete XFRM policies with priority 1701, ESP states with reqid 17010, and nftables rules tagged vpngate-l2tp.".to_string());
        return Ok(());
    }
    if find_program("ip").is_some() {
        if let Ok(output) = Command::new("ip").args(["xfrm", "policy"]).output() {
            if String::from_utf8_lossy(&output.stdout).contains("priority 1701") {
                optional_command(
                    options,
                    "ip",
                    &["xfrm", "policy", "deleteall", "priority", "1701"],
                    "Clear VPN Gate XFRM policies",
                    report,
                );
            }
        }
        if let Ok(output) = Command::new("ip").args(["xfrm", "state"]).output() {
            if String::from_utf8_lossy(&output.stdout).contains("reqid 17010") {
                optional_command(
                    options,
                    "ip",
                    &["xfrm", "state", "deleteall", "reqid", "17010"],
                    "Clear VPN Gate ESP states",
                    report,
                );
            }
        }
    }
    if find_program("nft").is_some() {
        if let Ok(output) = Command::new("nft")
            .args(["-a", "list", "chain", "inet", "filter", "input"])
            .output()
        {
            for line in String::from_utf8_lossy(&output.stdout)
                .lines()
                .filter(|line| line.contains("vpngate-l2tp"))
            {
                if let Some(handle) = line
                    .split("handle")
                    .nth(1)
                    .and_then(|part| part.split_whitespace().next())
                {
                    optional_command(
                        options,
                        "nft",
                        &[
                            "delete", "rule", "inet", "filter", "input", "handle", handle,
                        ],
                        "Remove VPN Gate nftables rule",
                        report,
                    );
                }
            }
        }
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn clear_linux_xfrm_nft<F>(_options: &CommonArgs, _report: &F) -> Result<()>
where
    F: Fn(String) + ?Sized,
{
    Ok(())
}

fn prepare_runtime_dependencies<F>(
    options: &CommonArgs,
    session: &mut HostSession,
    report: &F,
) -> Result<()>
where
    F: Fn(String) + ?Sized,
{
    #[cfg(not(target_os = "linux"))]
    let _ = session;

    if options.skip_deps {
        report(
            "[skip] System runtime/build dependency installation was requested to be skipped."
                .to_string(),
        );
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
        let manager = if find_program("apt-get").is_some() {
            Some(PackageManager::Apt)
        } else if find_program("dnf").is_some() {
            Some(PackageManager::Dnf)
        } else if find_program("pacman").is_some() {
            Some(PackageManager::Pacman)
        } else {
            None
        };
        if let Some(manager) = manager {
            let (runtime, optional) = match manager {
                PackageManager::Apt => (
                    vec![
                        "openvpn",
                        "xl2tpd",
                        "ppp",
                        "iproute2",
                        "curl",
                        "ca-certificates",
                        "tar",
                    ],
                    vec![
                        "network-manager-openvpn",
                        "network-manager-openvpn-gnome",
                        "libnotify-bin",
                    ],
                ),
                PackageManager::Dnf => (
                    vec![
                        "openvpn",
                        "xl2tpd",
                        "ppp",
                        "iproute",
                        "curl",
                        "ca-certificates",
                        "tar",
                    ],
                    vec![
                        "NetworkManager-openvpn",
                        "NetworkManager-openvpn-gnome",
                        "libnotify",
                    ],
                ),
                PackageManager::Pacman => (
                    vec![
                        "openvpn",
                        "xl2tpd",
                        "ppp",
                        "iproute2",
                        "curl",
                        "ca-certificates",
                        "tar",
                    ],
                    vec!["networkmanager-openvpn", "libnotify"],
                ),
            };
            if matches!(manager, PackageManager::Apt) {
                required_command(
                    options,
                    "apt-get",
                    &["update", "-qq"],
                    "Refresh apt package indexes",
                    report,
                )?;
            }
            let args: Vec<String> = match manager {
                PackageManager::Apt => vec![
                    "install".into(),
                    "-y".into(),
                    "-o".into(),
                    "APT::Keep-Downloaded-Packages=false".into(),
                ],
                PackageManager::Dnf => vec!["install".into(), "-y".into()],
                PackageManager::Pacman => {
                    vec!["-Sy".into(), "--needed".into(), "--noconfirm".into()]
                }
            };
            let mut runtime_args = args;
            runtime_args.extend(runtime.into_iter().map(str::to_string));
            required_command_owned(
                options,
                manager.program(),
                &runtime_args,
                "Install VPN runtime packages",
                report,
            )?;
            let mut optional_args = match manager {
                PackageManager::Apt => vec![
                    "install".to_string(),
                    "-y".to_string(),
                    "--no-install-recommends".to_string(),
                ],
                PackageManager::Dnf => vec!["install".to_string(), "-y".to_string()],
                PackageManager::Pacman => vec![
                    "-S".to_string(),
                    "--needed".to_string(),
                    "--noconfirm".to_string(),
                ],
            };
            optional_args.extend(optional.into_iter().map(str::to_string));
            optional_command_owned(
                options,
                manager.program(),
                &optional_args,
                "Install optional desktop VPN integrations",
                report,
            );
            install_compile_packages(options, manager, session, report)?;
        } else {
            report("[warn] No supported Linux package manager was detected; install VPN runtime and build dependencies manually.".to_string());
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(xcode_select) = find_program("xcode-select") {
            let selected = Command::new(&xcode_select).arg("-p").output();
            if selected
                .as_ref()
                .map(|output| !output.status.success())
                .unwrap_or(true)
            {
                optional_command(
                    options,
                    &xcode_select.to_string_lossy(),
                    &["--install"],
                    "Request Apple Command Line Tools installation",
                    report,
                );
                report("[warn] Complete the Apple Command Line Tools installation, then rerun if the compiler is still unavailable.".to_string());
            }
        } else {
            report("[warn] xcode-select was not found; install Apple Command Line Tools before compiling from source.".to_string());
        }
        if options.skip_openvpn {
            report("[skip] OpenVPN installation was disabled with --skip-openvpn.".to_string());
        } else if let Some(brew) = find_program("brew").or_else(|| {
            ["/opt/homebrew/bin/brew", "/usr/local/bin/brew"]
                .iter()
                .map(PathBuf::from)
                .find(|path| path.is_file())
        }) {
            let user = target_user(options);
            if options.dry_run {
                report(format!(
                    "[plan] As the target user, check Homebrew for OpenVPN and install it with: {} install openvpn",
                    brew.display()
                ));
            } else {
                let list = run_as_target_user(options, &brew, &["list", "openvpn"], &[]);
                if list.as_ref().is_ok_and(|output| output.status.success()) {
                    report("[ok] OpenVPN is already installed via Homebrew.".to_string());
                } else if user.is_some() {
                    let output = run_as_target_user(options, &brew, &["install", "openvpn"], &[])?;
                    report_output(&output, report);
                    ensure!(
                        output.status.success(),
                        "Homebrew could not install OpenVPN"
                    );
                } else {
                    report("[skip] No active console user was found; Homebrew/OpenVPN provisioning was skipped.".to_string());
                }
            }
        } else {
            report("[skip] Homebrew was not detected; install OpenVPN manually if the client requires it.".to_string());
        }
    }
    #[cfg(windows)]
    {
        if options.skip_openvpn {
            report("[skip] OpenVPN installation was disabled with --skip-openvpn.".to_string());
        } else {
            let existing = openvpn_executable();
            if existing.is_some() && !options.install_openvpn {
                report(format!(
                    "[ok] OpenVPN is already installed: {}",
                    existing.as_ref().unwrap().display()
                ));
            } else if find_program("winget.exe").is_none() {
                report(if existing.is_none() {
                    "[warn] WinGet is unavailable; OpenVPN Community was not installed automatically.".to_string()
                } else {
                    "[warn] WinGet is unavailable; existing OpenVPN installation was left unchanged.".to_string()
                });
            } else {
                let mut args = vec![
                    "install",
                    "-e",
                    "--id",
                    "OpenVPNTechnologies.OpenVPN",
                    "--silent",
                    "--accept-package-agreements",
                    "--accept-source-agreements",
                ];
                if !options.user_only && windows_is_admin() {
                    args.extend([
                        "--override",
                        "/qn /norestart ADDLOCAL=OpenVPN,OpenVPN.Service,Drivers,Drivers.OvpnDco,Drivers.TAPWindows6 REMOVE=OpenVPN.GUI,OpenVPN.GUI.OnLogon",
                    ]);
                }
                optional_command(
                    options,
                    "winget.exe",
                    &args,
                    if options.install_openvpn {
                        "Install or repair headless OpenVPN Community"
                    } else {
                        "Install missing OpenVPN Community runtime"
                    },
                    report,
                );
                if !options.dry_run && openvpn_executable().is_none() {
                    report("[warn] OpenVPN was not detected after the WinGet operation; the installer will continue.".to_string());
                }
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn install_compile_packages<F>(
    options: &CommonArgs,
    manager: PackageManager,
    session: &mut HostSession,
    report: &F,
) -> Result<()>
where
    F: Fn(String) + ?Sized,
{
    if options.skip_deps {
        return Ok(());
    }
    let compiler_found = ["cc", "gcc", "clang"]
        .iter()
        .any(|name| find_program(name).is_some());
    let packages: Vec<&str> = match manager {
        PackageManager::Apt => {
            let mut packages = vec![
                "pkg-config",
                "libwayland-dev",
                "libxkbcommon-dev",
                "libxkbcommon-x11-dev",
                "libx11-dev",
                "libxrandr-dev",
                "libxi-dev",
                "libxcursor-dev",
                "libxinerama-dev",
                "libegl1-mesa-dev",
                "libgl1-mesa-dev",
                "libfontconfig1-dev",
            ];
            if !compiler_found {
                packages.extend(["gcc", "libc6-dev"]);
            }
            packages
        }
        PackageManager::Dnf => {
            let mut packages = vec![
                "pkgconf-pkg-config",
                "wayland-devel",
                "libxkbcommon-devel",
                "libxkbcommon-x11-devel",
                "libX11-devel",
                "libXrandr-devel",
                "libXi-devel",
                "libXcursor-devel",
                "libXinerama-devel",
                "mesa-libEGL-devel",
                "mesa-libGL-devel",
                "fontconfig-devel",
            ];
            if !compiler_found {
                packages.extend(["gcc", "glibc-devel"]);
            }
            packages
        }
        PackageManager::Pacman => {
            let mut packages = vec![
                "pkgconf",
                "wayland",
                "libxkbcommon",
                "libx11",
                "libxrandr",
                "libxi",
                "libxcursor",
                "libxinerama",
                "mesa",
                "fontconfig",
            ];
            if !compiler_found {
                packages.push("gcc");
            }
            packages
        }
    };
    let mut missing = Vec::new();
    for package in &packages {
        if !package_installed(manager, package) {
            missing.push((*package).to_string());
        }
    }
    if missing.is_empty() {
        report("[ok] Native compiler and GUI build headers are already installed.".to_string());
        return Ok(());
    }
    let mut args: Vec<String> = match manager {
        PackageManager::Apt => vec![
            "install".into(),
            "-y".into(),
            "-o".into(),
            "APT::Keep-Downloaded-Packages=false".into(),
        ],
        PackageManager::Dnf => vec!["install".into(), "-y".into()],
        PackageManager::Pacman => vec!["-S".into(), "--needed".into(), "--noconfirm".into()],
    };
    args.extend(missing.iter().cloned());
    if matches!(manager, PackageManager::Apt) {
        required_command_owned(
            options,
            manager.program(),
            &args,
            "Install temporary native build dependencies",
            report,
        )?;
    } else {
        optional_command_owned(
            options,
            manager.program(),
            &args,
            "Install temporary native build dependencies",
            report,
        );
    }
    session.package_manager = Some(manager);
    session.compile_packages = missing;
    Ok(())
}

#[cfg(target_os = "linux")]
fn package_installed(manager: PackageManager, package: &str) -> bool {
    let (program, args): (&str, Vec<&str>) = match manager {
        PackageManager::Apt => ("dpkg-query", vec!["-W", "-f=${Status}", package]),
        PackageManager::Dnf => ("rpm", vec!["-q", package]),
        PackageManager::Pacman => ("pacman", vec!["-Q", package]),
    };
    Command::new(program)
        .args(args)
        .output()
        .is_ok_and(|output| {
            output.status.success()
                && (manager != PackageManager::Apt
                    || String::from_utf8_lossy(&output.stdout).contains("install ok installed"))
        })
}

fn release_compile_packages<F>(options: &CommonArgs, session: &mut HostSession, report: &F)
where
    F: Fn(String) + ?Sized,
{
    #[cfg(target_os = "linux")]
    {
        if session.compile_packages.is_empty() {
            return;
        }
        if options.keep_toolchain && !options.remove_toolchain {
            report(format!(
                "[ok] Temporary build dependencies retained as requested: {}",
                session.compile_packages.join(" ")
            ));
            return;
        }
        let Some(manager) = session.package_manager else {
            return;
        };
        if options.dry_run {
            report(format!(
                "[plan] Remove only compile packages installed by this invocation: {}",
                session.compile_packages.join(" ")
            ));
            return;
        }
        let mut args: Vec<String> = match manager {
            PackageManager::Apt | PackageManager::Dnf => vec!["remove".into(), "-y".into()],
            PackageManager::Pacman => vec!["-R".into(), "--noconfirm".into()],
        };
        args.extend(session.compile_packages.iter().cloned());
        optional_command_owned(
            options,
            manager.program(),
            &args,
            "Remove temporary native build dependencies",
            report,
        );
        session.compile_packages.clear();
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (options, session, report);
}

fn purge_xl2tpd<F>(options: &CommonArgs, report: &F)
where
    F: Fn(String) + ?Sized,
{
    match current_os() {
        "linux" if find_program("apt-get").is_some() => {
            optional_command(
                options,
                "apt-get",
                &["purge", "-y", "xl2tpd"],
                "Purge xl2tpd as requested",
                report,
            );
        }
        "linux" if find_program("dnf").is_some() => optional_command(
            options,
            "dnf",
            &["remove", "-y", "xl2tpd"],
            "Purge xl2tpd as requested",
            report,
        ),
        "linux" if find_program("pacman").is_some() => optional_command(
            options,
            "pacman",
            &["-R", "--noconfirm", "xl2tpd"],
            "Purge xl2tpd as requested",
            report,
        ),
        _ => {}
    }
}

fn finish_linux_install<F>(options: &CommonArgs, prefix: &Path, report: &F) -> Result<()>
where
    F: Fn(String) + ?Sized,
{
    for service in [
        "xl2tpd.service",
        "kl2tpd.service",
        "strongswan.service",
        "strongswan-starter.service",
        "ipsec.service",
    ] {
        optional_command(
            options,
            "systemctl",
            &["disable", "--now", service],
            &format!("Disable conflicting L2TP/IPsec service {service}"),
            report,
        );
    }
    for applications in ["/usr/share/applications", "/usr/local/share/applications"] {
        optional_command(
            options,
            "update-desktop-database",
            &[applications],
            "Refresh desktop application database",
            report,
        );
    }
    for icons in ["/usr/share/icons/hicolor", "/usr/local/share/icons/hicolor"] {
        if find_program("gtk-update-icon-cache").is_some() {
            optional_command(
                options,
                "gtk-update-icon-cache",
                &["-f", icons],
                "Refresh hicolor icon cache",
                report,
            );
        } else {
            optional_command(
                options,
                "update-icon-caches",
                &[icons],
                "Refresh hicolor icon cache",
                report,
            );
        }
    }
    run_doctor(options, prefix, report)
}

fn finish_macos_install<F>(options: &CommonArgs, prefix: &Path, report: &F) -> Result<()>
where
    F: Fn(String) + ?Sized,
{
    run_doctor(options, prefix, report)
}

fn finish_windows_install<F>(options: &CommonArgs, prefix: &Path, report: &F) -> Result<()>
where
    F: Fn(String) + ?Sized,
{
    update_windows_user_path(options, prefix, true, report);
    remove_openvpn_run_entries(options, !options.user_only && windows_is_admin(), report);
    if !options.user_only {
        set_nat_t(options, report)?;
        setup_openvpn_firewall_and_tap(options, report);
    } else {
        report(
            "[skip] User-only mode skipped machine NAT-T, service, firewall, and TAP changes."
                .to_string(),
        );
    }
    remove_windows_shortcuts(options, prefix, report);
    create_windows_shortcut(options, prefix, report);
    run_doctor(options, prefix, report)
}

fn run_doctor<F>(options: &CommonArgs, prefix: &Path, report: &F) -> Result<()>
where
    F: Fn(String) + ?Sized,
{
    let cli = if cfg!(windows) {
        prefix.join("vpngate.exe")
    } else if cfg!(target_os = "macos") && prefix == Path::new("/usr/local") {
        prefix.join("bin/vpngate")
    } else if cfg!(target_os = "macos") {
        prefix.join("Contents/MacOS/vpngate")
    } else {
        prefix.join("bin/vpngate")
    };
    if options.dry_run {
        report(format!(
            "[plan] Run {} doctor after installation.",
            cli.display()
        ));
        return Ok(());
    }
    if !is_executable_client(&cli) {
        report(
            "[warn] Installed vpngate CLI was not found as a safe executable for the doctor readiness check."
                .to_string(),
        );
        return Ok(());
    }
    let cache = cache_directory(options);
    let result = if cfg!(target_os = "macos") && is_root() {
        run_as_target_user(
            options,
            &cli,
            &["--cache-dir", cache.to_string_lossy().as_ref(), "doctor"],
            &[],
        )
    } else {
        let mut command = Command::new(&cli);
        command
            .args(["--cache-dir"])
            .arg(&cache)
            .arg("doctor")
            .env("VPNGATE_CACHE_DIR", &cache);
        command.output().map_err(anyhow::Error::from)
    };
    match result {
        Ok(output) if output.status.success() => report_output(&output, report),
        Ok(output) => {
            report_output(&output, report);
            report("[warn] The installed vpngate doctor readiness check did not pass.".to_string());
        }
        Err(error) => report(format!(
            "[warn] Could not run the vpngate doctor check: {error}"
        )),
    }
    Ok(())
}

fn finish_linux_uninstall<F>(options: &CommonArgs, prefix: &Path, report: &F) -> Result<()>
where
    F: Fn(String) + ?Sized,
{
    for applications in ["/usr/share/applications", "/usr/local/share/applications"] {
        optional_command(
            options,
            "update-desktop-database",
            &[applications],
            "Refresh desktop application database after uninstall",
            report,
        );
    }
    let icon_tool = if find_program("gtk-update-icon-cache").is_some() {
        "gtk-update-icon-cache"
    } else {
        "update-icon-caches"
    };
    for icons in ["/usr/share/icons/hicolor", "/usr/local/share/icons/hicolor"] {
        if icon_tool == "gtk-update-icon-cache" {
            optional_command(
                options,
                icon_tool,
                &["-f", icons],
                "Refresh icon cache after uninstall",
                report,
            );
        } else {
            optional_command(
                options,
                icon_tool,
                &[icons],
                "Refresh icon cache after uninstall",
                report,
            );
        }
    }

    let mut checks: Vec<PathBuf> = [
        "/usr/local/bin/vpngate",
        "/usr/local/bin/vpngate-gui",
        "/usr/local/bin/vpngate.py",
        "/usr/local/bin/vpngate-launcher",
        "/usr/local/bin/vpngate-launcher.py",
        "/usr/share/applications/vpngate.desktop",
        "/usr/share/applications/vpngate-gui.desktop",
        "/usr/share/icons/hicolor/scalable/apps/vpngate.svg",
        "/usr/share/pixmaps/vpngate.png",
        "/run/vpngate-l2tp",
        "/root/.cache/vpngate",
        "/root/.config/vpngate",
        "/usr/local/share/icons/hicolor/scalable/apps/vpngate.svg",
        "/usr/local/share/applications/vpngate-gui.desktop",
        "/usr/local/share/vpngate/installer-manifest.json",
    ]
    .into_iter()
    .map(PathBuf::from)
    .collect();
    checks.extend([
        cache_directory(options),
        target_home(options).join(".config/vpngate"),
        prefix.join(manifest_relative_path(prefix)),
    ]);
    for size in [16, 24, 32, 48, 64, 128, 256, 512] {
        checks.push(PathBuf::from(format!(
            "/usr/share/icons/hicolor/{size}x{size}/apps/vpngate.png"
        )));
        checks.push(PathBuf::from(format!(
            "/usr/local/share/icons/hicolor/{size}x{size}/apps/vpngate.png"
        )));
    }
    verify_absent_paths(
        checks,
        options.dry_run,
        "zero remaining VPN Gate binaries, launchers, desktop entries, icons, runtime state, and standard cache/config directories",
        report,
    )
}

fn finish_macos_uninstall<F>(options: &CommonArgs, prefix: &Path, report: &F) -> Result<()>
where
    F: Fn(String) + ?Sized,
{
    let checks = vec![
        prefix.join("bin/vpngate"),
        prefix.join("bin/vpngate-gui"),
        prefix.join("share/vpngate/LICENSE"),
        prefix.join(manifest_relative_path(prefix)),
        cache_directory(options),
        target_home(options).join("Library/Caches/vpngate"),
        target_home(options).join(".config/vpngate"),
        PathBuf::from("/root/.cache/vpngate"),
        PathBuf::from("/root/.config/vpngate"),
        PathBuf::from("/usr/local/bin/vpngate.py"),
        PathBuf::from("/usr/local/bin/vpngate-launcher"),
    ];
    verify_absent_paths(
        checks,
        options.dry_run,
        "zero remaining VPN Gate binaries, legacy launchers, installer inventory, and standard cache/config directories",
        report,
    )
}

fn verify_absent_paths<F>(
    paths: Vec<PathBuf>,
    dry_run: bool,
    description: &str,
    report: &F,
) -> Result<()>
where
    F: Fn(String) + ?Sized,
{
    if dry_run {
        report(format!("[plan] Verify {description}."));
        return Ok(());
    }
    let mut leftovers = Vec::new();
    for path in paths {
        match fs::symlink_metadata(&path) {
            Ok(_) => leftovers.push(path),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => leftovers.push(PathBuf::from(format!(
                "{} (could not inspect: {error})",
                path.display()
            ))),
        }
    }
    if leftovers.is_empty() {
        report(format!("[ok] Verification passed: no {description}."));
        return Ok(());
    }
    report(
        "[error] Verification found remaining VPN Gate paths or unreadable locations:".to_string(),
    );
    for path in &leftovers {
        report(format!("  - {}", path.display()));
    }
    bail!(
        "uninstall residue verification failed ({} remaining path(s))",
        leftovers.len()
    )
}

fn finish_windows_uninstall<F>(options: &CommonArgs, prefix: &Path, report: &F) -> Result<()>
where
    F: Fn(String) + ?Sized,
{
    remove_windows_shortcuts(options, prefix, report);
    update_windows_user_path(options, prefix, false, report);
    remove_openvpn_run_entries(options, !options.user_only && windows_is_admin(), report);
    if options.restore_natt && !options.user_only {
        restore_nat_t(options, report)?;
    }
    verify_windows_uninstall(options, prefix, report)
}

#[cfg(windows)]
fn verify_windows_uninstall<F>(options: &CommonArgs, prefix: &Path, report: &F) -> Result<()>
where
    F: Fn(String) + ?Sized,
{
    if options.dry_run {
        report("[plan] Verify VPN Gate binaries, shims, shortcuts, app state, installer inventory, User PATH residue, and requested NAT-T cleanup.".to_string());
        return Ok(());
    }
    let mut leftovers = Vec::new();
    let mut paths = vec![
        prefix.join("vpngate.exe"),
        prefix.join("vpngate-gui.exe"),
        prefix.join("vpngate.ico"),
        prefix.join("vpngate-256.png"),
        prefix.join("vpngate.py"),
        prefix.join("vpngate.ps1"),
        prefix.join("vpngate.cmd"),
        prefix.join(manifest_relative_path(prefix)),
        cache_directory(options),
    ];
    let primary = windows_shortcut(options, prefix);
    let parent = primary.parent().unwrap_or(Path::new("")).to_path_buf();
    paths.extend([
        primary,
        parent.join("VPN Gate Connect GUI.lnk"),
        parent.join("VPN Gate.lnk"),
    ]);
    for path in paths {
        if fs::symlink_metadata(&path).is_ok() {
            leftovers.push(path.display().to_string());
        }
    }
    match read_windows_user_path() {
        Ok(Some((value, _))) => {
            let target = normalize_windows_path_entry(&prefix.to_string_lossy()).to_lowercase();
            if value
                .split(';')
                .any(|entry| normalize_windows_path_entry(entry).to_lowercase() == target)
            {
                leftovers.push(format!("<current-user PATH contains {}>", prefix.display()));
            }
        }
        Ok(None) => {}
        Err(_) => leftovers.push("<current-user PATH registry value unreadable>".to_string()),
    }
    if options.restore_natt && !options.user_only {
        match read_nat_t_value() {
            Ok(Some(value)) => leftovers.push(format!(
                "<PolicyAgent NAT-T override still present: {value}>"
            )),
            Ok(None) => {}
            Err(_) => leftovers.push("<PolicyAgent NAT-T registry value unreadable>".to_string()),
        }
    }
    if leftovers.is_empty() {
        report("[ok] Verification passed: no VPN Gate files, shortcuts, app state, PATH, or requested NAT-T override remain.".to_string());
        return Ok(());
    }
    report("[error] Verification found remaining VPN Gate state:".to_string());
    for leftover in &leftovers {
        report(format!("  - {leftover}"));
    }
    bail!(
        "Windows uninstall verification found {} remaining item(s)",
        leftovers.len()
    )
}

#[cfg(not(windows))]
fn verify_windows_uninstall<F>(_options: &CommonArgs, _prefix: &Path, _report: &F) -> Result<()>
where
    F: Fn(String) + ?Sized,
{
    Ok(())
}

#[cfg(target_os = "linux")]
fn required_command<F>(
    options: &CommonArgs,
    program: &str,
    args: &[&str],
    description: &str,
    report: &F,
) -> Result<()>
where
    F: Fn(String) + ?Sized,
{
    let owned: Vec<String> = args.iter().map(|value| (*value).to_string()).collect();
    required_command_owned(options, program, &owned, description, report)
}

#[cfg(target_os = "linux")]
fn required_command_owned<F>(
    options: &CommonArgs,
    program: &str,
    args: &[String],
    description: &str,
    report: &F,
) -> Result<()>
where
    F: Fn(String) + ?Sized,
{
    if options.dry_run {
        report(format!(
            "[plan] {description}: {} {}",
            program,
            args.join(" ")
        ));
        return Ok(());
    }
    let output = Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("could not start {program}"))?;
    report_output(&output, report);
    ensure!(
        output.status.success(),
        "{description} failed ({}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(())
}

fn optional_command<F>(
    options: &CommonArgs,
    program: &str,
    args: &[&str],
    description: &str,
    report: &F,
) where
    F: Fn(String) + ?Sized,
{
    let owned: Vec<String> = args.iter().map(|value| (*value).to_string()).collect();
    optional_command_owned(options, program, &owned, description, report)
}

fn optional_command_owned<F>(
    options: &CommonArgs,
    program: &str,
    args: &[String],
    description: &str,
    report: &F,
) where
    F: Fn(String) + ?Sized,
{
    if options.dry_run {
        report(format!(
            "[plan] {description}: {} {}",
            program,
            args.join(" ")
        ));
        return;
    }
    match Command::new(program).args(args).output() {
        Ok(output) if output.status.success() => {
            report(format!("[ok] {description}"));
            report_output(&output, report);
        }
        Ok(output) => {
            report(format!("[warn] {description} returned {}.", output.status));
            report_output(&output, report);
        }
        Err(error) => report(format!("[warn] {description} could not start: {error}")),
    }
}

fn run_and_report<F>(mut command: Command, description: &str, report: &F) -> Result<Output>
where
    F: Fn(String) + ?Sized,
{
    let output = command
        .output()
        .with_context(|| format!("could not start {description}"))?;
    report_output(&output, report);
    ensure!(
        output.status.success(),
        "{description} returned {}",
        output.status
    );
    Ok(output)
}

fn report_output<F>(output: &Output, report: &F)
where
    F: Fn(String) + ?Sized,
{
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        report(line.to_string());
    }
    for line in String::from_utf8_lossy(&output.stderr).lines() {
        report(line.to_string());
    }
}

fn find_program(name: &str) -> Option<PathBuf> {
    let path = env::var_os("PATH")?;
    for directory in env::split_paths(&path) {
        let candidate = directory.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
        #[cfg(windows)]
        if Path::new(name).extension().is_none() {
            for extension in ["exe", "cmd", "bat"] {
                let candidate = directory.join(format!("{name}.{extension}"));
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

fn run_as_target_user(
    options: &CommonArgs,
    program: &Path,
    args: &[&str],
    extra: &[(&str, &str)],
) -> Result<Output> {
    #[cfg(not(target_os = "macos"))]
    let _ = options;

    #[cfg(target_os = "macos")]
    if is_root() {
        if let Some(user) = target_user(options) {
            let home = target_home(options);
            let mut command = Command::new("/usr/bin/sudo");
            command
                .arg("-u")
                .arg(user)
                .arg("env")
                .arg(format!("HOME={}", home.display()));
            for (name, value) in extra {
                command.arg(format!("{name}={value}"));
            }
            command.arg(program).args(args);
            return command
                .output()
                .context("could not run command as the macOS console user");
        }
    }
    let mut command = Command::new(program);
    command.args(args);
    for (name, value) in extra {
        command.env(name, value);
    }
    command
        .output()
        .with_context(|| format!("could not start {}", program.display()))
}

#[cfg(target_os = "macos")]
fn target_user(options: &CommonArgs) -> Option<String> {
    if let Some(user) = env::var_os("SUDO_USER").filter(|value| value != "root") {
        return Some(user.to_string_lossy().to_string());
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(output) = Command::new("/usr/bin/stat")
            .args(["-f", "%Su", "/dev/console"])
            .output()
        {
            let user = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if !user.is_empty() && !matches!(user.as_str(), "root" | "loginwindow" | "_mbsetupuser")
            {
                return Some(user);
            }
        }
    }
    options
        .target_home
        .as_ref()
        .and_then(|path| path.file_name())
        .map(|name| name.to_string_lossy().to_string())
}

#[cfg(windows)]
fn openvpn_executable() -> Option<PathBuf> {
    ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"]
        .iter()
        .filter_map(|name| env::var_os(name).map(PathBuf::from))
        .map(|root| root.join("OpenVPN/bin/openvpn.exe"))
        .find(|path| {
            path.is_file()
                && !fs::symlink_metadata(path)
                    .is_ok_and(|metadata| metadata.file_type().is_symlink())
        })
}

#[cfg(windows)]
fn normalize_windows_path_entry(entry: &str) -> String {
    let mut normalized = entry.trim().replace('/', "\\");
    while normalized.len() > 3 && normalized.ends_with('\\') {
        normalized.pop();
    }
    normalized
}

#[cfg(windows)]
fn read_windows_user_path() -> std::result::Result<Option<(String, &'static str)>, String> {
    let output = Command::new("reg.exe")
        .args(["query", "HKCU\\Environment", "/v", "Path"])
        .output()
        .map_err(|error| format!("could not start reg.exe: {error}"))?;
    if output.status.success() {
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            if let Some((prefix, value)) = line.split_once("REG_EXPAND_SZ") {
                if prefix.trim_end().ends_with("Path") {
                    return Ok(Some((value.trim().to_string(), "REG_EXPAND_SZ")));
                }
            }
            if let Some((prefix, value)) = line.split_once("REG_SZ") {
                if prefix.trim_end().ends_with("Path") {
                    return Ok(Some((value.trim().to_string(), "REG_SZ")));
                }
            }
        }
        return Err("reg.exe did not return a readable current-user Path value".to_string());
    }
    let diagnostic = format!(
        "{} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
    .to_lowercase();
    if diagnostic.contains("unable to find")
        || diagnostic.contains("cannot find")
        || diagnostic.contains("could not find")
        || diagnostic.contains("not found")
    {
        Ok(None)
    } else {
        Err(format!(
            "reg.exe could not read the current-user Path value: {diagnostic}"
        ))
    }
}

#[cfg(windows)]
#[link(name = "user32")]
unsafe extern "system" {
    fn SendMessageTimeoutW(
        window: *mut std::ffi::c_void,
        message: u32,
        wparam: usize,
        lparam: *const u16,
        flags: u32,
        timeout_ms: u32,
        result: *mut usize,
    ) -> isize;
}

#[cfg(windows)]
fn broadcast_environment_change() {
    let environment: Vec<u16> = "Environment"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut ignored = 0usize;
    unsafe {
        SendMessageTimeoutW(
            0xffffusize as *mut std::ffi::c_void,
            0x001a,
            0,
            environment.as_ptr(),
            0x0002,
            5000,
            &mut ignored,
        );
    }
}

#[cfg(windows)]
fn update_windows_user_path<F>(options: &CommonArgs, prefix: &Path, add: bool, report: &F)
where
    F: Fn(String) + ?Sized,
{
    let (current, value_type) = match read_windows_user_path() {
        Ok(Some((value, kind))) => (value, kind),
        Ok(None) => (String::new(), "REG_EXPAND_SZ"),
        Err(error) => {
            report(format!(
                "[warn] Could not read the current user's PATH registry value: {error}"
            ));
            return;
        }
    };
    let target = normalize_windows_path_entry(&prefix.to_string_lossy());
    let normalized_target = target.to_lowercase();
    let mut entries = Vec::new();
    let mut found = false;
    for entry in current.split(';').filter(|entry| !entry.trim().is_empty()) {
        if normalize_windows_path_entry(entry).to_lowercase() == normalized_target {
            found = true;
            if add
                && entries.iter().all(|existing: &String| {
                    normalize_windows_path_entry(existing).to_lowercase() != normalized_target
                })
            {
                entries.push(target.clone());
            }
        } else {
            entries.push(entry.trim().to_string());
        }
    }
    if add && !found {
        entries.push(target.clone());
    }
    let updated = entries.join(";");
    if updated == current {
        report(if add {
            "[ok] Install directory is already present in the current user's PATH.".to_string()
        } else {
            "[ok] Install directory was not present in the current user's PATH.".to_string()
        });
        return;
    }
    if options.dry_run {
        report(format!(
            "[plan] {} {} {} the current user's PATH registry value.",
            if add { "Add" } else { "Remove" },
            target,
            if add { "to" } else { "from" }
        ));
        return;
    }
    let result = Command::new("reg.exe")
        .args([
            "add",
            "HKCU\\Environment",
            "/v",
            "Path",
            "/t",
            value_type,
            "/d",
            &updated,
            "/f",
        ])
        .output();
    if result.is_ok_and(|output| output.status.success()) {
        broadcast_environment_change();
        report(format!(
            "[ok] {} the install directory {} the current user's PATH.",
            if add { "Added" } else { "Removed" },
            if add { "to" } else { "from" }
        ));
    } else {
        report("[warn] Could not update the current-user PATH registry value.".to_string());
    }
}
#[cfg(not(windows))]
fn update_windows_user_path<F>(_options: &CommonArgs, _prefix: &Path, _add: bool, _report: &F)
where
    F: Fn(String) + ?Sized,
{
}

#[cfg(windows)]
fn remove_openvpn_run_entries<F>(options: &CommonArgs, machine_wide: bool, report: &F)
where
    F: Fn(String) + ?Sized,
{
    let mut keys = vec!["HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"];
    if machine_wide {
        keys.extend([
            "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            "HKLM\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
        ]);
    }
    if options.dry_run {
        report(
            "[plan] Remove the OPENVPN-GUI auto-start value from the current user's Run key."
                .to_string(),
        );
        if machine_wide {
            report("[plan] Remove OPENVPN-GUI from the machine Run keys.".to_string());
        }
        return;
    }
    for key in keys {
        match query_registry_value(key, "OPENVPN-GUI") {
            Ok(None) => {}
            Ok(Some(_)) => match Command::new("reg.exe")
                .args(["delete", key, "/v", "OPENVPN-GUI", "/f"])
                .output()
            {
                Ok(output) if output.status.success() => {
                    report("[ok] Removed an OpenVPN GUI auto-start entry.".to_string());
                }
                Ok(output) => {
                    report(format!(
                        "[warn] Could not remove OPENVPN-GUI from {key}: {}",
                        String::from_utf8_lossy(&output.stderr).trim()
                    ));
                }
                Err(error) => report(format!(
                    "[warn] Could not remove OPENVPN-GUI from {key}: {error}"
                )),
            },
            Err(error) => report(format!(
                "[warn] Could not inspect OPENVPN-GUI in {key}: {error}"
            )),
        }
    }
}
#[cfg(not(windows))]
fn remove_openvpn_run_entries<F>(_options: &CommonArgs, _machine_wide: bool, _report: &F)
where
    F: Fn(String) + ?Sized,
{
}

#[cfg(windows)]
fn windows_shortcut(options: &CommonArgs, _prefix: &Path) -> PathBuf {
    let appdata = env::var_os("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| target_home(options).join("AppData/Roaming"));
    appdata.join("Microsoft/Windows/Start Menu/Programs/VPN Gate Connect.lnk")
}
#[cfg(windows)]
fn create_windows_shortcut<F>(options: &CommonArgs, prefix: &Path, report: &F)
where
    F: Fn(String) + ?Sized,
{
    let link = windows_shortcut(options, prefix);
    if options.dry_run {
        report(format!(
            "[plan] Create the native GUI Start Menu shortcut {} -> {}.",
            link.display(),
            prefix.join("vpngate-gui.exe").display()
        ));
        return;
    }
    if let Some(parent) = link.parent() {
        if let Err(error) = fs::create_dir_all(parent) {
            report(format!(
                "[warn] Could not create the Start Menu Programs directory: {error}"
            ));
            return;
        }
    }
    let target = prefix.join("vpngate-gui.exe");
    let script = "$ws=New-Object -ComObject WScript.Shell; $s=$ws.CreateShortcut($env:VPNGATE_LINK); $s.TargetPath=$env:VPNGATE_TARGET; $s.WorkingDirectory=$env:VPNGATE_PREFIX; $s.Description='VPN Gate Connect'; if (Test-Path -LiteralPath $env:VPNGATE_ICON) { $s.IconLocation=$env:VPNGATE_ICON }; $s.Save()";
    let shell = if find_program("powershell.exe").is_some() {
        "powershell.exe"
    } else {
        "pwsh.exe"
    };
    let result = Command::new(shell)
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .env("VPNGATE_LINK", &link)
        .env("VPNGATE_TARGET", &target)
        .env("VPNGATE_PREFIX", prefix)
        .env("VPNGATE_ICON", prefix.join("vpngate.ico"))
        .output();
    match result {
        Ok(output) if output.status.success() => {
            report_output(&output, report);
            report(format!(
                "[ok] Created Start Menu shortcut {}.",
                link.display()
            ));
        }
        Ok(output) => {
            report_output(&output, report);
            report("[warn] Could not create the Start Menu shortcut.".to_string());
        }
        Err(error) => report(format!(
            "[warn] Could not create the Start Menu shortcut: {error}"
        )),
    }
}
#[cfg(not(windows))]
fn create_windows_shortcut<F>(_options: &CommonArgs, _prefix: &Path, _report: &F)
where
    F: Fn(String) + ?Sized,
{
}

#[cfg(windows)]
fn remove_windows_shortcuts<F>(options: &CommonArgs, prefix: &Path, report: &F)
where
    F: Fn(String) + ?Sized,
{
    let link = windows_shortcut(options, prefix);
    remove_known_path(
        options,
        &link,
        report,
        "VPN Gate Start Menu shortcut",
        false,
    );
    let parent = link.parent().unwrap_or(Path::new(""));
    for legacy in ["VPN Gate Connect GUI.lnk", "VPN Gate.lnk"] {
        remove_known_path(
            options,
            &parent.join(legacy),
            report,
            "legacy VPN Gate shortcut",
            false,
        );
    }
}
#[cfg(not(windows))]
fn remove_windows_shortcuts<F>(_options: &CommonArgs, _prefix: &Path, _report: &F)
where
    F: Fn(String) + ?Sized,
{
}

#[cfg(windows)]
fn query_registry_value(key: &str, name: &str) -> Result<Option<String>> {
    let output = Command::new("reg.exe")
        .args(["query", key, "/v", name])
        .output()
        .context("could not start reg.exe while reading a Windows registry value")?;
    if output.status.success() {
        let line = String::from_utf8_lossy(&output.stdout)
            .lines()
            .find(|line| line.split_whitespace().next() == Some(name))
            .map(str::trim)
            .map(str::to_string)
            .context("reg.exe did not return the requested registry value")?;
        return Ok(Some(line));
    }
    let diagnostic = format!(
        "{} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
    .to_lowercase();
    if diagnostic.contains("unable to find")
        || diagnostic.contains("cannot find")
        || diagnostic.contains("could not find")
        || diagnostic.contains("not found")
    {
        Ok(None)
    } else {
        bail!("could not read registry value {key}\\{name}: {diagnostic}")
    }
}

#[cfg(windows)]
fn read_nat_t_value() -> Result<Option<u32>> {
    let key = "HKLM\\SYSTEM\\CurrentControlSet\\Services\\PolicyAgent";
    let name = "AssumeUDPEncapsulationContextOnSendRule";
    let Some(line) = query_registry_value(key, name)? else {
        return Ok(None);
    };
    let Some((_, value)) = line.split_once("REG_DWORD") else {
        bail!("Windows NAT-T registry value exists but is not a DWORD")
    };
    let value = value.trim().split_whitespace().next().unwrap_or_default();
    let parsed = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .and_then(|value| u32::from_str_radix(value, 16).ok())
        .or_else(|| value.parse::<u32>().ok())
        .context("could not parse the Windows NAT-T registry DWORD")?;
    Ok(Some(parsed))
}

#[cfg(windows)]
fn set_nat_t<F>(options: &CommonArgs, report: &F) -> Result<()>
where
    F: Fn(String) + ?Sized,
{
    let key = "HKLM\\SYSTEM\\CurrentControlSet\\Services\\PolicyAgent";
    let name = "AssumeUDPEncapsulationContextOnSendRule";
    if options.dry_run {
        report("[plan] Set HKLM PolicyAgent AssumeUDPEncapsulationContextOnSendRule to DWORD 2 when NAT-T is not already enabled.".to_string());
        for service in ["PolicyAgent", "IKEEXT"] {
            optional_command(
                options,
                "sc.exe",
                &["stop", service],
                "Restart Windows IPsec service",
                report,
            );
            optional_command(
                options,
                "sc.exe",
                &["start", service],
                "Restart Windows IPsec service",
                report,
            );
        }
        optional_command(
            options,
            "sc.exe",
            &["start", "RasMan"],
            "Start Remote Access Connection Manager",
            report,
        );
        optional_command(
            options,
            "reg.exe",
            &[
                "add",
                "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Network\\NewNetworkWindowOff",
                "/f",
            ],
            "Create Windows NewNetworkWindowOff key",
            report,
        );
        return Ok(());
    }

    match read_nat_t_value()? {
        Some(2) => {
            report("[ok] Windows L2TP/IPsec NAT-T registry value is already DWORD 2.".to_string())
        }
        _ => {
            let result = Command::new("reg.exe")
                .args(["add", key, "/v", name, "/t", "REG_DWORD", "/d", "2", "/f"])
                .output()
                .context(
                    "could not start reg.exe while setting the Windows NAT-T registry value",
                )?;
            report_output(&result, report);
            ensure!(
                result.status.success(),
                "could not set the Windows NAT-T registry DWORD to 2"
            );
            report(
                "[ok] Configured Windows L2TP/IPsec NAT-T registry value to DWORD 2.".to_string(),
            );
            for service in ["PolicyAgent", "IKEEXT"] {
                optional_command(
                    options,
                    "sc.exe",
                    &["stop", service],
                    "Restart Windows IPsec service",
                    report,
                );
                optional_command(
                    options,
                    "sc.exe",
                    &["start", service],
                    "Restart Windows IPsec service",
                    report,
                );
            }
            optional_command(
                options,
                "sc.exe",
                &["start", "RasMan"],
                "Start Remote Access Connection Manager",
                report,
            );
        }
    }
    optional_command(
        options,
        "reg.exe",
        &[
            "add",
            "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Network\\NewNetworkWindowOff",
            "/f",
        ],
        "Create Windows NewNetworkWindowOff key",
        report,
    );
    Ok(())
}
#[cfg(not(windows))]
fn set_nat_t<F>(_options: &CommonArgs, _report: &F) -> Result<()>
where
    F: Fn(String) + ?Sized,
{
    Ok(())
}

#[cfg(windows)]
fn restore_nat_t<F>(options: &CommonArgs, report: &F) -> Result<()>
where
    F: Fn(String) + ?Sized,
{
    let key = "HKLM\\SYSTEM\\CurrentControlSet\\Services\\PolicyAgent";
    let name = "AssumeUDPEncapsulationContextOnSendRule";
    if options.dry_run {
        report(
            "[plan] Restore the NAT-T policy by removing the PolicyAgent DWORD override."
                .to_string(),
        );
        return Ok(());
    }
    if query_registry_value(key, name)?.is_none() {
        report("[ok] Windows NAT-T override was already absent.".to_string());
        return Ok(());
    }
    let output = Command::new("reg.exe")
        .args(["delete", key, "/v", name, "/f"])
        .output()
        .context("could not start reg.exe while restoring the Windows NAT-T setting")?;
    report_output(&output, report);
    ensure!(
        output.status.success(),
        "could not remove the Windows NAT-T registry override"
    );
    report("[ok] Removed the Windows NAT-T override as requested.".to_string());
    Ok(())
}
#[cfg(not(windows))]
fn restore_nat_t<F>(_options: &CommonArgs, _report: &F) -> Result<()>
where
    F: Fn(String) + ?Sized,
{
    Ok(())
}

#[cfg(windows)]
fn remove_windows_firewall_rules<F>(options: &CommonArgs, report: &F)
where
    F: Fn(String) + ?Sized,
{
    for rule in [
        "VPNGate-OpenVPN-In",
        "VPNGate-OpenVPN-Out",
        "VPNGate-IPv6-Guard",
    ] {
        let rule_name = format!("name={rule}");
        optional_command(
            options,
            "netsh.exe",
            &["advfirewall", "firewall", "delete", "rule", &rule_name],
            "Remove VPN Gate firewall rule",
            report,
        );
    }
}

#[cfg(windows)]
fn setup_openvpn_firewall_and_tap<F>(options: &CommonArgs, report: &F)
where
    F: Fn(String) + ?Sized,
{
    if options.dry_run {
        report("[plan] Configure inbound/outbound OpenVPN firewall rules and create a TAP adapter if required.".to_string());
        return;
    }
    let Some(openvpn) = openvpn_executable() else {
        report("[warn] OpenVPN was not found; firewall and TAP settings were skipped.".to_string());
        return;
    };
    for (name, direction) in [("VPNGate-OpenVPN-In", "in"), ("VPNGate-OpenVPN-Out", "out")] {
        let rule_name = format!("name={name}");
        optional_command(
            options,
            "netsh.exe",
            &["advfirewall", "firewall", "delete", "rule", &rule_name],
            "Replace existing OpenVPN firewall rule",
            report,
        );
        let name_arg = format!("name={name}");
        let direction_arg = format!("dir={direction}");
        let program_arg = format!("program={}", openvpn.display());
        let args = [
            "advfirewall",
            "firewall",
            "add",
            "rule",
            name_arg.as_str(),
            direction_arg.as_str(),
            "action=allow",
            program_arg.as_str(),
            "enable=yes",
            "profile=any",
        ];
        optional_command(
            options,
            "netsh.exe",
            &args,
            if direction == "in" {
                "Allow inbound OpenVPN traffic in Windows Firewall"
            } else {
                "Allow outbound OpenVPN traffic in Windows Firewall"
            },
            report,
        );
    }
    let adapters = Command::new(&openvpn)
        .arg("--show-adapters")
        .output()
        .ok()
        .map(|output| String::from_utf8_lossy(&output.stdout).to_lowercase())
        .unwrap_or_default();
    let tap = openvpn
        .parent()
        .unwrap_or(Path::new("."))
        .join("tapctl.exe");
    if tap.is_file()
        && !fs::symlink_metadata(&tap).is_ok_and(|metadata| metadata.file_type().is_symlink())
        && !adapters.contains("tap-windows6")
    {
        let args = ["create", "--hwid", "root\\tap0901", "--name", "VPNGate TAP"];
        optional_command(
            options,
            tap.to_string_lossy().as_ref(),
            &args,
            "Create VPNGate TAP adapter required by OpenVPN",
            report,
        );
    }
}
#[cfg(not(windows))]
fn setup_openvpn_firewall_and_tap<F>(_options: &CommonArgs, _report: &F)
where
    F: Fn(String) + ?Sized,
{
}
