//! Typed native operations for the desktop application.
//!
//! There is no command-line parser in this module. The GUI constructs these values and
//! the same values are used by the in-process worker and by the private elevated worker
//! mode of the application executable. JSON is used only as an IPC transport between
//! those two native entry points; it is not a legacy command or subcommand language.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use vpngate_core::cache::{
    ServerCacheFile, append_file_no_follow, create_new_file_no_follow, ensure_dir,
    read_file_no_follow,
};
use vpngate_core::{
    ActiveSessionState, AppPaths, CACHE_TTL_SECONDS, ConnectSessionConfig, CountrySummary,
    DiscoveryClient, DiscoveryOptions, OfficialMirrorSite, PlatformCapabilities, ProgressEvent,
    ProtocolFilter, SortBy, VpnServer, atomic_write_json, build_apple_l2tp_mobileconfig,
    cleanup_existing_vpn_with_progress, current_capabilities, effective_protocol_filter,
    filter_by_country, find_openvpn_bin, get_public_ip_trace, get_running_monitor_pid,
    get_servers_cached_with_progress, is_root_or_admin, load_cached_mirrors, load_cooldowns,
    load_watchdog_pref, normalize_mirror_base_url, now_unix_secs, probe_tcp,
    prune_stale_state_if_dead, read_json_opt, run_ikev1_crypto_self_test, save_cached_mirrors,
    save_cooldowns, save_watchdog_pref, sort_servers, spawn_auto_reconnect_monitor,
    stop_monitor_daemon, summarize_countries, supported_candidates, verify_l2tp_psk_vpn,
    write_private_profile,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerRequest {
    pub cache_dir: PathBuf,
    #[serde(default)]
    pub cancel_file: Option<PathBuf>,
    #[serde(default)]
    pub progress_file: Option<PathBuf>,
    pub operation: Operation,
}

impl WorkerRequest {
    pub fn new(cache_dir: PathBuf, operation: Operation) -> Self {
        Self {
            cache_dir,
            cancel_file: None,
            progress_file: None,
            operation,
        }
    }

    pub fn with_io(mut self, cancel_file: Option<PathBuf>, progress_file: Option<PathBuf>) -> Self {
        self.cancel_file = cancel_file;
        self.progress_file = progress_file;
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Operation {
    Connect(ConnectOptions),
    Refresh(RefreshOptions),
    Disconnect,
    Status,
    Diagnostics,
    Probe(ProbeOptions),
    AppleProfile(ProbeOptions),
    Watchdog(WatchdogOptions),
    Mirrors(MirrorsOptions),
    ResetCooldowns,
    List(ListOptions),
    Countries(CountryOptions),
    Help,
}

impl Operation {
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Connect(_) => "Connect",
            Self::Refresh(_) => "Refresh relay pool",
            Self::Disconnect => "Disconnect",
            Self::Status => "Connection status",
            Self::Diagnostics => "System diagnostics",
            Self::Probe(_) => "Probe relay",
            Self::AppleProfile(_) => "Create Apple L2TP profile",
            Self::Watchdog(_) => "Watchdog",
            Self::Mirrors(_) => "Discover mirrors",
            Self::ResetCooldowns => "Reset relay cooldowns",
            Self::List(_) => "List relays",
            Self::Countries(_) => "List countries",
            Self::Help => "Native worker help",
        }
    }

    pub const fn requires_privilege(&self) -> bool {
        match self {
            Self::Connect(_) | Self::Disconnect => true,
            Self::Watchdog(options) => !matches!(options.mode, WatchdogMode::Status),
            _ => false,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum TunnelEngine {
    Auto,
    NetworkManager,
    Daemon,
}

impl TunnelEngine {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::NetworkManager => "nm",
            Self::Daemon => "daemon",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum AutoReconnect {
    Default,
    On,
    Off,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum WatchdogMode {
    Status,
    On,
    Off,
    Toggle,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectOptions {
    pub country: String,
    pub protocol: ProtocolFilter,
    pub sort: SortBy,
    pub limit: usize,
    pub timeout_secs: u64,
    pub engine: TunnelEngine,
    pub dns_servers: Vec<String>,
    pub start_index: usize,
    pub force_refresh: bool,
    pub auto_reconnect: AutoReconnect,
    pub custom_mirrors: Vec<String>,
    /// Re-rank this relay after a live refresh instead of using a stale list index.
    pub preferred_relay_ip: Option<Ipv4Addr>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RefreshOptions {
    pub custom_mirrors: Vec<String>,
    pub force: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeOptions {
    pub ip: Ipv4Addr,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchdogOptions {
    pub mode: WatchdogMode,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MirrorsOptions {
    pub custom_mirrors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListOptions {
    pub country: Option<String>,
    pub protocol: ProtocolFilter,
    pub sort: SortBy,
    pub limit: usize,
    pub force_refresh: bool,
    pub custom_mirrors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CountryOptions {
    pub protocol: ProtocolFilter,
    pub force_refresh: bool,
    pub custom_mirrors: Vec<String>,
}

/// Entry point for both the in-process worker and the private native worker mode.
pub async fn execute(request: &WorkerRequest) -> i32 {
    let paths = AppPaths::with_base_dir(request.cache_dir.clone());
    if let Err(error) = paths.ensure_dirs() {
        eprintln!("Could not prepare native state directory: {error}");
        return 1;
    }
    let progress = ProgressWriter::new(request.progress_file.clone());
    progress.info(format!("Starting {}…", request.operation.label()));

    match &request.operation {
        Operation::Connect(options) => {
            run_connect(&paths, request.cancel_file.as_deref(), options, &progress).await
        }
        Operation::Refresh(options) => run_refresh(&paths, options, &progress).await,
        Operation::Disconnect => run_disconnect(&paths, &progress).await,
        Operation::Status => run_status(&paths, &progress).await,
        Operation::Diagnostics => run_diagnostics(&paths, &progress),
        Operation::Probe(options) => run_probe(options, &progress).await,
        Operation::AppleProfile(options) => run_apple_profile(&paths, options, &progress),
        Operation::Watchdog(options) => run_watchdog(&paths, options, &progress),
        Operation::Mirrors(options) => run_mirrors(&paths, options, &progress).await,
        Operation::ResetCooldowns => run_reset_cooldowns(&paths, &progress),
        Operation::List(options) => run_list(&paths, options, &progress).await,
        Operation::Countries(options) => run_countries(&paths, options, &progress).await,
        Operation::Help => run_help(&progress),
    }
}

async fn run_connect(
    paths: &AppPaths,
    cancel_file: Option<&Path>,
    options: &ConnectOptions,
    progress: &ProgressWriter,
) -> i32 {
    if options.country.trim().is_empty() {
        progress.error("Choose at least one region before connecting.");
        return 2;
    }
    if !is_root_or_admin() {
        progress.error(
            "Administrator privileges are required to configure the VPN tunnel. Approve the system prompt and try again.",
        );
        return 1;
    }

    let capabilities = current_capabilities();
    if !capabilities.supports_filter(options.protocol) {
        progress.error(format!(
            "{} cannot automate {:?} on this host. Choose OpenVPN, or use an Apple configuration profile for L2TP setup.",
            capabilities.target.as_str(),
            options.protocol
        ));
        return 2;
    }
    let protocol = effective_protocol_filter(options.protocol, capabilities);

    if options.force_refresh {
        clear_cooldowns(paths, progress);
    }
    let refresh = options.force_refresh || relay_pool_is_stale(paths);
    let extra = parse_custom_mirrors(&options.custom_mirrors);
    let servers = match get_servers_cached_with_progress(paths, refresh, &extra, |event| {
        progress.emit(event)
    })
    .await
    {
        Ok(servers) => servers,
        Err(error) => {
            progress.error(format!("Could not load the VPN Gate relay pool: {error}"));
            return 1;
        }
    };

    let mut candidates = supported_candidates(&servers, options.protocol, capabilities);
    candidates = filter_by_country(&candidates, Some(options.country.trim()));
    sort_servers(&mut candidates, options.sort, protocol);
    if candidates.is_empty() {
        progress.error(format!(
            "No relays matched region '{}' and the protocols available on this host.",
            options.country
        ));
        return 1;
    }

    let start_index = preferred_start_index(&candidates, options.preferred_relay_ip)
        .unwrap_or_else(|| {
            if options.preferred_relay_ip.is_some() {
                progress.warn(
                    "The preferred relay is no longer available; trying the refreshed ranking instead.",
                );
            }
            options.start_index.max(1)
        });
    let auto_reconnect = match options.auto_reconnect {
        AutoReconnect::Default => load_watchdog_pref(paths),
        AutoReconnect::On => true,
        AutoReconnect::Off => false,
    };
    let config = ConnectSessionConfig {
        region_label: options.country.clone(),
        proto_filter: protocol,
        sort_by: options.sort,
        limit: options.limit,
        timeout_secs: options.timeout_secs,
        engine: options.engine.as_str().to_string(),
        dns_servers: options.dns_servers.clone(),
        start_index,
        auto_reconnect,
        in_monitor: false,
        cancel_file: cancel_file.map(Path::to_path_buf),
    };
    progress.info(format!(
        "Selected {} relay candidate(s); trying the native tunnel backends.",
        candidates.len()
    ));
    vpngate_core::engage_candidates_with_progress(paths, &candidates, &config, |event| {
        progress.emit(event)
    })
    .await
}

async fn run_refresh(paths: &AppPaths, options: &RefreshOptions, progress: &ProgressWriter) -> i32 {
    if options.force {
        clear_cooldowns(paths, progress);
    }
    let extra = parse_custom_mirrors(&options.custom_mirrors);
    match get_servers_cached_with_progress(paths, options.force, &extra, |event| {
        progress.emit(event)
    })
    .await
    {
        Ok(servers) => {
            let capabilities = current_capabilities();
            let regions =
                summarize_host_countries(&servers, ProtocolFilter::Auto, capabilities).len();
            progress.ok(format!(
                "Relay pool updated: {} advertised relays across {} host-supported regions.",
                servers.len(),
                regions
            ));
            0
        }
        Err(error) => {
            progress.error(format!("Relay pool refresh failed: {error}"));
            1
        }
    }
}

async fn run_disconnect(paths: &AppPaths, progress: &ProgressWriter) -> i32 {
    if !is_root_or_admin() {
        progress.error("Administrator privileges are required to disconnect the VPN tunnel.");
        return 1;
    }
    progress.info("Stopping the VPN tunnel and removing temporary profiles…");
    cleanup_existing_vpn_with_progress(paths, true, true, false, |event| progress.emit(event));
    if let Some(trace) = get_public_ip_trace(Duration::from_secs(5)).await {
        progress.info(format!(
            "Host egress restored: {} ({}).",
            trace.ip, trace.loc
        ));
    }
    progress.ok("Disconnected and restored the host network settings.");
    0
}

async fn run_status(paths: &AppPaths, progress: &ProgressWriter) -> i32 {
    prune_stale_state_if_dead(paths);
    match read_json_opt::<ActiveSessionState>(&paths.active_state) {
        Some(state) => {
            progress.info(format!(
                "Session: {} · {} · {} ({}) · {}",
                state.status, state.hostname, state.country_short, state.protocol, state.server_ip
            ));
            if !state.egress_ip.is_empty() {
                progress.info(format!(
                    "Egress: {} ({}) · device {}",
                    state.egress_ip, state.egress_loc, state.device
                ));
            }
        }
        None => progress.info("No active VPN session was found."),
    }
    let monitor = get_running_monitor_pid(paths);
    progress.info(if monitor > 0 {
        format!("Auto-reconnect is armed (PID {monitor}).")
    } else if load_watchdog_pref(paths) {
        "Auto-reconnect is enabled and will arm on the next connection.".to_string()
    } else {
        "Auto-reconnect is disabled.".to_string()
    });
    if let Some(trace) = get_public_ip_trace(Duration::from_secs(5)).await {
        progress.info(format!("Current egress: {} ({}).", trace.ip, trace.loc));
    } else {
        progress.warn("The current public egress address could not be queried.");
    }
    0
}

fn run_diagnostics(paths: &AppPaths, progress: &ProgressWriter) -> i32 {
    let capabilities = current_capabilities();
    progress.info(format!(
        "VPN Gate Connect {} · {} · native {}",
        vpngate_core::PRODUCT_VERSION,
        vpngate_core::detect_host_os_label(),
        vpngate_core::cpu_isa_label()
    ));
    progress.info(format!(
        "Automated tunnels: L2TP={} OpenVPN={} · Apple profiles={} · Linux XFRM={}",
        capabilities.automated_l2tp,
        capabilities.automated_openvpn,
        capabilities.apple_profiles,
        capabilities.builtin_xfrm
    ));
    if capabilities.builtin_xfrm {
        match run_ikev1_crypto_self_test() {
            Ok(()) => progress.ok("Pure-Rust IKEv1 cryptographic self-test passed."),
            Err(error) => progress.warn(format!("IKEv1 self-test issue: {error}")),
        }
    } else {
        progress.info("The Linux built-in IKEv1/XFRM backend is not used on this host.");
    }
    match find_openvpn_bin() {
        Some(path) => progress.ok(format!("OpenVPN runtime: {}", path.display())),
        None => progress
            .warn("OpenVPN was not found. Install OpenVPN 2.6+ for OpenVPN relay connections."),
    }
    let cache = read_json_opt::<ServerCacheFile>(&paths.servers_cache);
    progress.info(format!(
        "Cached relays: {} · cached mirrors: {} · cooldowns: {}",
        cache.map(|cache| cache.servers.len()).unwrap_or(0),
        load_cached_mirrors(paths).len(),
        load_cooldowns(paths).active_count()
    ));
    progress.info(format!("State directory: {}", paths.cache_dir.display()));
    0
}

async fn run_probe(options: &ProbeOptions, progress: &ProgressWriter) -> i32 {
    let ip = options.ip;
    progress.info(format!("Probing {ip}…"));
    let l2tp = verify_l2tp_psk_vpn(ip, Duration::from_millis(1500), 2, b"vpn").await;
    let tcp = probe_tcp(
        SocketAddr::new(IpAddr::V4(ip), 443),
        Duration::from_millis(1500),
    )
    .await;
    if l2tp.is_verified() {
        progress.ok("IKEv1 PSK='vpn' verification succeeded.");
    } else {
        progress.warn(format!("IKEv1 verification did not succeed: {l2tp:?}"));
    }
    match tcp {
        Some(rtt) => progress.ok(format!("TCP/443 is reachable ({rtt:?}).")),
        None => progress.warn(
            "TCP/443 is closed or filtered; this does not rule out OpenVPN TCP on another port.",
        ),
    }
    0
}

fn run_apple_profile(paths: &AppPaths, options: &ProbeOptions, progress: &ProgressWriter) -> i32 {
    if !current_capabilities().apple_profiles {
        progress.error("Apple configuration profiles are only available on Apple platforms.");
        return 2;
    }
    let Some(cache) = read_json_opt::<ServerCacheFile>(&paths.servers_cache) else {
        progress.error("Load the relay pool before creating an Apple profile.");
        return 1;
    };
    let Some(server) = cache
        .servers
        .iter()
        .find(|server| server.ip.parse::<Ipv4Addr>().ok() == Some(options.ip))
    else {
        progress.error("The selected relay is not in the cached pool; refresh and try again.");
        return 1;
    };
    let path = paths
        .cache_dir
        .join(format!("vpngate-l2tp-{}.mobileconfig", options.ip));
    let profile = build_apple_l2tp_mobileconfig(server);
    if let Err(error) = write_private_profile(&path, &profile) {
        progress.error(format!("Could not write the Apple profile: {error}"));
        return 1;
    }
    progress.ok(format!("Apple L2TP profile created: {}", path.display()));
    progress.info(
        "Open the profile in macOS System Settings, approve its installation, then select the VPN in System Settings → VPN & DNS.",
    );
    #[cfg(target_os = "macos")]
    if !vpngate_core::open_url_hidden(&path.to_string_lossy()) {
        progress.warn("The profile was created, but macOS could not open it automatically.");
    }
    0
}

fn run_watchdog(paths: &AppPaths, options: &WatchdogOptions, progress: &ProgressWriter) -> i32 {
    prune_stale_state_if_dead(paths);
    let monitor = get_running_monitor_pid(paths);
    let enabled = load_watchdog_pref(paths);
    let mode = match options.mode {
        WatchdogMode::Status => {
            if monitor > 0 {
                progress.ok(format!("Auto-reconnect is armed (PID {monitor})."));
            } else if enabled {
                progress.info("Auto-reconnect is enabled and will arm on the next connection.");
            } else {
                progress.info("Auto-reconnect is disabled.");
            }
            return 0;
        }
        WatchdogMode::On => WatchdogMode::On,
        WatchdogMode::Off => WatchdogMode::Off,
        WatchdogMode::Toggle => {
            if monitor > 0 || enabled {
                WatchdogMode::Off
            } else {
                WatchdogMode::On
            }
        }
    };

    let enable = mode == WatchdogMode::On;
    if let Err(error) = save_watchdog_pref(paths, enable) {
        progress.error(format!("Could not save the watchdog preference: {error}"));
        return 1;
    }
    if !enable {
        stop_monitor_daemon(paths);
        if let Some(mut state) = read_json_opt::<ActiveSessionState>(&paths.active_state) {
            state.auto_reconnect = false;
            let _ = atomic_write_json(&paths.active_state, &state);
        }
        progress.ok("Auto-reconnect disabled.");
        return 0;
    }

    if let Some(mut state) = read_json_opt::<ActiveSessionState>(&paths.active_state) {
        state.auto_reconnect = true;
        let _ = atomic_write_json(&paths.active_state, &state);
        if !is_root_or_admin() {
            progress
                .error("Administrator privileges are required to arm the active-session watchdog.");
            return 1;
        }
        let pid = spawn_auto_reconnect_monitor(paths);
        if pid > 0 {
            progress.ok(format!("Auto-reconnect armed (PID {pid})."));
        } else {
            progress.warn(
                "The preference was saved, but the background watchdog could not be started.",
            );
        }
    } else {
        progress.ok("Auto-reconnect will arm on the next connection.");
    }
    0
}

async fn run_mirrors(paths: &AppPaths, options: &MirrorsOptions, progress: &ProgressWriter) -> i32 {
    let mut seeds = parse_custom_mirrors(&options.custom_mirrors);
    for mirror in load_cached_mirrors(paths) {
        if !seeds.iter().any(|item| item.base_url == mirror.base_url) {
            seeds.push(mirror);
        }
    }
    let client = match DiscoveryClient::new(DiscoveryOptions {
        seed_mirrors: seeds,
        ..DiscoveryOptions::default()
    }) {
        Ok(client) => client,
        Err(error) => {
            progress.error(format!("Could not initialize discovery: {error}"));
            return 1;
        }
    };
    let results = client
        .discover_and_probe_mirror_sites(|event| progress.emit(event))
        .await;
    if results.is_empty() {
        progress.error("No Official VPN Gate mirrors were found.");
        return 1;
    }
    let online = results.iter().filter(|result| result.reachable).count();
    let mirrors = results
        .iter()
        .map(|result| result.mirror.clone())
        .collect::<Vec<_>>();
    save_cached_mirrors(paths, &mirrors);
    progress.ok(format!(
        "Mirror discovery complete: {online}/{} online; cache updated.",
        results.len()
    ));
    0
}

async fn run_list(paths: &AppPaths, options: &ListOptions, progress: &ProgressWriter) -> i32 {
    let extra = parse_custom_mirrors(&options.custom_mirrors);
    let servers =
        match get_servers_cached_with_progress(paths, options.force_refresh, &extra, |event| {
            progress.emit(event)
        })
        .await
        {
            Ok(servers) => servers,
            Err(error) => {
                progress.error(format!("Could not list relays: {error}"));
                return 1;
            }
        };
    let capabilities = current_capabilities();
    if !capabilities.supports_filter(options.protocol) {
        progress.error(format!(
            "{} does not support automated {:?} tunnels; choose a supported protocol.",
            capabilities.target.as_str(),
            options.protocol
        ));
        return 2;
    }
    let protocol = effective_protocol_filter(options.protocol, capabilities);
    let mut matches = supported_candidates(&servers, options.protocol, capabilities);
    matches = filter_by_country(&matches, options.country.as_deref());
    sort_servers(&mut matches, options.sort, protocol);
    if options.limit > 0 {
        matches.truncate(options.limit);
    }
    if matches.is_empty() {
        progress.warn("No relays matched this selection.");
        return 0;
    }
    let row_count = matches.len();
    for server in matches {
        progress.info(format!(
            "{} · {} · {} · {:.1} Mbps · {} ms · L2TP={} OpenVPN={}",
            server.hostname,
            server.ip,
            server.country_short,
            server.speed_mbps(),
            server.ping_ms,
            server.l2tp && capabilities.automated_l2tp,
            server.openvpn && capabilities.automated_openvpn
        ));
    }
    progress.ok(format!("Listed {row_count} relay(s)."));
    0
}

async fn run_countries(
    paths: &AppPaths,
    options: &CountryOptions,
    progress: &ProgressWriter,
) -> i32 {
    let extra = parse_custom_mirrors(&options.custom_mirrors);
    let servers =
        match get_servers_cached_with_progress(paths, options.force_refresh, &extra, |event| {
            progress.emit(event)
        })
        .await
        {
            Ok(servers) => servers,
            Err(error) => {
                progress.error(format!("Could not list countries: {error}"));
                return 1;
            }
        };
    let capabilities = current_capabilities();
    if !capabilities.supports_filter(options.protocol) {
        progress.error(format!(
            "{} does not support automated {:?} tunnels; choose a supported protocol.",
            capabilities.target.as_str(),
            options.protocol
        ));
        return 2;
    }
    let countries = summarize_host_countries(&servers, options.protocol, capabilities);
    if countries.is_empty() {
        progress.warn("No countries are available for this protocol selection.");
        return 0;
    }
    for country in countries {
        progress.info(format!(
            "{} ({}) · {} relays",
            country.country_long, country.country_short, country.total_servers
        ));
    }
    0
}

fn run_help(progress: &ProgressWriter) -> i32 {
    progress.info(format!(
        "VPN Gate Connect {} — native desktop worker",
        vpngate_core::PRODUCT_VERSION
    ));
    progress.info("Use the Connect, Relays, More actions, and System pages in the desktop app.");
    progress.info("Tunnel changes may request operating-system administrator approval.");
    progress.info("No companion command service is required.");
    0
}

fn run_reset_cooldowns(paths: &AppPaths, progress: &ProgressWriter) -> i32 {
    let cleared = clear_cooldowns(paths, progress);
    progress.ok(format!(
        "Reset {cleared} relay cooldown entr{}",
        if cleared == 1 { "y" } else { "ies" }
    ));
    0
}

fn clear_cooldowns(paths: &AppPaths, progress: &ProgressWriter) -> usize {
    let mut cooldowns = load_cooldowns(paths);
    let cleared = cooldowns.clear_all();
    save_cooldowns(paths, &mut cooldowns);
    if cleared > 0 {
        progress.info(format!("Cleared {cleared} relay cooldown entries."));
    }
    cleared
}

fn relay_pool_is_stale(paths: &AppPaths) -> bool {
    let Some(cache) = read_json_opt::<ServerCacheFile>(&paths.servers_cache) else {
        return true;
    };
    cache.servers.is_empty() || now_unix_secs().saturating_sub(cache.timestamp) >= CACHE_TTL_SECONDS
}

fn summarize_host_countries(
    servers: &[VpnServer],
    protocol: ProtocolFilter,
    capabilities: PlatformCapabilities,
) -> Vec<CountrySummary> {
    let supported = supported_candidates(servers, protocol, capabilities);
    let mut countries = summarize_countries(&supported);
    if !capabilities.automated_l2tp {
        for country in &mut countries {
            country.l2tp_count = 0;
        }
    }
    if !capabilities.automated_openvpn {
        for country in &mut countries {
            country.openvpn_udp_count = 0;
            country.openvpn_tcp_count = 0;
        }
    }
    countries
}

fn preferred_start_index(candidates: &[VpnServer], preferred: Option<Ipv4Addr>) -> Option<usize> {
    let preferred = preferred?;
    candidates
        .iter()
        .position(|server| server.ip.parse::<Ipv4Addr>().ok() == Some(preferred))
        .map(|index| index + 1)
}

fn parse_custom_mirrors(urls: &[String]) -> Vec<OfficialMirrorSite> {
    let mut mirrors = Vec::new();
    for raw in urls {
        if let Some((base_url, portal_url)) = normalize_mirror_base_url(raw)
            && !mirrors
                .iter()
                .any(|mirror: &OfficialMirrorSite| mirror.base_url == base_url)
        {
            mirrors.push(OfficialMirrorSite {
                base_url,
                portal_url,
                location: "Custom".to_string(),
                source: "custom".to_string(),
            });
        }
    }
    mirrors
}

/// Writes the private progress stream consumed by the GUI. It is deliberately a data stream,
/// not a terminal command transcript.
struct ProgressWriter {
    path: Option<PathBuf>,
}

impl ProgressWriter {
    fn new(path: Option<PathBuf>) -> Self {
        Self { path }
    }

    fn append(&self, line: &str) {
        let Some(path) = self.path.as_deref() else {
            return;
        };
        if let Some(parent) = path.parent()
            && ensure_dir(parent).is_err()
        {
            return;
        }
        let _ = append_file_no_follow(path, format!("{line}\n").as_bytes(), 0o600);
    }

    fn info(&self, message: impl AsRef<str>) {
        let message = message.as_ref();
        self.append(&format!("[*] {message}"));
        println!("{message}");
    }

    fn ok(&self, message: impl AsRef<str>) {
        let message = message.as_ref();
        self.append(&format!("[+] {message}"));
        println!("{message}");
    }

    fn warn(&self, message: impl AsRef<str>) {
        let message = message.as_ref();
        self.append(&format!("[!] {message}"));
        println!("{message}");
    }

    fn error(&self, message: impl AsRef<str>) {
        let message = message.as_ref();
        self.append(&format!("[stderr] {message}"));
        eprintln!("{message}");
    }

    fn emit(&self, event: ProgressEvent) {
        match event {
            ProgressEvent::WorkProgress {
                completed,
                total,
                stage,
            } => self.append(&format!("[Progress {completed}/{total}] {stage}")),
            ProgressEvent::AttemptBanner {
                index,
                total,
                hostname,
                ip,
                country_short,
                speed_mbps,
                ..
            } => {
                let message = format!(
                    "[Attempt {index}/{total}] Testing {hostname} ({ip} - {country_short}, {speed_mbps:.1} Mbps)"
                );
                self.append(&message);
                println!("{message}");
            }
            ProgressEvent::Info(message) => self.info(message),
            ProgressEvent::Ok(message) => self.ok(message),
            ProgressEvent::Warn(message) => self.warn(message),
            ProgressEvent::Transient { stage, .. } => {
                self.append(&format!("[*] {stage}"));
            }
            ProgressEvent::ClearTransient => {}
        }
    }
}

fn validate_request_paths(path: &Path, request: &WorkerRequest) -> Result<(), String> {
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| "Native worker request must have a valid file name".to_string())?;
    if !file_name.starts_with("native-request-") {
        return Err("Native worker request has an unexpected file name".to_string());
    }
    let cache_dir = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or_else(|| "Native worker request must be inside a cache directory".to_string())?;
    if request.cache_dir.as_path() != cache_dir {
        return Err("Native worker request cache does not match its request directory".to_string());
    }
    for (candidate, prefix, label) in [
        (
            request.cancel_file.as_deref(),
            "gui-cancel-",
            "cancellation",
        ),
        (
            request.progress_file.as_deref(),
            "gui-progress-",
            "progress",
        ),
    ] {
        let Some(candidate) = candidate else {
            continue;
        };
        let valid_name = candidate
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with(prefix));
        if candidate.parent() != Some(cache_dir) || !valid_name {
            return Err(format!(
                "Native worker {label} path escapes the request cache"
            ));
        }
    }
    Ok(())
}

/// Persists a typed request for the private elevated worker. The file is owner-only on Unix.
pub fn write_request(path: &Path, request: &WorkerRequest) -> std::io::Result<()> {
    validate_request_paths(path, request).map_err(|error| std::io::Error::other(error))?;
    let encoded = serde_json::to_vec(request).map_err(|error| {
        std::io::Error::other(format!("Could not encode native request: {error}"))
    })?;
    if let Some(parent) = path.parent() {
        ensure_dir(parent)?;
    }
    create_new_file_no_follow(path, &encoded, 0o600)
}

pub fn read_request(path: &Path) -> Result<WorkerRequest, String> {
    let bytes = read_file_no_follow(path).map_err(|error| error.to_string())?;
    let request: WorkerRequest =
        serde_json::from_slice(&bytes).map_err(|error| error.to_string())?;
    validate_request_paths(path, &request)?;
    Ok(request)
}

#[cfg(test)]
mod tests {
    use super::{
        AutoReconnect, ConnectOptions, Operation, TunnelEngine, WorkerRequest,
        parse_custom_mirrors, preferred_start_index, summarize_host_countries,
        validate_request_paths,
    };
    use std::path::PathBuf;
    use vpngate_core::{ProtocolFilter, SortBy, TargetPlatform, VpnServer, capabilities_for};

    fn relay(ip: &str) -> VpnServer {
        VpnServer {
            hostname: format!("relay-{ip}"),
            ip: ip.to_string(),
            score: 1,
            ping_ms: 20,
            speed_bps: 1_000_000,
            country_long: "Japan".to_string(),
            country_short: "JP".to_string(),
            sessions: 0,
            uptime_ms: 0,
            operator: String::new(),
            l2tp: false,
            openvpn: true,
            tcp_port: 443,
            udp_port: 1194,
            ovpn_b64: String::new(),
            ovpn_dl_query: String::new(),
        }
    }

    #[test]
    fn macos_country_summary_masks_automated_l2tp() {
        let mut server = relay("192.0.2.1");
        server.l2tp = true;
        let countries = summarize_host_countries(
            &[server],
            ProtocolFilter::Auto,
            capabilities_for(TargetPlatform::MacOs),
        );
        assert_eq!(countries.len(), 1);
        assert_eq!(countries[0].l2tp_count, 0);
        assert_eq!(countries[0].openvpn_udp_count, 1);
        assert_eq!(countries[0].openvpn_tcp_count, 1);
    }

    #[test]
    fn elevated_requests_cannot_redirect_cache_or_io_paths() {
        let cache = PathBuf::from("/tmp/vpngate-request-test");
        let request = WorkerRequest::new(cache.clone(), Operation::Help).with_io(
            Some(cache.join("gui-cancel-1.flag")),
            Some(cache.join("gui-progress-1.log")),
        );
        let request_path = cache.join("native-request-1.json");
        assert!(validate_request_paths(&request_path, &request).is_ok());

        let mut escaped_cache = request.clone();
        escaped_cache.cache_dir = PathBuf::from("/etc");
        assert!(validate_request_paths(&request_path, &escaped_cache).is_err());

        let mut escaped_io = request.clone();
        escaped_io.progress_file = Some(PathBuf::from("/tmp/progress.log"));
        assert!(validate_request_paths(&request_path, &escaped_io).is_err());

        let wrong_request_name = cache.join("active_state.json");
        assert!(validate_request_paths(&wrong_request_name, &request).is_err());
    }

    #[test]
    fn requests_are_typed_not_command_lines() {
        let options = ConnectOptions {
            country: "JP".to_string(),
            protocol: ProtocolFilter::OpenVpnAny,
            sort: SortBy::Score,
            limit: 0,
            timeout_secs: 22,
            engine: TunnelEngine::Auto,
            dns_servers: vec![],
            start_index: 1,
            force_refresh: false,
            auto_reconnect: AutoReconnect::Default,
            custom_mirrors: vec![],
            preferred_relay_ip: None,
        };
        let request = WorkerRequest::new("cache".into(), Operation::Connect(options));
        let encoded = serde_json::to_string(&request).unwrap();
        assert!(encoded.contains("Connect"));
        assert!(!encoded.contains("vpngate connect"));
        assert!(!encoded.contains("--country"));
    }

    #[test]
    fn preferred_relay_is_ranked_after_refresh() {
        let candidates = vec![relay("192.0.2.1"), relay("192.0.2.2")];
        assert_eq!(
            preferred_start_index(&candidates, "192.0.2.2".parse().ok()),
            Some(2)
        );
        assert_eq!(
            preferred_start_index(&candidates, "192.0.2.9".parse().ok()),
            None
        );
    }

    #[test]
    fn custom_mirrors_are_normalized_and_deduplicated() {
        let mirrors = parse_custom_mirrors(&[
            "http://one.example:443/en/".to_string(),
            "http://one.example:443/en/".to_string(),
        ]);
        assert_eq!(mirrors.len(), 1);
        assert_eq!(mirrors[0].source, "custom");
    }
}
