use std::fs;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use tempfile::TempDir;

use crate::cli::{CommonArgs, InstallArgs, UninstallArgs, VerifyArgs};
use crate::client_package;
use crate::host;
use crate::process;
#[cfg(target_os = "macos")]
use crate::process::quiet_command;
use crate::transaction::{
    PlannedFile, install_plan, manifest_relative_path, uninstall as uninstall_files, verify_install,
};

pub fn install<F>(args: &InstallArgs, report: &F) -> Result<()>
where
    F: Fn(String) + ?Sized,
{
    let options = &args.common;
    if !options.dry_run {
        ensure!(
            options.yes,
            "installation changes require explicit confirmation; pass --yes or use the installer GUI"
        );
    }
    // The installer GUI runs these actions from a windowless process; drop any console it was
    // handed so no command-line window sits on screen for the whole install or uninstall.
    if !options.dry_run {
        process::detach_console_window();
    }
    validate_host()?;
    let prefix = install_prefix(options)?;
    validate_prefix_scope(&prefix, !options.user_only)?;
    report(format!("[info] Install prefix: {}", prefix.display()));

    let work = create_work_directory(options.cache_dir.as_deref())?;
    if options.dry_run {
        let target = client_package::target_name()?;
        let url = client_package::release_asset_url(client_package::client_version(), target)?;
        report(format!(
            "[plan] Would download prebuilt client version {} for {} from {}",
            client_package::client_version(),
            target,
            url
        ));
    }
    let package_root = if options.dry_run {
        None
    } else {
        Some(client_package::resolve(
            options.client_package.as_deref(),
            work.path(),
            report,
        )?)
    };

    host::prepare_install(options, &prefix, report)?;
    if options.dry_run {
        report("[dry-run] No client package was downloaded and no files were written.".to_string());
        return host::finish_install(options, &prefix, report);
    }

    let package_root = package_root.expect("non-dry-run install resolves a client package");
    let binaries = BuiltBinaries::from_package(&package_root)?;
    let planned = create_plan(&package_root, &binaries, &prefix)?;
    let manifest = manifest_relative_path(&prefix);
    install_plan(&prefix, manifest, &planned, false, false, report)?;
    host::finish_install(options, &prefix, report)
}

pub fn uninstall<F>(args: &UninstallArgs, report: &F) -> Result<()>
where
    F: Fn(String) + ?Sized,
{
    let options = &args.common;
    if !options.dry_run {
        ensure!(
            options.yes,
            "uninstall changes require explicit confirmation; pass --yes or use the installer GUI"
        );
    }
    // The installer GUI runs these actions from a windowless process; drop any console it was
    // handed so no command-line window sits on screen for the whole install or uninstall.
    if !options.dry_run {
        process::detach_console_window();
    }
    validate_host()?;
    let prefix = install_prefix(options)?;
    validate_prefix_scope(&prefix, !options.user_only)?;
    host::prepare_uninstall(options, &prefix, report)?;
    uninstall_files(
        &prefix,
        manifest_relative_path(&prefix),
        args.force,
        options.dry_run,
        report,
    )?;
    host::finish_uninstall(options, &prefix, report)
}

pub fn verify<F>(args: &VerifyArgs, report: &F) -> Result<()>
where
    F: Fn(String) + ?Sized,
{
    validate_host()?;
    let prefix = install_prefix(&args.common)?;
    validate_prefix_scope(&prefix, !args.common.user_only)?;
    verify_install(&prefix, manifest_relative_path(&prefix), report)
}

fn create_work_directory(cache_dir: Option<&Path>) -> Result<TempDir> {
    if let Some(cache_dir) = cache_dir {
        fs::create_dir_all(cache_dir).with_context(|| {
            format!(
                "could not create installer work directory {}",
                cache_dir.display()
            )
        })?;
        return TempDir::new_in(cache_dir)
            .context("could not create temporary installer workspace");
    }
    TempDir::new().context("could not create temporary installer workspace")
}

fn validate_host() -> Result<()> {
    let arch = std::env::consts::ARCH;
    ensure!(
        matches!(arch, "x86_64" | "aarch64"),
        "VPN Gate Connect supports native x86_64 and ARM64; this installer is running on {arch}"
    );
    #[cfg(target_os = "macos")]
    {
        let output = quiet_command("/usr/sbin/sysctl")
            .args(["-in", "sysctl.proc_translated"])
            .output();
        if output.is_ok_and(|output| {
            output.status.success() && String::from_utf8_lossy(&output.stdout).trim() == "1"
        }) {
            bail!(
                "running an x86_64 installer under Rosetta is not supported; download the native ARM64 package"
            );
        }
    }
    ensure!(
        cfg!(any(
            target_os = "windows",
            target_os = "macos",
            target_os = "linux"
        )),
        "VPN Gate Connect supports Windows, Linux, and macOS only"
    );
    Ok(())
}

fn install_prefix(options: &CommonArgs) -> Result<PathBuf> {
    let prefix = if let Some(prefix) = &options.prefix {
        prefix.clone()
    } else if cfg!(target_os = "windows") {
        host::system_prefix()
    } else if cfg!(target_os = "macos") {
        if options.user_only {
            host::target_home(options).join("Applications/VPN Gate Connect.app")
        } else {
            PathBuf::from("/usr/local")
        }
    } else if options.user_only {
        host::target_home(options).join(".local")
    } else {
        PathBuf::from("/usr/local")
    };
    let absolute = if prefix.is_absolute() {
        prefix
    } else {
        std::env::current_dir()
            .context("could not determine current directory")?
            .join(prefix)
    };
    normalize_absolute_path(&absolute)
}

fn normalize_absolute_path(path: &Path) -> Result<PathBuf> {
    ensure!(
        path.is_absolute(),
        "install prefix must be an absolute path"
    );
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => normalized.push(prefix.as_os_str()),
            Component::RootDir => normalized.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if normalized.file_name().is_some() {
                    normalized.pop();
                }
            }
            Component::Normal(part) => normalized.push(part),
        }
    }
    Ok(normalized)
}

fn validate_prefix_scope(prefix: &Path, allow_system_prefix: bool) -> Result<()> {
    let prefix = normalize_absolute_path(prefix)?;
    ensure!(
        prefix.file_name().is_some(),
        "refusing to use a filesystem root as the install prefix"
    );
    validate_existing_prefix_ancestors(&prefix)?;

    if allow_system_prefix && same_path(&prefix, &host::system_prefix()) {
        return Ok(());
    }

    #[cfg(windows)]
    let protected_roots: Vec<PathBuf> = [
        "WINDIR",
        "SYSTEMROOT",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "PROGRAMW6432",
        "PROGRAMDATA",
    ]
    .iter()
    .filter_map(std::env::var_os)
    .map(PathBuf::from)
    .collect();
    #[cfg(target_os = "macos")]
    let protected_roots: Vec<PathBuf> = [
        "/usr",
        "/bin",
        "/sbin",
        "/lib",
        "/lib64",
        "/etc",
        "/opt",
        "/var",
        "/Applications",
        "/Library",
        "/System",
        "/private/var",
    ]
    .iter()
    .map(PathBuf::from)
    .collect();
    #[cfg(all(not(windows), not(target_os = "macos")))]
    let protected_roots: Vec<PathBuf> = [
        "/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/opt", "/var",
    ]
    .iter()
    .map(PathBuf::from)
    .collect();

    for root in protected_roots {
        if !root.as_os_str().is_empty() && path_is_within(&root, &prefix) {
            bail!(
                "install prefix is inside a protected system directory; use the native system prefix or choose a user-owned directory: {}",
                prefix.display()
            );
        }
    }
    Ok(())
}

fn validate_existing_prefix_ancestors(prefix: &Path) -> Result<()> {
    for ancestor in prefix.ancestors() {
        match fs::symlink_metadata(ancestor) {
            Ok(metadata) => ensure!(
                metadata.is_dir() && !metadata.file_type().is_symlink(),
                "refusing to follow an unsafe install-prefix parent: {}",
                ancestor.display()
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "could not inspect install-prefix parent {}",
                        ancestor.display()
                    )
                });
            }
        }
    }
    Ok(())
}

fn same_path(left: &Path, right: &Path) -> bool {
    #[cfg(windows)]
    {
        left.to_string_lossy()
            .replace('/', "\\")
            .eq_ignore_ascii_case(&right.to_string_lossy().replace('/', "\\"))
    }
    #[cfg(not(windows))]
    {
        left == right
    }
}

fn path_is_within(root: &Path, candidate: &Path) -> bool {
    let root = normalize_absolute_path(root).unwrap_or_else(|_| root.to_path_buf());
    let candidate = normalize_absolute_path(candidate).unwrap_or_else(|_| candidate.to_path_buf());
    if same_path(&root, &candidate) {
        return true;
    }
    #[cfg(windows)]
    {
        let root = root.to_string_lossy().replace('/', "\\");
        let candidate = candidate.to_string_lossy().replace('/', "\\");
        let root = root.trim_end_matches('\\');
        candidate
            .get(..root.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(root))
            && candidate
                .get(root.len()..)
                .is_some_and(|suffix| suffix.starts_with('\\'))
    }
    #[cfg(not(windows))]
    {
        candidate
            .strip_prefix(&root)
            .is_ok_and(|suffix| suffix.as_os_str().is_empty() || suffix.starts_with("/"))
    }
}

struct BuiltBinaries {
    cli: PathBuf,
    gui: PathBuf,
}

impl BuiltBinaries {
    fn from_package(package_root: &Path) -> Result<Self> {
        let suffix = if cfg!(windows) { ".exe" } else { "" };
        let cli = package_root.join(format!("bin/vpngate{suffix}"));
        let gui = package_root.join(format!("bin/vpngate-gui{suffix}"));
        ensure!(
            cli.is_file(),
            "prebuilt client package is missing {}",
            cli.display()
        );
        ensure!(
            gui.is_file(),
            "prebuilt client package is missing {}",
            gui.display()
        );
        Ok(Self { cli, gui })
    }
}

fn create_plan(
    package_root: &Path,
    binaries: &BuiltBinaries,
    prefix: &Path,
) -> Result<Vec<PlannedFile>> {
    let mut files = Vec::new();
    #[cfg(windows)]
    let _ = prefix;

    #[cfg(target_os = "windows")]
    {
        add_source(&mut files, &binaries.cli, "vpngate.exe", true)?;
        add_source(&mut files, &binaries.gui, "vpngate-gui.exe", true)?;
        add_source(
            &mut files,
            &package_root.join("assets/vpngate.ico"),
            "vpngate.ico",
            false,
        )?;
        add_source(
            &mut files,
            &package_root.join("assets/vpngate-256.png"),
            "vpngate-256.png",
            false,
        )?;
        add_source(
            &mut files,
            &package_root.join("LICENSE"),
            "share/vpngate/LICENSE",
            false,
        )?;
    }
    #[cfg(target_os = "macos")]
    {
        if prefix.ends_with("VPN Gate Connect.app") {
            add_source(&mut files, &binaries.cli, "Contents/MacOS/vpngate", true)?;
            add_source(
                &mut files,
                &binaries.gui,
                "Contents/MacOS/vpngate-gui",
                true,
            )?;
            add_source(
                &mut files,
                &package_root.join("assets/vpngate.svg"),
                "Contents/Resources/vpngate.svg",
                false,
            )?;
            add_source(
                &mut files,
                &package_root.join("assets/vpngate-512.png"),
                "Contents/Resources/vpngate-512.png",
                false,
            )?;
            add_source(
                &mut files,
                &package_root.join("LICENSE"),
                "Contents/Resources/LICENSE",
                false,
            )?;
            add_contents(
                &mut files,
                "Contents/Info.plist",
                mac_info_plist(client_package::client_version()).into_bytes(),
                false,
            );
            add_contents(&mut files, "Contents/PkgInfo", b"APPL????".to_vec(), false);
        } else {
            add_source(&mut files, &binaries.cli, "bin/vpngate", true)?;
            add_source(&mut files, &binaries.gui, "bin/vpngate-gui", true)?;
            add_source(
                &mut files,
                &package_root.join("LICENSE"),
                "share/vpngate/LICENSE",
                false,
            )?;
        }
    }
    #[cfg(target_os = "linux")]
    {
        add_source(&mut files, &binaries.cli, "bin/vpngate", true)?;
        add_source(&mut files, &binaries.gui, "bin/vpngate-gui", true)?;
        add_source(
            &mut files,
            &package_root.join("assets/vpngate.svg"),
            "share/icons/hicolor/scalable/apps/vpngate.svg",
            false,
        )?;
        collect_linux_icons(package_root, &mut files)?;
        let exec = prefix.join("bin/vpngate-gui");
        let desktop = format!(
            "[Desktop Entry]\nVersion=1.0\nType=Application\nName=VPN Gate Connect\nComment=Connect to volunteer VPN Gate relays\nExec={}\nIcon=vpngate\nTerminal=false\nCategories=Network;Utility;\n",
            desktop_exec_quote(&exec.to_string_lossy())
        );
        add_contents(
            &mut files,
            "share/applications/vpngate-gui.desktop",
            desktop.into_bytes(),
            false,
        );
        add_source(
            &mut files,
            &package_root.join("LICENSE"),
            "share/vpngate/LICENSE",
            false,
        )?;
    }
    ensure!(
        !files.is_empty(),
        "no install files were planned for this platform"
    );
    Ok(files)
}

fn add_source(
    files: &mut Vec<PlannedFile>,
    source: &Path,
    relative: &str,
    executable: bool,
) -> Result<()> {
    let metadata = fs::symlink_metadata(source)
        .with_context(|| format!("required install source is missing: {}", source.display()))?;
    ensure!(
        metadata.is_file() && !metadata.file_type().is_symlink(),
        "unsafe install source: {}",
        source.display()
    );
    files.push(PlannedFile {
        relative_path: relative.to_string(),
        source: Some(source.to_path_buf()),
        contents: None,
        executable,
    });
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn add_contents(files: &mut Vec<PlannedFile>, relative: &str, contents: Vec<u8>, executable: bool) {
    files.push(PlannedFile {
        relative_path: relative.to_string(),
        source: None,
        contents: Some(contents),
        executable,
    });
}

#[cfg(target_os = "linux")]
fn collect_linux_icons(package_root: &Path, files: &mut Vec<PlannedFile>) -> Result<()> {
    let root = package_root.join("assets/icons/hicolor");
    let metadata = fs::symlink_metadata(&root)
        .with_context(|| format!("required icon directory is missing: {}", root.display()))?;
    ensure!(
        metadata.is_dir() && !metadata.file_type().is_symlink(),
        "unsafe Linux icon directory"
    );
    fn walk(root: &Path, current: &Path, files: &mut Vec<PlannedFile>) -> Result<()> {
        for entry in fs::read_dir(current)? {
            let entry = entry?;
            let path = entry.path();
            let metadata = fs::symlink_metadata(&path)?;
            ensure!(
                !metadata.file_type().is_symlink(),
                "refusing to package a symbolic-link icon: {}",
                path.display()
            );
            if metadata.is_dir() {
                walk(root, &path, files)?;
            } else if metadata.is_file() {
                let name = path
                    .file_name()
                    .and_then(|value| value.to_str())
                    .unwrap_or_default();
                if name.ends_with(".png") {
                    let relative = path
                        .strip_prefix(root)
                        .context("icon escaped its source directory")?;
                    let target = format!(
                        "share/icons/hicolor/{}",
                        relative.to_string_lossy().replace('\\', "/")
                    );
                    add_source(files, &path, &target, false)?;
                }
            }
        }
        Ok(())
    }
    walk(&root, &root, files)
}

#[cfg(target_os = "linux")]
fn desktop_exec_quote(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

#[cfg(target_os = "macos")]
fn mac_info_plist(version: &str) -> String {
    r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>vpngate-gui</string>
<key>CFBundleIdentifier</key><string>net.vpngate.connect</string>
<key>CFBundleName</key><string>VPN Gate Connect</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleVersion</key><string>{version}</string>
<key>LSMinimumSystemVersion</key><string>12.0</string>
</dict></plist>
"#
    .replace("{version}", version)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::install;
    use crate::cli::{CommonArgs, InstallArgs};
    use crate::client_package::client_version;
    use std::cell::RefCell;

    #[test]
    fn dry_run_previews_the_versioned_archive_without_network_or_file_writes() {
        let temp = tempfile::tempdir().expect("temporary test directory should be available");
        let temp_root = temp
            .path()
            .canonicalize()
            .expect("temporary test directory should resolve");
        let prefix = temp_root.join("client-install");
        let lines = RefCell::new(Vec::new());
        let report = |line| lines.borrow_mut().push(line);
        let args = InstallArgs {
            common: CommonArgs {
                client_package: None,
                prefix: Some(prefix.clone()),
                target_home: None,
                cache_dir: None,
                dry_run: true,
                yes: false,
                user_only: true,
                skip_deps: true,
                skip_openvpn: true,
                install_openvpn: false,
                restore_natt: false,
                purge_packages: false,
            },
        };

        install(&args, &report).expect("a valid dry-run should succeed without a network");
        assert!(
            !prefix.exists(),
            "dry-run must not create the client install prefix"
        );
        let output = lines.into_inner().join("\n");
        assert!(output.contains(&format!(
            "Would download prebuilt client version {} for linux-x64",
            client_version()
        )));
        assert!(output.contains("No client package was downloaded"));
        assert!(!output.contains("cargo build"));
        assert!(!output.contains("Rust toolchain"));
    }
}
