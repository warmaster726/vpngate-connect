use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use flate2::read::GzDecoder;
use reqwest::blocking::Client;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tar::Archive;

const MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_UNPACKED_BYTES: u64 = 512 * 1024 * 1024;
const MAX_METADATA_BYTES: u64 = 1024 * 1024;
const RELEASE_REPOSITORY: &str = "warmaster726/vpngate-connect";
const VERSION_FILE: &str = include_str!("../../../assets/desktop-version.txt");

#[derive(Debug, Deserialize)]
struct PackageManifest {
    schema_version: u32,
    version: String,
    target: String,
    files: Vec<PackageFile>,
}

#[derive(Debug, Deserialize)]
struct PackageFile {
    path: String,
    sha256: String,
}

pub fn client_version() -> &'static str {
    VERSION_FILE.trim()
}

pub fn target_name() -> Result<&'static str> {
    let os = match std::env::consts::OS {
        "windows" => "windows",
        "linux" => "linux",
        "macos" => "macos",
        other => bail!("prebuilt VPN Gate packages do not support {other}"),
    };
    let arch = match std::env::consts::ARCH {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        other => bail!("prebuilt VPN Gate packages do not support architecture {other}"),
    };
    target_for(os, arch)
}

fn target_for(os: &str, arch: &str) -> Result<&'static str> {
    match (os, arch) {
        ("windows", "x64") => Ok("windows-x64"),
        ("windows", "arm64") => Ok("windows-arm64"),
        ("linux", "x64") => Ok("linux-x64"),
        ("macos", "arm64") => Ok("macos-arm64"),
        _ => bail!("no prebuilt VPN Gate package is available for {os}-{arch}"),
    }
}

pub fn release_asset_name(target: &str) -> String {
    format!("vpngate-client-{target}.tar.gz")
}

pub fn release_asset_url(version: &str, target: &str) -> Result<String> {
    validate_version(version)?;
    ensure!(
        matches!(
            target,
            "windows-x64" | "windows-arm64" | "linux-x64" | "macos-arm64"
        ),
        "unsupported client package target: {target}"
    );
    Ok(format!(
        "https://github.com/{RELEASE_REPOSITORY}/releases/download/{version}/{}",
        release_asset_name(target)
    ))
}

/// Resolve and unpack a client archive for the source-only maintenance utility and its tests.
/// The official platform packages stage the GUI and CLI binaries directly and do not call this
/// archive resolver during installation.
pub fn resolve<F>(local_archive: Option<&Path>, working_dir: &Path, report: &F) -> Result<PathBuf>
where
    F: Fn(String) + ?Sized,
{
    let version = client_version();
    validate_version(version).context("embedded desktop version is not a safe release tag")?;
    let target = target_name()?;
    let archive_path = if let Some(path) = local_archive {
        let path_metadata = fs::symlink_metadata(path)
            .with_context(|| format!("could not inspect client package {}", path.display()))?;
        ensure!(
            path_metadata.is_file() && !path_metadata.file_type().is_symlink(),
            "client package is not a regular file: {}",
            path.display()
        );
        ensure!(
            path_metadata.len() > 0 && path_metadata.len() <= MAX_ARCHIVE_BYTES,
            "client package size is invalid: {} bytes",
            path_metadata.len()
        );
        let canonical = path
            .canonicalize()
            .with_context(|| format!("could not resolve client package {}", path.display()))?;
        report(format!(
            "[*] Using local prebuilt client package: {}",
            canonical.display()
        ));
        canonical
    } else {
        let url = release_asset_url(version, target)?;
        let archive_path = working_dir.join(release_asset_name(target));
        report(format!("[*] Downloading prebuilt client archive: {url}"));
        download_archive(&url, &archive_path, report)?;
        archive_path
    };

    let package_root = working_dir.join("client-package");
    if package_root.exists() {
        fs::remove_dir_all(&package_root).with_context(|| {
            format!(
                "could not clear client package workspace {}",
                package_root.display()
            )
        })?;
    }
    fs::create_dir_all(&package_root).with_context(|| {
        format!(
            "could not create client package workspace {}",
            package_root.display()
        )
    })?;
    report(format!(
        "[*] Extracting prebuilt client package into {}",
        package_root.display()
    ));
    extract_archive(&archive_path, &package_root)?;
    validate_package(&package_root, version, target)?;
    report(format!(
        "[ok] Prebuilt VPN Gate client package {version} for {target} passed integrity checks."
    ));
    Ok(package_root)
}

fn validate_version(version: &str) -> Result<()> {
    ensure!(!version.is_empty(), "desktop version cannot be empty");
    ensure!(
        version
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '.' | '-')),
        "desktop version contains characters that cannot be used in a release tag"
    );
    ensure!(
        !version.starts_with('.')
            && !version.ends_with('.')
            && !version.starts_with('v')
            && !version.contains(".."),
        "desktop version is not a valid bare release tag"
    );
    Ok(())
}

fn download_archive<F>(url: &str, destination: &Path, report: &F) -> Result<()>
where
    F: Fn(String) + ?Sized,
{
    let client = Client::builder()
        .user_agent(concat!(
            "VPNGate-Connect-Installer/",
            env!("CARGO_PKG_VERSION")
        ))
        .connect_timeout(Duration::from_secs(30))
        .timeout(Duration::from_secs(300))
        .build()
        .context("could not initialize the HTTPS client package downloader")?;
    let mut response = client
        .get(url)
        .send()
        .with_context(|| format!("could not download prebuilt client package from {url}"))?
        .error_for_status()
        .with_context(|| format!("client package server returned an error for {url}"))?;
    if let Some(length) = response.content_length() {
        ensure!(
            length <= MAX_ARCHIVE_BYTES,
            "client package exceeds the {} MiB safety limit",
            MAX_ARCHIVE_BYTES / 1024 / 1024
        );
    }

    let mut output = File::create(destination)
        .with_context(|| format!("could not create {}", destination.display()))?;
    let mut buffer = [0_u8; 64 * 1024];
    let mut total = 0_u64;
    loop {
        let count = response
            .read(&mut buffer)
            .context("client package download was interrupted")?;
        if count == 0 {
            break;
        }
        total = total.saturating_add(count as u64);
        ensure!(
            total <= MAX_ARCHIVE_BYTES,
            "client package exceeds the {} MiB safety limit",
            MAX_ARCHIVE_BYTES / 1024 / 1024
        );
        output
            .write_all(&buffer[..count])
            .context("could not write client package archive")?;
    }
    ensure!(total > 0, "downloaded client package archive was empty");
    report(format!("[ok] Downloaded {total} bytes over HTTPS."));
    Ok(())
}

fn extract_archive(archive_path: &Path, destination: &Path) -> Result<()> {
    let file = File::open(archive_path)
        .with_context(|| format!("could not open {}", archive_path.display()))?;
    let decoder = GzDecoder::new(file);
    let mut archive = Archive::new(decoder);
    let mut unpacked = 0_u64;
    for entry_result in archive
        .entries()
        .context("prebuilt client package is not a valid tar.gz archive")?
    {
        let mut entry = entry_result.context("could not read a client package archive entry")?;
        let kind = entry.header().entry_type();
        unpacked = unpacked.saturating_add(entry.size());
        ensure!(
            unpacked <= MAX_UNPACKED_BYTES,
            "unpacked client package exceeds the {} MiB safety limit",
            MAX_UNPACKED_BYTES / 1024 / 1024
        );
        if kind.is_pax_global_extensions() || kind.is_pax_local_extensions() {
            // PAX metadata is not a filesystem entry; consume and ignore it.
            std::io::copy(&mut entry, &mut std::io::sink())
                .context("could not read client package PAX metadata")?;
            continue;
        }
        let path = entry
            .path()
            .context("client package contains an invalid path")?
            .into_owned();
        ensure!(
            safe_archive_path(&path),
            "client package contains an unsafe path: {}",
            path.display()
        );
        ensure!(
            kind.is_file() || kind.is_dir(),
            "client package contains a link or special file, which is not allowed: {}",
            path.display()
        );
        let extracted = entry
            .unpack_in(destination)
            .with_context(|| format!("could not extract {}", path.display()))?;
        ensure!(
            extracted,
            "client package entry escaped the extraction directory: {}",
            path.display()
        );
    }
    Ok(())
}

fn safe_archive_path(path: &Path) -> bool {
    if path.as_os_str().is_empty() || path.is_absolute() {
        return false;
    }
    let text = path.to_string_lossy();
    if text.contains('\\') || text.contains('\0') || text.contains(':') {
        return false;
    }
    path.components().all(|component| match component {
        Component::Normal(value) => !value.is_empty(),
        _ => false,
    })
}

fn validate_package(root: &Path, expected_version: &str, expected_target: &str) -> Result<()> {
    let manifest_path = root.join("package.json");
    let metadata = fs::symlink_metadata(&manifest_path)
        .context("prebuilt client package is missing package.json")?;
    ensure!(
        metadata.is_file() && !metadata.file_type().is_symlink(),
        "prebuilt package metadata is not a regular file"
    );
    ensure!(
        metadata.len() <= MAX_METADATA_BYTES,
        "prebuilt package metadata is too large"
    );
    let manifest: PackageManifest = serde_json::from_slice(
        &fs::read(&manifest_path).context("could not read prebuilt package metadata")?,
    )
    .context("prebuilt package metadata is not valid JSON")?;
    ensure!(
        manifest.schema_version == 1,
        "unsupported prebuilt package metadata schema: {}",
        manifest.schema_version
    );
    ensure!(
        manifest.version == expected_version,
        "prebuilt package version {} does not match this installer ({expected_version})",
        manifest.version
    );
    ensure!(
        manifest.target == expected_target,
        "prebuilt package target {} does not match this computer ({expected_target})",
        manifest.target
    );

    let executable_suffix = if cfg!(windows) { ".exe" } else { "" };
    let mut required = vec![
        format!("bin/vpngate{executable_suffix}"),
        format!("bin/vpngate-gui{executable_suffix}"),
        "LICENSE".to_string(),
        "assets/vpngate.svg".to_string(),
        "assets/vpngate-512.png".to_string(),
    ];
    if cfg!(windows) {
        required.extend([
            "assets/vpngate.ico".to_string(),
            "assets/vpngate-256.png".to_string(),
        ]);
    }

    let mut listed = std::collections::HashSet::new();
    for entry in &manifest.files {
        validate_relative_path(&entry.path)?;
        ensure!(
            entry.sha256.len() == 64 && entry.sha256.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "prebuilt package contains an invalid SHA-256 for {}",
            entry.path
        );
        ensure!(
            listed.insert(entry.path.clone()),
            "prebuilt package lists a file more than once: {}",
            entry.path
        );
        let path = safe_join(root, &entry.path)?;
        let metadata = fs::symlink_metadata(&path).with_context(|| {
            format!("prebuilt package is missing a listed file: {}", entry.path)
        })?;
        ensure!(
            metadata.is_file() && !metadata.file_type().is_symlink(),
            "prebuilt package entry is not a regular file: {}",
            entry.path
        );
        let actual = hash_file(&path)?;
        ensure!(
            actual.eq_ignore_ascii_case(&entry.sha256),
            "prebuilt package integrity check failed for {}",
            entry.path
        );
    }
    for path in required {
        ensure!(
            listed.contains(&path),
            "prebuilt package is missing required file {path}"
        );
    }
    if expected_target.starts_with("linux-") {
        ensure!(
            listed.iter().any(|path| {
                path.starts_with("assets/icons/hicolor/") && path.ends_with(".png")
            }),
            "Linux client package contains no application icon assets"
        );
    }

    let actual_files = collect_regular_files(root)?;
    let mut expected_files = listed;
    expected_files.insert("package.json".to_string());
    ensure!(
        actual_files == expected_files,
        "prebuilt package file list does not match the package metadata"
    );
    Ok(())
}

fn collect_regular_files(root: &Path) -> Result<std::collections::HashSet<String>> {
    fn walk(
        root: &Path,
        current: &Path,
        files: &mut std::collections::HashSet<String>,
    ) -> Result<()> {
        for entry in fs::read_dir(current).with_context(|| {
            format!(
                "could not inspect client package directory {}",
                current.display()
            )
        })? {
            let entry = entry?;
            let path = entry.path();
            let metadata = fs::symlink_metadata(&path)?;
            ensure!(
                !metadata.file_type().is_symlink(),
                "client package contains a symbolic link: {}",
                path.display()
            );
            if metadata.is_dir() {
                walk(root, &path, files)?;
            } else if metadata.is_file() {
                let relative = path
                    .strip_prefix(root)
                    .context("client package file escaped its extraction root")?
                    .to_string_lossy()
                    .replace('\\', "/");
                files.insert(relative);
            } else {
                bail!("client package contains a special file: {}", path.display());
            }
        }
        Ok(())
    }

    let mut files = std::collections::HashSet::new();
    walk(root, root, &mut files)?;
    Ok(files)
}

fn validate_relative_path(value: &str) -> Result<()> {
    let path = Path::new(value);
    ensure!(
        !value.is_empty()
            && !value.contains('\\')
            && !value.contains(':')
            && !path.is_absolute()
            && path
                .components()
                .all(|component| matches!(component, Component::Normal(_))),
        "prebuilt package contains an unsafe relative path: {value}"
    );
    Ok(())
}

fn safe_join(root: &Path, relative: &str) -> Result<PathBuf> {
    validate_relative_path(relative)?;
    let joined = root.join(relative);
    ensure!(
        joined.starts_with(root),
        "prebuilt package path escaped the extraction directory: {relative}"
    );
    Ok(joined)
}

fn hash_file(path: &Path) -> Result<String> {
    let mut file =
        File::open(path).with_context(|| format!("could not open {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let count = file
            .read(&mut buffer)
            .with_context(|| format!("could not read {}", path.display()))?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::{
        client_version, release_asset_name, release_asset_url, target_for, target_name,
        validate_version,
    };

    #[test]
    fn versioned_release_assets_use_the_desktop_version_tag() {
        let version = client_version();
        assert_eq!(version, "0.6.0");
        assert_eq!(
            release_asset_url(version, "windows-x64").unwrap(),
            format!(
                "https://github.com/warmaster726/vpngate-connect/releases/download/{version}/vpngate-client-windows-x64.tar.gz"
            )
        );
        assert_eq!(
            release_asset_url(version, "windows-arm64").unwrap(),
            format!(
                "https://github.com/warmaster726/vpngate-connect/releases/download/{version}/vpngate-client-windows-arm64.tar.gz"
            )
        );
        assert_eq!(
            release_asset_name("linux-x64"),
            "vpngate-client-linux-x64.tar.gz"
        );
    }

    #[test]
    fn release_tags_cannot_escape_the_release_url() {
        assert!(validate_version("0.5.5a").is_ok());
        assert!(validate_version("../main").is_err());
        assert!(validate_version("v0.5.5").is_err());
        assert!(release_asset_url("0.5.6", "../../main").is_err());
    }

    #[test]
    fn only_published_platform_architectures_resolve_to_packages() {
        assert_eq!(target_for("windows", "x64").unwrap(), "windows-x64");
        assert_eq!(target_for("windows", "arm64").unwrap(), "windows-arm64");
        assert_eq!(target_for("linux", "x64").unwrap(), "linux-x64");
        assert!(target_for("linux", "arm64").is_err());
        assert_eq!(target_for("macos", "arm64").unwrap(), "macos-arm64");
        assert!(target_for("macos", "x64").is_err());
        assert!(target_for("freebsd", "x64").is_err());
        assert_eq!(
            release_asset_url("0.6.0", "macos-arm64").unwrap(),
            "https://github.com/warmaster726/vpngate-connect/releases/download/0.6.0/vpngate-client-macos-arm64.tar.gz"
        );
        assert!(matches!(
            target_name().unwrap(),
            "windows-x64" | "windows-arm64" | "linux-x64" | "macos-arm64"
        ));
    }
}
