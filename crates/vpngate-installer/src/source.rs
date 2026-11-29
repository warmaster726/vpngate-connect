use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use flate2::read::GzDecoder;
use reqwest::blocking::Client;
use tar::Archive;

const MAX_SOURCE_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;

pub fn resolve_checkout<F>(
    local_source: Option<&Path>,
    repo: &str,
    branch: &str,
    working_dir: &Path,
    report: &F,
) -> Result<PathBuf>
where
    F: Fn(String) + ?Sized,
{
    if let Some(path) = local_source {
        let canonical = path
            .canonicalize()
            .with_context(|| format!("could not resolve source checkout {}", path.display()))?;
        validate_checkout(&canonical)?;
        report(format!(
            "[ok] Using source checkout: {}",
            canonical.display()
        ));
        return Ok(canonical);
    }

    validate_repo_ref(repo, branch)?;
    let archive_path = working_dir.join("vpngate-source.tar.gz");
    let source_dir = working_dir.join("source");
    fs::create_dir_all(&source_dir).context("could not create temporary source directory")?;
    let url = format!("https://codeload.github.com/{repo}/tar.gz/refs/heads/{branch}");
    report(format!("[*] Downloading source archive: {url}"));
    download_archive(&url, &archive_path, report)?;
    report(format!(
        "[*] Extracting source archive into {}",
        source_dir.display()
    ));
    extract_source_archive(&archive_path, &source_dir)?;
    let checkout = find_checkout_root(&source_dir)?;
    validate_checkout(&checkout)?;
    report(format!(
        "[ok] Source checkout validated: {}",
        checkout.display()
    ));
    Ok(checkout)
}

fn validate_repo_ref(repo: &str, branch: &str) -> Result<()> {
    let mut parts = repo.split('/');
    let owner = parts.next().unwrap_or_default();
    let name = parts.next().unwrap_or_default();
    ensure!(
        !owner.is_empty()
            && !name.is_empty()
            && owner != "."
            && owner != ".."
            && name != "."
            && name != ".."
            && parts.next().is_none()
            && owner
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')),
        "invalid repository name; expected owner/repository"
    );
    ensure!(
        !branch.is_empty()
            && !branch.starts_with('/')
            && !branch.ends_with('/')
            && !branch.contains("..")
            && branch
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/')),
        "invalid branch name"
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
        .context("could not initialize the HTTPS source downloader")?;
    let mut response = client
        .get(url)
        .send()
        .with_context(|| format!("could not download source archive from {url}"))?
        .error_for_status()
        .with_context(|| format!("source server returned an error for {url}"))?;
    if let Some(length) = response.content_length() {
        ensure!(
            length <= MAX_SOURCE_ARCHIVE_BYTES,
            "source archive exceeds the {} MiB safety limit",
            MAX_SOURCE_ARCHIVE_BYTES / 1024 / 1024
        );
    }

    let mut output = File::create(destination)
        .with_context(|| format!("could not create {}", destination.display()))?;
    let mut buffer = [0_u8; 64 * 1024];
    let mut total = 0_u64;
    loop {
        let count = response
            .read(&mut buffer)
            .context("source download was interrupted")?;
        if count == 0 {
            break;
        }
        total = total.saturating_add(count as u64);
        ensure!(
            total <= MAX_SOURCE_ARCHIVE_BYTES,
            "source archive exceeds the {} MiB safety limit",
            MAX_SOURCE_ARCHIVE_BYTES / 1024 / 1024
        );
        output
            .write_all(&buffer[..count])
            .context("could not write source archive")?;
    }
    ensure!(total > 0, "downloaded source archive was empty");
    report(format!("[ok] Downloaded {total} bytes over HTTPS."));
    Ok(())
}

fn extract_source_archive(archive_path: &Path, destination: &Path) -> Result<()> {
    let file = File::open(archive_path)
        .with_context(|| format!("could not open {}", archive_path.display()))?;
    let decoder = GzDecoder::new(file);
    let mut archive = Archive::new(decoder);
    for entry_result in archive
        .entries()
        .context("downloaded source is not a valid tar.gz archive")?
    {
        let mut entry = entry_result.context("could not read an archive entry")?;
        let kind = entry.header().entry_type();
        if kind.is_pax_global_extensions() {
            // GitHub codeload archives include a PAX global metadata record named
            // `pax_global_header`. It is not a filesystem entry; consume and ignore it.
            std::io::copy(&mut entry, &mut std::io::sink())
                .context("could not read PAX global metadata")?;
            continue;
        }
        let path = entry
            .path()
            .context("archive contains an invalid path")?
            .into_owned();
        ensure!(
            safe_archive_path(&path),
            "archive contains an unsafe path: {}",
            path.display()
        );
        ensure!(
            kind.is_file() || kind.is_dir(),
            "archive contains a link or special file, which is not allowed: {}",
            path.display()
        );
        let extracted = entry
            .unpack_in(destination)
            .with_context(|| format!("could not extract {}", path.display()))?;
        ensure!(
            extracted,
            "archive entry escaped the extraction directory: {}",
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

fn find_checkout_root(extraction_root: &Path) -> Result<PathBuf> {
    if is_checkout_root(extraction_root) {
        return Ok(extraction_root.to_path_buf());
    }
    for entry in fs::read_dir(extraction_root).context("could not inspect extracted source")? {
        let entry = entry?;
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            continue;
        }
        if is_checkout_root(&path) {
            return Ok(path);
        }
    }
    bail!("downloaded archive did not contain a source checkout with the required Rust manifests")
}

pub fn validate_checkout(root: &Path) -> Result<()> {
    let root = root
        .canonicalize()
        .with_context(|| format!("could not resolve checkout {}", root.display()))?;
    for relative in [
        "Cargo.toml",
        "Cargo.lock",
        "crates/vpngate-gui/Cargo.toml",
        "assets/vpngate.svg",
        "assets/vpngate.ico",
        "assets/vpngate-256.png",
        "assets/vpngate-512.png",
        "LICENSE",
    ] {
        let path = root.join(relative);
        let metadata = fs::symlink_metadata(&path)
            .with_context(|| format!("required source file is missing: {}", path.display()))?;
        ensure!(
            metadata.is_file() && !metadata.file_type().is_symlink(),
            "required source file is not a regular file: {}",
            path.display()
        );
    }
    Ok(())
}

fn is_checkout_root(root: &Path) -> bool {
    [
        "Cargo.toml",
        "Cargo.lock",
        "crates/vpngate-gui/Cargo.toml",
        "assets/vpngate.svg",
        "LICENSE",
    ]
    .iter()
    .all(|relative| {
        fs::symlink_metadata(root.join(relative))
            .map(|meta| meta.is_file() && !meta.file_type().is_symlink())
            .unwrap_or(false)
    })
}

#[cfg(test)]
mod tests {
    use super::{extract_source_archive, safe_archive_path, validate_repo_ref};
    use flate2::{Compression, write::GzEncoder};
    use std::fs;
    use std::path::Path;
    use tar::{Builder, EntryType, Header};
    use tempfile::tempdir;

    #[test]
    fn archive_paths_reject_traversal_and_absolute_names() {
        assert!(safe_archive_path(Path::new("repo/Cargo.toml")));
        assert!(!safe_archive_path(Path::new("../outside")));
        assert!(!safe_archive_path(Path::new("/absolute/path")));
        assert!(!safe_archive_path(Path::new("C:/outside")));
        assert!(!safe_archive_path(Path::new("repo\\outside")));
    }

    #[test]
    fn extraction_skips_pax_global_metadata_headers() {
        let temp = tempdir().unwrap();
        let archive_path = temp.path().join("source.tar.gz");
        let metadata = b"18 comment=GitHub\n";
        let contents = b"safe source file";

        let writer = GzEncoder::new(Vec::new(), Compression::default());
        let mut archive = Builder::new(writer);
        let mut global_header = Header::new_ustar();
        global_header.set_path("pax_global_header").unwrap();
        global_header.set_size(metadata.len() as u64);
        global_header.set_entry_type(EntryType::XGlobalHeader);
        global_header.set_cksum();
        archive.append(&global_header, &metadata[..]).unwrap();

        let mut source_header = Header::new_ustar();
        source_header.set_path("repo/README.md").unwrap();
        source_header.set_size(contents.len() as u64);
        source_header.set_entry_type(EntryType::Regular);
        source_header.set_cksum();
        archive.append(&source_header, &contents[..]).unwrap();
        archive.finish().unwrap();
        let writer = archive.into_inner().unwrap();
        fs::write(&archive_path, writer.finish().unwrap()).unwrap();

        let destination = temp.path().join("extracted");
        fs::create_dir_all(&destination).unwrap();
        extract_source_archive(&archive_path, &destination).unwrap();

        assert_eq!(
            fs::read(destination.join("repo/README.md")).unwrap(),
            contents
        );
        assert!(!destination.join("pax_global_header").exists());
    }

    #[test]
    fn repository_and_branch_are_restricted() {
        assert!(validate_repo_ref("owner/repo", "main").is_ok());
        assert!(validate_repo_ref("owner/repo", "feature/cpp-installer").is_ok());
        assert!(validate_repo_ref("../repo", "main").is_err());
        assert!(validate_repo_ref("owner/repo", "../main").is_err());
    }
}
