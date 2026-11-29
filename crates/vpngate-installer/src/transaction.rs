use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

#[derive(Clone, Debug)]
pub struct PlannedFile {
    pub relative_path: String,
    pub source: Option<PathBuf>,
    pub contents: Option<Vec<u8>>,
    pub executable: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct FileRecord {
    path: String,
    sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct InstallManifest {
    schema_version: u32,
    product: String,
    files: Vec<FileRecord>,
    #[serde(default)]
    directories: Vec<String>,
    #[serde(default)]
    prefix_created: bool,
}

#[derive(Debug)]
struct Change {
    destination: PathBuf,
    backup: Option<PathBuf>,
    created: bool,
}

struct Journal {
    backup_root: TempDir,
    changes: Vec<Change>,
    created_directories: Vec<PathBuf>,
    committed: bool,
}

impl Journal {
    fn new() -> Result<Self> {
        Ok(Self {
            backup_root: tempfile::tempdir()
                .context("could not create install rollback storage")?,
            changes: Vec::new(),
            created_directories: Vec::new(),
            committed: false,
        })
    }

    fn backup_path(&self, index: usize) -> PathBuf {
        self.backup_root.path().join(format!("backup-{index}"))
    }

    fn record_and_remove(&mut self, path: &Path) -> Result<()> {
        let backup = if path.exists() {
            let destination = self.backup_path(self.changes.len());
            fs::copy(path, &destination)
                .with_context(|| format!("could not back up {}", path.display()))?;
            Some(destination)
        } else {
            None
        };
        self.changes.push(Change {
            destination: path.to_path_buf(),
            created: backup.is_none(),
            backup,
        });
        if path.exists() {
            fs::remove_file(path)
                .with_context(|| format!("could not replace {}", path.display()))?;
        }
        Ok(())
    }

    fn remember_directory(&mut self, path: PathBuf) {
        if !self.created_directories.contains(&path) {
            self.created_directories.push(path);
        }
    }

    fn commit(&mut self) {
        self.committed = true;
    }
}

impl Drop for Journal {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        for change in self.changes.iter().rev() {
            let _ = fs::remove_file(&change.destination);
            if let Some(backup) = &change.backup {
                let _ = fs::copy(backup, &change.destination);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if let Ok(metadata) = fs::metadata(backup) {
                        let _ = fs::set_permissions(
                            &change.destination,
                            fs::Permissions::from_mode(metadata.permissions().mode()),
                        );
                    }
                }
            } else if !change.created {
                // The destination existed but could not be backed up; do not remove it again.
            }
        }
        self.created_directories
            .sort_by_key(|path| std::cmp::Reverse(path.components().count()));
        for directory in &self.created_directories {
            let _ = fs::remove_dir(directory);
        }
    }
}

pub fn manifest_relative_path(prefix: &Path) -> &'static str {
    if cfg!(target_os = "macos") && prefix.ends_with("VPN Gate Connect.app") {
        "Contents/Resources/vpngate-installer-manifest.json"
    } else {
        "share/vpngate/installer-manifest.json"
    }
}

pub fn install_plan<F>(
    prefix: &Path,
    manifest_path: &str,
    planned: &[PlannedFile],
    force: bool,
    dry_run: bool,
    report: &F,
) -> Result<()>
where
    F: Fn(String) + ?Sized,
{
    ensure!(!planned.is_empty(), "install plan is empty");
    validate_prefix(prefix)?;
    let manifest_path_buf = safe_join(prefix, manifest_path)?;
    let previous = load_manifest(&manifest_path_buf)?;
    let previous_by_path: std::collections::HashMap<String, String> = previous
        .as_ref()
        .map(|manifest| {
            manifest
                .files
                .iter()
                .map(|entry| (entry.path.clone(), entry.sha256.clone()))
                .collect()
        })
        .unwrap_or_default();
    let desired: std::collections::HashSet<String> = planned
        .iter()
        .map(|file| file.relative_path.clone())
        .collect();

    let mut new_records = Vec::with_capacity(planned.len());
    let mut required_directories = std::collections::BTreeSet::new();
    for item in planned {
        validate_relative_path(&item.relative_path)?;
        ensure!(
            item.source.is_some() ^ item.contents.is_some(),
            "planned file must have exactly one source: {}",
            item.relative_path
        );
        let destination = safe_join(prefix, &item.relative_path)?;
        check_no_symlink_parents(prefix, &item.relative_path)?;
        if destination.exists() {
            let metadata = fs::symlink_metadata(&destination)
                .with_context(|| format!("could not inspect {}", destination.display()))?;
            ensure!(
                metadata.is_file() && !metadata.file_type().is_symlink(),
                "refusing to replace a non-regular or symbolic-link install target: {}",
                destination.display()
            );
            if let Some(expected_hash) = previous_by_path.get(&item.relative_path) {
                let existing_hash = hash_file(&destination)?;
                ensure!(
                    force || &existing_hash == expected_hash,
                    "installed file was modified by the user; refusing to overwrite {} without --force",
                    destination.display()
                );
            } else {
                bail!(
                    "refusing to overwrite an unowned file: {}",
                    destination.display()
                );
            }
        }
        let hash = planned_hash(item)?;
        new_records.push(FileRecord {
            path: item.relative_path.clone(),
            sha256: hash,
        });
        add_parent_directories(&item.relative_path, &mut required_directories)?;
    }
    add_parent_directories(manifest_path, &mut required_directories)?;
    let old_directories: std::collections::BTreeSet<String> = previous
        .as_ref()
        .map(|manifest| manifest.directories.iter().cloned().collect())
        .unwrap_or_default();
    let mut directories: std::collections::BTreeSet<String> = required_directories
        .intersection(&old_directories)
        .cloned()
        .collect();
    for directory in &required_directories {
        let path = safe_join(prefix, directory)?;
        if path.exists() {
            let metadata = fs::symlink_metadata(&path)?;
            ensure!(
                metadata.is_dir() && !metadata.file_type().is_symlink(),
                "refusing to follow an unsafe install directory: {}",
                path.display()
            );
        } else {
            directories.insert(directory.clone());
        }
    }
    let prefix_created = previous
        .as_ref()
        .is_some_and(|manifest| manifest.prefix_created)
        || !prefix.exists();

    let mut obsolete = Vec::new();
    if let Some(previous) = &previous {
        for entry in &previous.files {
            if !desired.contains(&entry.path) {
                validate_relative_path(&entry.path)?;
                let path = safe_join(prefix, &entry.path)?;
                check_no_symlink_parents(prefix, &entry.path)?;
                if path.exists() {
                    ensure!(
                        path.is_file() && !fs::symlink_metadata(&path)?.file_type().is_symlink(),
                        "refusing to remove an unsafe manifest-owned path: {}",
                        path.display()
                    );
                    let actual_hash = hash_file(&path)?;
                    ensure!(
                        force || actual_hash == entry.sha256,
                        "obsolete installed file was modified; refusing to remove {} without --force",
                        path.display()
                    );
                    obsolete.push(path);
                }
            }
        }
    }

    for item in planned {
        report(format!("[plan] Install {}", item.relative_path));
    }
    for path in &obsolete {
        report(format!(
            "[plan] Remove obsolete managed file {}",
            path.display()
        ));
    }
    report(format!(
        "[plan] Write installer manifest {}",
        manifest_path_buf.display()
    ));
    if dry_run {
        report("[dry-run] No files were written.".to_string());
        return Ok(());
    }

    let mut journal = Journal::new()?;
    ensure_directory_tree(prefix, prefix, &mut journal)?;
    for item in planned {
        let destination = safe_join(prefix, &item.relative_path)?;
        ensure_directory_tree(prefix, destination.parent().unwrap_or(prefix), &mut journal)?;
        if destination.exists() {
            journal.record_and_remove(&destination)?;
        } else {
            journal.changes.push(Change {
                destination: destination.clone(),
                backup: None,
                created: true,
            });
        }
        write_planned_file(item, &destination)?;
        report(format!("[ok] Installed {}", item.relative_path));
    }
    for path in obsolete {
        journal.record_and_remove(&path)?;
        report(format!("[ok] Removed obsolete file {}", path.display()));
    }
    let manifest = InstallManifest {
        schema_version: 1,
        product: "VPN Gate Connect".to_string(),
        files: new_records,
        directories: directories.into_iter().collect(),
        prefix_created,
    };
    let manifest_bytes =
        serde_json::to_vec_pretty(&manifest).context("could not serialize install manifest")?;
    ensure_directory_tree(
        prefix,
        manifest_path_buf.parent().unwrap_or(prefix),
        &mut journal,
    )?;
    if manifest_path_buf.exists() {
        journal.record_and_remove(&manifest_path_buf)?;
    } else {
        journal.changes.push(Change {
            destination: manifest_path_buf.clone(),
            backup: None,
            created: true,
        });
    }
    write_atomic_bytes(&manifest_path_buf, &manifest_bytes)?;
    report("[ok] Install transaction committed.".to_string());
    journal.commit();
    Ok(())
}

pub fn verify_install<F>(prefix: &Path, manifest_path: &str, report: &F) -> Result<()>
where
    F: Fn(String) + ?Sized,
{
    let manifest_path_buf = safe_join(prefix, manifest_path)?;
    let manifest = load_manifest(&manifest_path_buf)?.context(
        "installer manifest was not found; the client may not be installed by this installer",
    )?;
    for entry in &manifest.files {
        validate_relative_path(&entry.path)?;
        check_no_symlink_parents(prefix, &entry.path)?;
        let path = safe_join(prefix, &entry.path)?;
        let actual = hash_file(&path).with_context(|| {
            format!("managed file is missing or unreadable: {}", path.display())
        })?;
        ensure!(
            actual == entry.sha256,
            "managed file failed SHA-256 verification: {}",
            path.display()
        );
        report(format!("[ok] Verified {}", entry.path));
    }
    report("[ok] All manifest-owned files match their recorded SHA-256 hashes.".to_string());
    Ok(())
}

pub fn uninstall<F>(
    prefix: &Path,
    manifest_path: &str,
    force: bool,
    dry_run: bool,
    report: &F,
) -> Result<()>
where
    F: Fn(String) + ?Sized,
{
    validate_prefix(prefix)?;
    let manifest_path_buf = safe_join(prefix, manifest_path)?;
    let Some(manifest) = load_manifest(&manifest_path_buf)? else {
        report(
            "[info] No installer manifest was found; no manifest-owned files were removed."
                .to_string(),
        );
        return Ok(());
    };
    let mut removals = Vec::new();
    for entry in &manifest.files {
        validate_relative_path(&entry.path)?;
        check_no_symlink_parents(prefix, &entry.path)?;
        let path = safe_join(prefix, &entry.path)?;
        if !path.exists() {
            continue;
        }
        let metadata = fs::symlink_metadata(&path)?;
        ensure!(
            metadata.is_file() && !metadata.file_type().is_symlink(),
            "refusing to remove an unsafe manifest path: {}",
            path.display()
        );
        let actual = hash_file(&path)?;
        ensure!(
            force || actual == entry.sha256,
            "managed file was modified; refusing to remove {} without --force",
            path.display()
        );
        removals.push(path);
    }
    for path in &removals {
        report(format!("[plan] Remove {}", path.display()));
    }
    report(format!(
        "[plan] Remove installer manifest {}",
        manifest_path_buf.display()
    ));
    if dry_run {
        report("[dry-run] No files were removed.".to_string());
        return Ok(());
    }

    let mut journal = Journal::new()?;
    for path in removals {
        journal.record_and_remove(&path)?;
        report(format!("[ok] Removed {}", path.display()));
    }
    if manifest_path_buf.exists() {
        journal.record_and_remove(&manifest_path_buf)?;
    }
    let mut directories: Vec<PathBuf> = manifest
        .directories
        .iter()
        .map(|directory| safe_join(prefix, directory))
        .collect::<Result<_>>()?;
    directories.sort_by_key(|path| std::cmp::Reverse(path.components().count()));
    directories.dedup();
    for directory in directories {
        if directory == prefix || !directory.starts_with(prefix) {
            continue;
        }
        if directory.exists() {
            let metadata = fs::symlink_metadata(&directory)?;
            if metadata.is_dir() && !metadata.file_type().is_symlink() {
                let _ = fs::remove_dir(&directory);
            }
        }
    }
    if manifest.prefix_created && prefix.exists() {
        let metadata = fs::symlink_metadata(prefix)?;
        if metadata.is_dir() && !metadata.file_type().is_symlink() {
            let _ = fs::remove_dir(prefix);
        }
    }
    journal.commit();
    report("[ok] Uninstall transaction committed.".to_string());
    Ok(())
}

fn load_manifest(path: &Path) -> Result<Option<InstallManifest>> {
    if !path.exists() {
        return Ok(None);
    }
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("could not inspect manifest {}", path.display()))?;
    ensure!(
        metadata.is_file() && !metadata.file_type().is_symlink(),
        "refusing to follow an unsafe installer manifest: {}",
        path.display()
    );
    let bytes =
        fs::read(path).with_context(|| format!("could not read manifest {}", path.display()))?;
    let manifest: InstallManifest = serde_json::from_slice(&bytes)
        .with_context(|| format!("invalid installer manifest {}", path.display()))?;
    ensure!(
        manifest.schema_version == 1,
        "unsupported installer manifest schema"
    );
    ensure!(
        manifest.product == "VPN Gate Connect",
        "installer manifest belongs to a different product"
    );
    for entry in &manifest.files {
        validate_relative_path(&entry.path)?;
        ensure!(
            entry.sha256.len() == 64 && entry.sha256.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "installer manifest contains an invalid SHA-256 value"
        );
    }
    for directory in &manifest.directories {
        validate_relative_path(directory)?;
    }
    Ok(Some(manifest))
}

fn validate_prefix(prefix: &Path) -> Result<()> {
    ensure!(
        prefix.is_absolute(),
        "install prefix must be an absolute path"
    );
    ensure!(
        prefix.parent().is_some(),
        "refusing to use a filesystem root as the install prefix"
    );
    for ancestor in prefix.ancestors() {
        if let Ok(metadata) = fs::symlink_metadata(ancestor) {
            if ancestor == prefix {
                ensure!(
                    metadata.is_dir() && !metadata.file_type().is_symlink(),
                    "refusing to use a non-directory or symbolic link as install prefix: {}",
                    prefix.display()
                );
            } else {
                ensure!(
                    metadata.is_dir() && !metadata.file_type().is_symlink(),
                    "refusing to follow an unsafe install-prefix parent: {}",
                    ancestor.display()
                );
            }
        }
    }
    Ok(())
}

fn validate_relative_path(value: &str) -> Result<()> {
    ensure!(!value.is_empty(), "empty install path in plan or manifest");
    ensure!(
        !value.contains('\\') && !value.contains('\0') && !value.contains(':'),
        "unsafe install path: {value}"
    );
    let path = Path::new(value);
    ensure!(
        !path.is_absolute()
            && path
                .components()
                .all(|component| matches!(component, Component::Normal(_))),
        "unsafe relative install path: {value}"
    );
    Ok(())
}

fn safe_join(prefix: &Path, relative: &str) -> Result<PathBuf> {
    validate_relative_path(relative)?;
    Ok(prefix.join(relative))
}

fn check_no_symlink_parents(prefix: &Path, relative: &str) -> Result<()> {
    validate_relative_path(relative)?;
    let mut current = prefix.to_path_buf();
    if let Ok(metadata) = fs::symlink_metadata(&current) {
        ensure!(
            metadata.is_dir() && !metadata.file_type().is_symlink(),
            "unsafe install prefix: {}",
            current.display()
        );
    }
    let components: Vec<_> = Path::new(relative).components().collect();
    for component in components.iter().take(components.len().saturating_sub(1)) {
        let Component::Normal(part) = component else {
            bail!("unsafe manifest path: {relative}")
        };
        current.push(part);
        if let Ok(metadata) = fs::symlink_metadata(&current) {
            ensure!(
                metadata.is_dir() && !metadata.file_type().is_symlink(),
                "refusing to follow a symbolic link or non-directory parent: {}",
                current.display()
            );
        }
    }
    Ok(())
}

fn ensure_directory_tree(root: &Path, target: &Path, journal: &mut Journal) -> Result<()> {
    ensure!(
        target.starts_with(root),
        "directory escaped install prefix: {}",
        target.display()
    );
    let mut missing = Vec::new();
    let mut current = target.to_path_buf();
    loop {
        match fs::symlink_metadata(&current) {
            Ok(metadata) => {
                ensure!(
                    metadata.is_dir() && !metadata.file_type().is_symlink(),
                    "refusing to follow a symbolic link or non-directory parent: {}",
                    current.display()
                );
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                missing.push(current.clone());
                current = current
                    .parent()
                    .context("install directory has no existing ancestor")?
                    .to_path_buf();
            }
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("could not inspect {}", current.display()));
            }
        }
    }
    for directory in missing.into_iter().rev() {
        fs::create_dir(&directory)
            .with_context(|| format!("could not create {}", directory.display()))?;
        journal.remember_directory(directory);
    }
    Ok(())
}

fn add_parent_directories(
    relative: &str,
    directories: &mut std::collections::BTreeSet<String>,
) -> Result<()> {
    let mut parent = Path::new(relative).parent();
    while let Some(path) = parent {
        if path.as_os_str().is_empty() {
            break;
        }
        let value = path.to_string_lossy().replace('\\', "/");
        validate_relative_path(&value)?;
        directories.insert(value);
        parent = path.parent();
    }
    Ok(())
}

fn planned_hash(item: &PlannedFile) -> Result<String> {
    if let Some(source) = &item.source {
        hash_file(source)
    } else {
        Ok(format!(
            "{:x}",
            Sha256::digest(item.contents.as_deref().unwrap_or_default())
        ))
    }
}

fn hash_file(path: &Path) -> Result<String> {
    let mut file =
        File::open(path).with_context(|| format!("could not read {}", path.display()))?;
    let mut digest = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        digest.update(&buffer[..count]);
    }
    Ok(format!("{:x}", digest.finalize()))
}

fn write_planned_file(item: &PlannedFile, destination: &Path) -> Result<()> {
    if let Some(source) = &item.source {
        fs::copy(source, destination)
            .with_context(|| format!("could not install {}", destination.display()))?;
    } else if let Some(contents) = &item.contents {
        write_atomic_bytes(destination, contents)?;
    }
    set_executable(destination, item.executable)?;
    Ok(())
}

fn write_atomic_bytes(destination: &Path, contents: &[u8]) -> Result<()> {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let file_name = destination
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("manifest");
    let temporary = destination.with_file_name(format!(
        ".{file_name}.vpngate-tmp-{}-{nonce}",
        std::process::id()
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
        .with_context(|| format!("could not create temporary file {}", temporary.display()))?;
    if let Err(error) = file.write_all(contents) {
        let _ = fs::remove_file(&temporary);
        return Err(error).with_context(|| format!("could not write {}", temporary.display()));
    }
    file.sync_all()?;
    drop(file);
    fs::rename(&temporary, destination)
        .with_context(|| format!("could not commit {}", destination.display()))?;
    Ok(())
}

fn set_executable(path: &Path, executable: bool) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if executable { 0o755 } else { 0o644 };
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = (path, executable);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{PlannedFile, install_plan, manifest_relative_path, uninstall, verify_install};
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn install_verify_upgrade_and_uninstall_are_manifest_scoped() {
        let temp = tempdir().unwrap();
        // macOS exposes temporary directories through /var, a symlink to /private/var.
        // Resolve the test root so this exercises the real directory tree, not that alias.
        let temp_root = temp.path().canonicalize().unwrap();
        let prefix = temp_root.join("prefix");
        fs::create_dir_all(&prefix).unwrap();
        let source = temp_root.join("vpngate");
        fs::write(&source, b"client-binary-v1").unwrap();
        let manifest = manifest_relative_path(&prefix);
        let plan = vec![PlannedFile {
            relative_path: "bin/vpngate".into(),
            source: Some(source.clone()),
            contents: None,
            executable: true,
        }];
        let report = |_| {};
        install_plan(&prefix, manifest, &plan, false, false, &report).unwrap();
        verify_install(&prefix, manifest, &report).unwrap();
        let unrelated = prefix.join("bin/notes.txt");
        fs::write(&unrelated, b"keep").unwrap();
        fs::write(&source, b"client-binary-v2").unwrap();
        install_plan(&prefix, manifest, &plan, false, false, &report).unwrap();
        assert_eq!(
            fs::read(prefix.join("bin/vpngate")).unwrap(),
            b"client-binary-v2"
        );
        uninstall(&prefix, manifest, false, false, &report).unwrap();
        assert!(!prefix.join("bin/vpngate").exists());
        assert_eq!(fs::read(unrelated).unwrap(), b"keep");
    }

    #[test]
    fn modified_files_are_preserved_without_force() {
        let temp = tempdir().unwrap();
        // Match the canonicalized temp-root handling above; /var is a symlink on macOS.
        let temp_root = temp.path().canonicalize().unwrap();
        let prefix = temp_root.join("prefix");
        fs::create_dir_all(&prefix).unwrap();
        let source = temp_root.join("source");
        fs::write(&source, b"managed").unwrap();
        let plan = vec![PlannedFile {
            relative_path: "bin/vpngate".into(),
            source: Some(source),
            contents: None,
            executable: true,
        }];
        let report = |_| {};
        install_plan(
            &prefix,
            "share/vpngate/installer-manifest.json",
            &plan,
            false,
            false,
            &report,
        )
        .unwrap();
        fs::write(prefix.join("bin/vpngate"), b"user change").unwrap();
        assert!(
            uninstall(
                &prefix,
                "share/vpngate/installer-manifest.json",
                false,
                false,
                &report
            )
            .is_err()
        );
        assert_eq!(
            fs::read(prefix.join("bin/vpngate")).unwrap(),
            b"user change"
        );
    }
}
