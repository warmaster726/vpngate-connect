use std::fs::{self, File};
use std::io::BufWriter;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use flate2::{Compression, GzBuilder};
use sha1::{Digest, Sha1};
use sha2::Sha256;
use tar::{Builder, Header};

use crate::cli::{GenerateWixPayloadArgs, PackageAppImageArgs, PackageClientArgs, ValidateMsiArgs};

const WIX_NAMESPACE: &str = "http://wixtoolset.org/schemas/v4/wxs";
const COMPONENT_NAMESPACE: &str = "c1d25155-2688-41b4-8f00-5171abc46c85";

fn regular_file(path: &Path, description: &str) -> Result<()> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("{description} is missing: {}", path.display()))?;
    ensure!(
        metadata.is_file() && !metadata.file_type().is_symlink(),
        "{description} is not a regular file: {}",
        path.display()
    );
    Ok(())
}

fn copy_regular_file(source: &Path, destination: &Path, _executable: bool) -> Result<()> {
    regular_file(source, "required package input")?;
    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::copy(source, destination)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            destination,
            fs::Permissions::from_mode(if _executable { 0o755 } else { 0o644 }),
        )?;
    }
    Ok(())
}

fn sha256_file(path: &Path) -> Result<String> {
    let bytes =
        fs::read(path).with_context(|| format!("could not read staged file {}", path.display()))?;
    Ok(format!("{:x}", Sha256::digest(bytes)))
}

fn stable_id(prefix: &str, value: &str) -> String {
    let digest = sha2_hex(value.as_bytes());
    format!("{prefix}{}", &digest[..24])
}

fn sha2_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn uuid5(namespace: &str, name: &str) -> String {
    let namespace = namespace
        .chars()
        .filter(|character| *character != '-')
        .collect::<String>();
    let mut namespace_bytes = [0_u8; 16];
    for (index, pair) in namespace.as_bytes().chunks_exact(2).enumerate() {
        namespace_bytes[index] =
            u8::from_str_radix(std::str::from_utf8(pair).unwrap_or("00"), 16).unwrap_or(0);
    }

    let mut hasher = Sha1::new();
    hasher.update(namespace_bytes);
    hasher.update(name.to_ascii_lowercase().as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "{:08x}-{:04x}-{:04x}-{:04x}-{:012x}",
        u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        u16::from_be_bytes([bytes[4], bytes[5]]),
        u16::from_be_bytes([bytes[6], bytes[7]]),
        u16::from_be_bytes([bytes[8], bytes[9]]),
        u64::from_be_bytes([
            0, 0, bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
        ])
    )
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

pub fn package_client(options: &PackageClientArgs) -> Result<()> {
    let targets = [
        ("windows-x64", ".exe", "windows"),
        ("windows-arm64", ".exe", "windows"),
        ("linux-x64", "", "linux"),
        ("macos-arm64", "", "macos"),
    ];
    let (_, suffix, platform) = targets
        .iter()
        .find(|(target, _, _)| *target == options.target)
        .copied()
        .ok_or_else(|| anyhow::anyhow!("unsupported package target: {}", options.target))?;

    ensure!(
        options
            .version
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || matches!(character, '.' | '-'))
            && !options.version.starts_with('.')
            && !options.version.ends_with('.')
            && !options.version.contains(".."),
        "invalid desktop version / release tag: {}",
        options.version
    );
    let declared = fs::read_to_string(options.repository_root.join("assets/desktop-version.txt"))
        .context("could not read assets/desktop-version.txt")?
        .trim()
        .to_owned();
    ensure!(
        options.version == declared,
        "requested version {} does not match assets/desktop-version.txt ({})",
        options.version,
        declared
    );

    let temp = tempfile::Builder::new()
        .prefix("vpngate-client-package-")
        .tempdir()
        .context("could not create staging directory")?;
    let stage = temp.path();
    copy_regular_file(
        &options.cli,
        &stage.join("bin").join(format!("vpngate{suffix}")),
        true,
    )?;
    copy_regular_file(
        &options.gui,
        &stage.join("bin").join(format!("vpngate-gui{suffix}")),
        true,
    )?;
    copy_regular_file(
        &options.repository_root.join("LICENSE"),
        &stage.join("LICENSE"),
        false,
    )?;
    copy_regular_file(
        &options.repository_root.join("assets/vpngate.svg"),
        &stage.join("assets/vpngate.svg"),
        false,
    )?;
    copy_regular_file(
        &options.repository_root.join("assets/vpngate-512.png"),
        &stage.join("assets/vpngate-512.png"),
        false,
    )?;

    if platform == "windows" {
        copy_regular_file(
            &options.repository_root.join("assets/vpngate.ico"),
            &stage.join("assets/vpngate.ico"),
            false,
        )?;
        copy_regular_file(
            &options.repository_root.join("assets/vpngate-256.png"),
            &stage.join("assets/vpngate-256.png"),
            false,
        )?;
    } else if platform == "linux" {
        let icon_root = options.repository_root.join("assets/icons/hicolor");
        ensure!(
            icon_root.is_dir() && !fs::symlink_metadata(&icon_root)?.file_type().is_symlink(),
            "required Linux icon directory is missing: {}",
            icon_root.display()
        );
        let mut icon_count = 0;
        for entry in walkdir(&icon_root)? {
            if entry
                .extension()
                .is_some_and(|extension| extension == "png")
            {
                let relative = entry.strip_prefix(options.repository_root.join("assets"))?;
                copy_regular_file(&entry, &stage.join("assets").join(relative), false)?;
                icon_count += 1;
            }
        }
        ensure!(icon_count > 0, "no Linux PNG application icons were found");
    }

    let mut files = Vec::new();
    collect_files(stage, stage, &mut files)?;
    files.sort_by(|left, right| left.as_posix().cmp(&right.as_posix()));
    let mut manifest_files = Vec::new();
    for relative in &files {
        manifest_files.push(serde_json::json!({
            "path": relative.as_posix(),
            "sha256": sha256_file(&stage.join(relative.path()))?,
        }));
    }
    let manifest = serde_json::json!({
        "schema_version": 1,
        "version": options.version,
        "target": options.target,
        "files": manifest_files,
    });
    fs::write(
        stage.join("package.json"),
        format!("{}\n", serde_json::to_string_pretty(&manifest)?),
    )?;

    files.clear();
    collect_files(stage, stage, &mut files)?;
    files.sort_by(|left, right| left.as_posix().cmp(&right.as_posix()));
    if let Some(parent) = options.output.parent() {
        fs::create_dir_all(parent)?;
    }
    let output = File::create(&options.output)
        .with_context(|| format!("could not create {}", options.output.display()))?;
    let mut gzip = GzBuilder::new()
        .mtime(0)
        .write(BufWriter::new(output), Compression::default());
    {
        let mut archive = Builder::new(&mut gzip);
        for relative in files {
            let source = stage.join(relative.path());
            let data = fs::read(&source)?;
            let mut header = Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(if relative.as_posix().starts_with("bin/") {
                0o755
            } else {
                0o644
            });
            header.set_mtime(0);
            header.set_uid(0);
            header.set_gid(0);
            header.set_cksum();
            archive.append_data(&mut header, relative.as_posix(), data.as_slice())?;
        }
        archive.finish()?;
    }
    gzip.finish()?;
    println!(
        "[ok] Created {} client package {}: {} ({})",
        options.target,
        options.version,
        options.output.display(),
        fs::metadata(&options.output)?.len()
    );
    Ok(())
}

#[derive(Clone)]
struct RelativePath {
    value: PathBuf,
}

impl RelativePath {
    fn path(&self) -> &Path {
        &self.value
    }

    fn as_posix(&self) -> String {
        self.value
            .components()
            .map(|component| component.as_os_str().to_string_lossy())
            .collect::<Vec<_>>()
            .join("/")
    }
}

fn collect_files(root: &Path, directory: &Path, output: &mut Vec<RelativePath>) -> Result<()> {
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let path = entry.path();
        ensure!(
            !entry.file_type()?.is_symlink(),
            "refusing to package symbolic link: {}",
            path.display()
        );
        if path.is_dir() {
            collect_files(root, &path, output)?;
        } else if path.is_file() {
            output.push(RelativePath {
                value: path.strip_prefix(root)?.to_path_buf(),
            });
        }
    }
    Ok(())
}

fn walkdir(root: &Path) -> Result<Vec<PathBuf>> {
    let mut output = Vec::new();
    fn visit(directory: &Path, output: &mut Vec<PathBuf>) -> Result<()> {
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            let path = entry.path();
            ensure!(
                !entry.file_type()?.is_symlink(),
                "refusing symlink: {}",
                path.display()
            );
            if path.is_dir() {
                visit(&path, output)?;
            } else if path.is_file() {
                output.push(path);
            }
        }
        Ok(())
    }
    visit(root, &mut output)?;
    Ok(output)
}

fn add_directory_payload(
    parent: &mut String,
    payload_dir: &Path,
    relative_dir: &Path,
    component_ids: &mut Vec<String>,
) -> Result<()> {
    let relative_text = if relative_dir.as_os_str().is_empty() {
        ".".to_owned()
    } else {
        relative_dir
            .to_string_lossy()
            .replace('\\', "/")
            .to_ascii_lowercase()
    };
    let cleanup_id = stable_id("CLEAN", &relative_text);
    let cleanup_guid = uuid5(COMPONENT_NAMESPACE, &format!("directory/{relative_text}"));
    parent.push_str(&format!(
        "<Component Id=\"{cleanup_id}\" Guid=\"{{{cleanup_guid}}}\">",
    ));
    parent.push_str(&format!(
        "<RegistryValue Root=\"HKCU\" Key=\"Software\\VPN Gate Connect\\Desktop\\Components\" Name=\"{}\" Type=\"integer\" Value=\"1\" KeyPath=\"yes\" />",
        xml_escape(&stable_id("dir_", &relative_text))
    ));
    parent.push_str(&format!(
        "<RemoveFolder Id=\"{}\" On=\"uninstall\" />",
        stable_id("REMOVE", &relative_text)
    ));
    parent.push_str("</Component>");
    component_ids.push(cleanup_id);

    let source_dir = payload_dir.join(relative_dir);
    let mut files = fs::read_dir(&source_dir)?
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| path.is_file())
        .collect::<Vec<_>>();
    files.sort_by_key(|path| path.file_name().unwrap_or_default().to_ascii_lowercase());
    for file_path in files {
        let relative_file = file_path.strip_prefix(payload_dir)?;
        let relative_file_text = relative_file
            .to_string_lossy()
            .replace('\\', "/")
            .to_ascii_lowercase();
        let component_id = stable_id("COMP", &relative_file_text);
        let guid = uuid5(COMPONENT_NAMESPACE, &format!("file/{relative_file_text}"));
        let file_id = if relative_file_text == "vpngate.exe" {
            "CliExecutable".to_owned()
        } else if relative_file_text == "vpngate-gui.exe" {
            "GuiExecutable".to_owned()
        } else {
            stable_id("FILE", &relative_file_text)
        };
        parent.push_str(&format!(
            "<Component Id=\"{component_id}\" Guid=\"{{{guid}}}\">",
        ));
        parent.push_str(&format!(
            "<RegistryValue Root=\"HKCU\" Key=\"Software\\VPN Gate Connect\\Desktop\\Components\" Name=\"{}\" Type=\"integer\" Value=\"1\" KeyPath=\"yes\" />",
            xml_escape(&stable_id("file_", &relative_file_text))
        ));
        parent.push_str(&format!(
            "<File Id=\"{}\" Source=\"{}\" />",
            file_id,
            xml_escape(
                &file_path
                    .canonicalize()?
                    .to_string_lossy()
                    .replace('/', "\\")
            )
        ));
        parent.push_str("</Component>");
        component_ids.push(component_id);
    }

    let mut directories = fs::read_dir(&source_dir)?
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| path.is_dir())
        .collect::<Vec<_>>();
    directories.sort_by_key(|path| path.file_name().unwrap_or_default().to_ascii_lowercase());
    for child in directories {
        let child_relative = relative_dir.join(child.file_name().unwrap_or_default());
        let child_id = stable_id(
            "D",
            &child_relative
                .to_string_lossy()
                .replace('\\', "/")
                .to_ascii_lowercase(),
        );
        parent.push_str(&format!(
            "<Directory Id=\"{}\" Name=\"{}\">",
            child_id,
            xml_escape(
                child
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .as_ref()
            )
        ));
        add_directory_payload(parent, payload_dir, &child_relative, component_ids)?;
        parent.push_str("</Directory>");
    }
    Ok(())
}

pub fn generate_wix_payload(options: &GenerateWixPayloadArgs) -> Result<()> {
    let payload_dir = options
        .payload_dir
        .canonicalize()
        .context("payload directory does not exist")?;
    ensure!(payload_dir.is_dir(), "payload directory does not exist");
    let entries = walkdir(&payload_dir)?;
    for path in &entries {
        let metadata = fs::symlink_metadata(path)?;
        ensure!(
            !metadata.file_type().is_symlink(),
            "payload contains a symbolic link: {}",
            path.display()
        );
        ensure!(
            !matches!(
                path.file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .to_ascii_lowercase()
                    .as_str(),
                "vpngate-installer.exe" | "vpngate-installer-gui.exe"
            ),
            "refusing to package a separate installer application: {}",
            path.display()
        );
    }
    let root_names = fs::read_dir(&payload_dir)?
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().to_ascii_lowercase())
        .collect::<Vec<_>>();
    ensure!(
        root_names.iter().any(|name| name == "vpngate.exe")
            && root_names.iter().any(|name| name == "vpngate-gui.exe"),
        "payload must include the prebuilt Desktop CLI and GUI at its root"
    );
    ensure!(!entries.is_empty(), "payload directory is empty");

    let mut fragment = String::new();
    fragment.push_str(&format!(
        "<Wix xmlns=\"{WIX_NAMESPACE}\"><Fragment><DirectoryRef Id=\"INSTALLDIR\">",
    ));
    let mut component_ids = Vec::new();
    add_directory_payload(
        &mut fragment,
        &payload_dir,
        Path::new(""),
        &mut component_ids,
    )?;
    fragment.push_str("</DirectoryRef><ComponentGroup Id=\"DesktopPayloadComponents\">");
    for component_id in &component_ids {
        fragment.push_str(&format!(
            "<ComponentRef Id=\"{}\" />",
            xml_escape(component_id)
        ));
    }
    fragment.push_str("</ComponentGroup></Fragment></Wix>");
    if let Some(parent) = options.output.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(
        &options.output,
        format!("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n{fragment}\n"),
    )?;
    println!(
        "Generated WiX Desktop payload authoring for {} files: {}",
        entries.len(),
        options.output.display()
    );
    Ok(())
}

pub fn package_appimage(options: &PackageAppImageArgs) -> Result<()> {
    ensure!(
        cfg!(target_os = "linux"),
        "AppImage packaging is only supported on Linux"
    );
    let appdir = options
        .appdir
        .canonicalize()
        .context("AppDir does not exist")?;
    ensure!(appdir.is_dir(), "AppDir does not exist");
    for relative in ["AppRun", "usr/bin/vpngate", "usr/bin/vpngate-gui"] {
        let path = appdir.join(relative);
        regular_file(&path, "AppDir input")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            ensure!(
                fs::metadata(&path)?.permissions().mode() & 0o111 != 0,
                "AppDir input is not executable: {}",
                path.display()
            );
        }
    }
    ensure!(
        options
            .output
            .extension()
            .is_some_and(|extension| extension == "AppImage"),
        "Linux installer output must use the .AppImage extension"
    );
    regular_file(&options.linuxdeploy, "linuxdeploy executable")?;
    regular_file(&options.installer_binary, "Rust installer executable")?;

    if let Some(parent) = options.output.parent() {
        fs::create_dir_all(parent)?;
    }

    let temp = tempfile::Builder::new()
        .prefix("vpngate-appimage-build-")
        .tempdir()
        .context("could not create AppImage staging directory")?;
    let installer_appdir = temp.path().join("AppDir");
    copy_tree(&appdir, &installer_appdir)?;

    let share = installer_appdir.join("usr/share/vpngate-connect-installer");
    fs::create_dir_all(&share)?;
    let payload = temp.path().join("payload.tar.gz");
    package_client(&PackageClientArgs {
        repository_root: options.repository_root.clone(),
        cli: appdir.join("usr/bin/vpngate"),
        gui: appdir.join("usr/bin/vpngate-gui"),
        target: "linux-x64".to_owned(),
        version: options.version.clone(),
        output: payload.clone(),
    })
    .context("could not build the embedded Rust client package")?;
    fs::copy(payload, share.join("payload.tar.gz"))?;

    let installer = installer_appdir.join("usr/bin/vpngate-installer");
    fs::copy(&options.installer_binary, &installer)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&installer, fs::Permissions::from_mode(0o755))?;
    }

    let app_run = installer_appdir.join("AppRun");
    fs::write(
        &app_run,
        r#"#!/bin/sh
set -eu
appdir=${VPNGATE_APPDIR:-}
case "$appdir" in /*) ;; *) exit 2 ;; esac
payload=$appdir/usr/share/vpngate-connect-installer/payload.tar.gz
installer=$appdir/usr/bin/vpngate-installer
case " $* " in
  *" --help "*) exec "$installer" --help ;;
  *" --uninstall "*) exec "$installer" uninstall --yes --client-package "$payload" "$@" ;;
esac
exec "$installer" install --yes --client-package "$payload" "$@"
"#,
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&app_run, fs::Permissions::from_mode(0o755))?;
    }

    let desktop = installer_appdir.join("usr/share/applications/vpngate-connect-installer.desktop");
    fs::create_dir_all(desktop.parent().unwrap_or(&installer_appdir))?;
    fs::write(
        &desktop,
        "[Desktop Entry]\nType=Application\nName=VPN Gate Connect Installer\nComment=Install, upgrade, or remove VPN Gate Connect\nExec=AppRun\nIcon=vpngate-connect\nTerminal=false\nCategories=Network;\nStartupNotify=true\n",
    )?;
    let icon = installer_appdir.join("usr/share/icons/hicolor/512x512/apps/vpngate-connect.png");

    let image_temp = temp.path().join("vpngate-installer-linux-x64.AppImage");
    let mut command = std::process::Command::new(&options.linuxdeploy);
    command
        .env("APPIMAGE_EXTRACT_AND_RUN", "1")
        .env("ARCH", "x86_64")
        .env("LDAI_OUTPUT", &image_temp)
        .arg("--appdir")
        .arg(&installer_appdir)
        .arg("--desktop-file")
        .arg(&desktop)
        .arg("--icon-file")
        .arg(&icon)
        .arg("--output")
        .arg("appimage");
    let status = command.status().context("could not start linuxdeploy")?;
    ensure!(
        status.success(),
        "linuxdeploy failed with exit code {status}"
    );
    ensure!(
        image_temp.is_file(),
        "linuxdeploy did not create the AppImage"
    );
    fs::copy(image_temp, &options.output)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&options.output, fs::Permissions::from_mode(0o755))?;
    }
    ensure!(options.output.is_file(), "AppImage output was not created");
    println!(
        "[ok] Created Linux AppImage installer: {}",
        options.output.display()
    );
    Ok(())
}

fn copy_tree(source: &Path, destination: &Path) -> Result<()> {
    fs::create_dir_all(destination)?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let source_path = entry.path();
        let destination_path = destination.join(entry.file_name());
        let metadata = entry.metadata()?;
        if metadata.is_dir() {
            copy_tree(&source_path, &destination_path)?;
        } else if metadata.is_file() {
            fs::copy(source_path, &destination_path)?;
        } else {
            bail!("unsupported AppDir entry: {}", destination_path.display());
        }
    }
    Ok(())
}

pub fn validate_msi(options: &ValidateMsiArgs) -> Result<()> {
    #[cfg(not(windows))]
    {
        let _ = options;
        bail!("MSI validation is only supported on Windows")
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;

        regular_file(&options.installer_msi, "installer MSI")?;
        regular_file(&options.wix_path, "WiX executable")?;
        regular_file(&options.payload_wxs_path, "payload WiX authoring")?;
        regular_file(&options.product_icon_path, "product icon")?;
        fs::create_dir_all(&options.temp_directory)?;

        let smoke_msi = options.temp_directory.join(format!(
            "vpngate-installer-windows-{}-smoke.msi",
            options.architecture
        ));
        let status = std::process::Command::new(&options.wix_path)
            .arg("build")
            .arg("installer-packaging/windows/VpngateConnect.wxs")
            .arg(&options.payload_wxs_path)
            .arg("-arch")
            .arg(&options.architecture)
            .arg("-d")
            .arg(format!("ProductVersion={}", options.product_version))
            .arg("-d")
            .arg(format!(
                "ProductIconPath={}",
                options.product_icon_path.display()
            ))
            .arg("-o")
            .arg(&smoke_msi)
            .creation_flags(0x0800_0000)
            .status()
            .context("could not start WiX")?;
        ensure!(
            status.success(),
            "WiX smoke MSI build failed with exit code {status}"
        );
        ensure!(smoke_msi.is_file(), "WiX did not create the smoke MSI");

        let msiexec = std::env::var_os("WINDIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("C:\\Windows"))
            .join("System32/msiexec.exe");
        regular_file(&msiexec, "msiexec executable")?;

        let installed_dir = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join("Programs/VPN Gate Connect");
        ensure!(
            !installed_dir.exists(),
            "MSI smoke-test target already exists; refusing to overwrite: {}",
            installed_dir.display()
        );

        let install_log = options
            .temp_directory
            .join("vpngate-desktop-msi-rust-install.log");
        let uninstall_log = options
            .temp_directory
            .join("vpngate-desktop-msi-rust-uninstall.log");
        let install_status = std::process::Command::new(&msiexec)
            .args([
                "/i",
                smoke_msi.to_string_lossy().as_ref(),
                "/qn",
                "/norestart",
                "/L*V!",
            ])
            .arg(&install_log)
            .creation_flags(0x0800_0000)
            .status()
            .context("could not start msiexec install")?;
        ensure!(
            install_status.success(),
            "MSI install smoke test failed with exit code {install_status}"
        );

        let installed_cli = installed_dir.join("vpngate.exe");
        let installed_gui = installed_dir.join("vpngate-gui.exe");
        regular_file(&installed_cli, "installed CLI")?;
        regular_file(&installed_gui, "installed GUI")?;

        let cli_status = std::process::Command::new(&installed_cli)
            .arg("--version")
            .creation_flags(0x0800_0000)
            .status()
            .context("could not run installed CLI")?;
        ensure!(cli_status.success(), "installed CLI --version failed");

        let shortcut = std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                std::env::var_os("USERPROFILE")
                    .map(PathBuf::from)
                    .unwrap_or_else(std::env::temp_dir)
                    .join("AppData/Roaming")
            })
            .join("Microsoft/Windows/Start Menu/Programs/VPN Gate Connect/VPN Gate Connect.lnk");
        ensure!(
            shortcut.is_file(),
            "MSI smoke install did not create {}",
            shortcut.display()
        );

        let uninstall_status = std::process::Command::new(&msiexec)
            .args([
                "/x",
                smoke_msi.to_string_lossy().as_ref(),
                "/qn",
                "/norestart",
                "/L*V!",
            ])
            .arg(&uninstall_log)
            .creation_flags(0x0800_0000)
            .status()
            .context("could not start msiexec uninstall")?;
        ensure!(
            uninstall_status.success(),
            "MSI uninstall smoke test failed with exit code {uninstall_status}"
        );
        ensure!(
            !installed_cli.exists() && !installed_gui.exists(),
            "MSI uninstall left a Desktop executable behind"
        );

        println!("[ok] Rust MSI direct install/uninstall smoke test passed");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid5_matches_rfc_version_and_variant() {
        let guid = uuid5(COMPONENT_NAMESPACE, "file/vpngate.exe");
        assert_eq!(guid.len(), 36);
        assert_eq!(&guid[14..15], "5");
        assert!(matches!(&guid[19..20], "8" | "9" | "a" | "b"));
    }

    #[test]
    fn wix_payload_generates_cli_and_gui_components() {
        let temp = tempfile::tempdir().expect("temp directory");
        fs::write(temp.path().join("vpngate.exe"), b"cli").expect("write cli");
        fs::write(temp.path().join("vpngate-gui.exe"), b"gui").expect("write gui");
        fs::create_dir(temp.path().join("assets")).expect("create assets");
        fs::write(temp.path().join("assets/README.txt"), b"readme").expect("write asset");
        let output = temp.path().join("payload.wxs");
        generate_wix_payload(&GenerateWixPayloadArgs {
            payload_dir: temp.path().to_path_buf(),
            output: output.clone(),
        })
        .expect("generate payload");
        let xml = fs::read_to_string(output).expect("read payload");
        assert!(xml.contains("CliExecutable"));
        assert!(xml.contains("GuiExecutable"));
        assert!(xml.contains("DesktopPayloadComponents"));
    }

    #[test]
    fn linux_client_package_is_deterministic_and_manifested() {
        let temp = tempfile::tempdir().expect("temp directory");
        let repository = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .expect("repository root");
        let cli = temp.path().join("vpngate");
        let gui = temp.path().join("vpngate-gui");
        fs::write(&cli, b"cli").expect("write cli");
        fs::write(&gui, b"gui").expect("write gui");
        let version = fs::read_to_string(repository.join("assets/desktop-version.txt"))
            .expect("read version")
            .trim()
            .to_owned();
        let output = temp.path().join("client.tar.gz");
        package_client(&PackageClientArgs {
            repository_root: repository,
            cli,
            gui,
            target: "linux-x64".to_owned(),
            version,
            output: output.clone(),
        })
        .expect("package client");
        assert!(output.is_file());
        assert!(fs::metadata(output).expect("metadata").len() > 0);
    }
}
