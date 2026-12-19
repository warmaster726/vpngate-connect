use std::env;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use flate2::read::GzDecoder;
use tar::{Archive, EntryType};
use tempfile::{Builder as TempBuilder, NamedTempFile};

const PAYLOAD_RELATIVE_PATH: &str = "usr/share/vpngate-connect-installer/payload.tar.gz";
const INSTALL_MARKER_NAME: &str = ".vpngate-connect-install";
const INSTALL_MARKER: &str = "VPN Gate Connect Desktop installation marker v1";
const DESKTOP_MARKER: &str = "# VPNGATE_CONNECT_MANAGED_DESKTOP=1";
const ICON_RELATIVE_PATH: &str = "usr/share/icons/hicolor/512x512/apps/vpngate-connect.png";

const USAGE: &str = "\
VPN Gate Connect Desktop installer

Usage:
  vpngate-installer-linux-x64.AppImage [--install-dir PATH] [--yes]
  vpngate-installer-linux-x64.AppImage --uninstall [--install-dir PATH]
  vpngate-installer-linux-x64.AppImage --help

Double-clicking this installer in a graphical desktop opens an install/upgrade/
uninstall dialog. In a terminal, a normal run installs the prebuilt GUI and CLI
for the current desktop user and creates an application shortcut that launches
the GUI. The installation is per-user; do not run this command with sudo. No
network access or client-archive download is required.

Graphical mode uses Zenity, YAD, or KDE's KDialog (with qdbus for progress).

Default application directory: $HOME/.local/opt/vpngate-connect
Default application menu:      $HOME/.local/share/applications
";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Install,
    Uninstall,
    Help,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GuiBackend {
    Zenity,
    Yad,
    Kdialog,
}

#[derive(Debug)]
struct ParsedArgs {
    mode: Mode,
    install_dir_override: Option<PathBuf>,
}

pub fn should_dispatch(args: &[OsString]) -> bool {
    if args.get(1).is_some_and(|arg| arg == "appimage-installer") {
        return true;
    }
    let invoked_as_app_run = args
        .first()
        .and_then(|arg| Path::new(arg).file_name())
        .is_some_and(|name| name == "AppRun")
        || env::current_exe()
            .ok()
            .and_then(|exe| exe.file_name().map(|name| name == "AppRun"))
            .unwrap_or(false);
    invoked_as_app_run && resolve_appdir(args.first()).is_some()
}

pub fn run(args: &[OsString]) -> ExitCode {
    let cli_args = if args.get(1).is_some_and(|arg| arg == "appimage-installer") {
        &args[2..]
    } else {
        &args[1..]
    };
    let gui_mode = cli_args.is_empty()
        && !stdin_is_tty()
        && (env_non_empty("DISPLAY") || env_non_empty("WAYLAND_DISPLAY"));
    let backend = detect_gui_backend();

    let result = run_inner(args.first(), cli_args, gui_mode, backend);
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let message = format!("{error:#}");
            let _ = writeln!(io::stderr().lock(), "[error] {message}");
            if gui_mode {
                gui_error(backend, "VPN Gate Connect Installer", &message);
            }
            ExitCode::from(1)
        }
    }
}

fn run_inner(
    argv0: Option<&OsString>,
    cli_args: &[OsString],
    gui_mode: bool,
    backend: Option<GuiBackend>,
) -> Result<()> {
    let parsed = parse_args(cli_args)?;
    if parsed.mode == Mode::Help {
        let mut stdout = io::stdout().lock();
        stdout.write_all(USAGE.as_bytes())?;
        return Ok(());
    }

    let appdir = resolve_appdir(argv0)
        .context("AppImage runtime did not provide its application directory.")?;
    let payload_path = appdir.join(PAYLOAD_RELATIVE_PATH);
    ensure!(
        payload_path.is_file(),
        "The embedded Desktop payload is missing."
    );

    let home = validate_home(env::var_os("HOME"))?;
    ensure!(
        !is_root(),
        "Run the .AppImage file as the desktop user without sudo; it installs into that user's home directory."
    );

    let install_dir = resolve_install_dir(&home, parsed.install_dir_override)?;
    let desktop_dir = resolve_desktop_dir(&home);
    let desktop_file = desktop_dir.join("vpngate-connect.desktop");

    if gui_mode {
        let backend = backend.context(
            "Click-to-install needs a desktop dialog tool: Zenity, YAD, or KDE KDialog. Install one from your distribution or run this installer in a terminal.",
        )?;
        return run_gui_flow(
            backend,
            &payload_path,
            &install_dir,
            &desktop_dir,
            &desktop_file,
        );
    }

    match parsed.mode {
        Mode::Install => {
            install_from_payload(&payload_path, &install_dir, &desktop_dir, &desktop_file)
        }
        Mode::Uninstall => uninstall_appdir(&install_dir, &desktop_dir, &desktop_file),
        Mode::Help => Ok(()),
    }
}

fn resolve_appdir(argv0: Option<&OsString>) -> Option<PathBuf> {
    for var in ["VPNGATE_APPDIR", "APPDIR"] {
        if let Some(value) = env::var_os(var) {
            let path = PathBuf::from(value);
            if path.is_absolute() && path.join(PAYLOAD_RELATIVE_PATH).is_file() {
                return path.canonicalize().ok().or(Some(path));
            }
        }
    }
    if let Some(parent) = env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf))
        && parent.join(PAYLOAD_RELATIVE_PATH).is_file()
    {
        return parent.canonicalize().ok().or(Some(parent));
    }
    if let Some(arg) = argv0
        && let Some(parent) = Path::new(arg).parent()
        && !parent.as_os_str().is_empty()
        && parent.join(PAYLOAD_RELATIVE_PATH).is_file()
    {
        return parent
            .canonicalize()
            .ok()
            .or_else(|| Some(parent.to_path_buf()));
    }
    None
}

fn parse_args(args: &[OsString]) -> Result<ParsedArgs> {
    let mut mode = Mode::Install;
    let mut install_dir_override = None;
    let mut index = 0;
    while index < args.len() {
        let arg = args[index].to_string_lossy();
        match arg.as_ref() {
            "install" => mode = Mode::Install,
            "uninstall" | "--uninstall" => mode = Mode::Uninstall,
            "--install-dir" => {
                index += 1;
                let value = args.get(index).context("--install-dir requires a path.")?;
                let text = value.to_string_lossy();
                ensure!(
                    !text.is_empty() && !text.starts_with('-'),
                    "--install-dir requires an absolute path."
                );
                install_dir_override = Some(PathBuf::from(value));
            }
            "--yes" => {}
            "--help" | "-h" => {
                return Ok(ParsedArgs {
                    mode: Mode::Help,
                    install_dir_override,
                });
            }
            other => bail!("Unknown option: {other} (use --help for usage)."),
        }
        index += 1;
    }
    Ok(ParsedArgs {
        mode,
        install_dir_override,
    })
}

fn validate_home(raw_home: Option<OsString>) -> Result<PathBuf> {
    let raw = raw_home.context("HOME must be an absolute path for a per-user install.")?;
    let text = raw.to_string_lossy();
    ensure!(
        text.starts_with('/'),
        "HOME must be an absolute path for a per-user install."
    );
    ensure!(!text.contains('\n'), "HOME must not contain a newline.");
    Ok(PathBuf::from(raw))
}

fn resolve_install_dir(home: &Path, override_path: Option<PathBuf>) -> Result<PathBuf> {
    let candidate = override_path.unwrap_or_else(|| home.join(".local/opt/vpngate-connect"));
    let raw_text = candidate.to_string_lossy();
    ensure!(
        raw_text.starts_with('/'),
        "Install directory must be an absolute path: {raw_text}"
    );
    ensure!(
        !raw_text.contains('\n'),
        "Install directory must not contain a newline."
    );
    let mut trimmed = raw_text.as_ref();
    while trimmed.len() > 1 && trimmed.ends_with('/') {
        trimmed = &trimmed[..trimmed.len() - 1];
    }
    let normalized = PathBuf::from(trimmed);
    ensure!(
        normalized != Path::new("/") && normalized != home,
        "Refusing to use the filesystem root or home directory as the install directory."
    );
    let padded = format!("/{trimmed}/");
    ensure!(
        !padded.contains("/../") && !padded.contains("/./"),
        "Install directory must not contain '.' or '..' path components."
    );
    Ok(normalized)
}

fn resolve_desktop_dir(home: &Path) -> PathBuf {
    let data_home = env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .unwrap_or_else(|| home.join(".local/share"));
    data_home.join("applications")
}

fn has_install_marker(install_dir: &Path) -> bool {
    let marker = install_dir.join(INSTALL_MARKER_NAME);
    let Ok(metadata) = fs::symlink_metadata(&marker) else {
        return false;
    };
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return false;
    }
    fs::read_to_string(marker)
        .is_ok_and(|content| content.trim_end_matches(['\r', '\n']) == INSTALL_MARKER)
}

fn is_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink())
}

fn desktop_file_is_managed(desktop_file: &Path) -> bool {
    fs::read_to_string(desktop_file)
        .is_ok_and(|content| content.lines().any(|line| line == DESKTOP_MARKER))
}

fn install_from_payload(
    payload_path: &Path,
    install_dir: &Path,
    desktop_dir: &Path,
    desktop_file: &Path,
) -> Result<()> {
    ensure!(
        !is_symlink(install_dir),
        "Refusing to install through a symbolic link: {}",
        install_dir.display()
    );
    if let Ok(metadata) = fs::symlink_metadata(install_dir) {
        ensure!(
            metadata.is_dir(),
            "Install path exists and is not a directory: {}",
            install_dir.display()
        );
        ensure!(
            has_install_marker(install_dir),
            "Refusing to overwrite a directory not owned by this installer: {}",
            install_dir.display()
        );
    }
    if let Ok(metadata) = fs::symlink_metadata(desktop_file) {
        ensure!(
            !metadata.file_type().is_symlink(),
            "Refusing to overwrite a symbolic-link application shortcut: {}",
            desktop_file.display()
        );
        ensure!(
            desktop_file_is_managed(desktop_file),
            "Refusing to overwrite an application shortcut not owned by this installer: {}",
            desktop_file.display()
        );
    }

    let install_parent = install_dir
        .parent()
        .context("Install directory has no parent directory.")?;
    fs::create_dir_all(install_parent)?;
    fs::create_dir_all(desktop_dir)?;

    let stage = TempBuilder::new()
        .prefix(".vpngate-connect-stage.")
        .tempdir_in(install_parent)
        .with_context(|| {
            format!(
                "Could not create a staging directory beside {}.",
                install_dir.display()
            )
        })?;
    unpack_payload(payload_path, stage.path())?;
    verify_unpacked_appdir(stage.path())?;

    let marker_path = stage.path().join(INSTALL_MARKER_NAME);
    fs::write(&marker_path, format!("{INSTALL_MARKER}\n"))?;
    fs::set_permissions(&marker_path, fs::Permissions::from_mode(0o644))?;
    fs::set_permissions(stage.path(), fs::Permissions::from_mode(0o755))?;

    let stage_path = stage.keep();
    if fs::symlink_metadata(install_dir).is_ok() {
        let backup = install_parent.join(format!(
            "{}.backup.{}",
            install_dir
                .file_name()
                .unwrap_or_default()
                .to_string_lossy(),
            std::process::id()
        ));
        if fs::symlink_metadata(&backup).is_ok() {
            let _ = fs::remove_dir_all(&stage_path);
            bail!("Upgrade backup path already exists: {}", backup.display());
        }
        if let Err(error) = fs::rename(install_dir, &backup) {
            let _ = fs::remove_dir_all(&stage_path);
            return Err(error).context("Could not move existing installation aside for upgrade.");
        }
        if let Err(error) = fs::rename(&stage_path, install_dir) {
            let _ = fs::rename(&backup, install_dir);
            let _ = fs::remove_dir_all(&stage_path);
            return Err(error)
                .context("Could not replace the existing VPN Gate Connect installation.");
        }
        let _ = fs::remove_dir_all(&backup);
    } else if let Err(error) = fs::rename(&stage_path, install_dir) {
        let _ = fs::remove_dir_all(&stage_path);
        return Err(error).with_context(|| {
            format!(
                "Could not move the Desktop app into {}.",
                install_dir.display()
            )
        });
    }

    write_desktop_entry(install_dir, desktop_dir, desktop_file)?;
    refresh_desktop_database(desktop_dir);

    println!(
        "[ok] VPN Gate Connect Desktop is installed at {}.",
        install_dir.display()
    );
    println!("[ok] The VPN Gate Connect application shortcut launches the GUI.");
    Ok(())
}

fn uninstall_appdir(install_dir: &Path, desktop_dir: &Path, desktop_file: &Path) -> Result<()> {
    let Ok(metadata) = fs::symlink_metadata(install_dir) else {
        bail!(
            "VPN Gate Connect is not installed at {}.",
            install_dir.display()
        );
    };
    ensure!(
        !metadata.file_type().is_symlink() && metadata.is_dir(),
        "VPN Gate Connect is not installed at {}.",
        install_dir.display()
    );
    ensure!(
        has_install_marker(install_dir),
        "Refusing to remove an unrecognized directory: {}",
        install_dir.display()
    );
    fs::remove_dir_all(install_dir)?;

    if let Ok(desktop_meta) = fs::symlink_metadata(desktop_file) {
        if desktop_meta.file_type().is_symlink() {
            let _ = writeln!(
                io::stderr().lock(),
                "[warn] Left a symbolic-link application shortcut untouched: {}",
                desktop_file.display()
            );
        } else if desktop_meta.is_file() && desktop_file_is_managed(desktop_file) {
            let _ = fs::remove_file(desktop_file);
        } else {
            let _ = writeln!(
                io::stderr().lock(),
                "[warn] Left an application shortcut not owned by this installer untouched: {}",
                desktop_file.display()
            );
        }
    }
    refresh_desktop_database(desktop_dir);
    println!(
        "[ok] VPN Gate Connect Desktop has been removed from {}.",
        install_dir.display()
    );
    Ok(())
}

fn unpack_payload(payload_path: &Path, destination: &Path) -> Result<()> {
    let file = File::open(payload_path)
        .with_context(|| format!("Could not open embedded payload {}", payload_path.display()))?;
    let mut archive = Archive::new(GzDecoder::new(file));
    for entry_result in archive
        .entries()
        .context("Could not unpack the embedded Desktop payload.")?
    {
        let mut entry = entry_result.context("Could not read a payload archive entry.")?;
        let entry_type = entry.header().entry_type();
        if matches!(entry_type, EntryType::XGlobalHeader | EntryType::XHeader) {
            io::copy(&mut entry, &mut io::sink())?;
            continue;
        }
        let raw_path = entry
            .path()
            .context("Payload archive contains an invalid path.")?
            .into_owned();
        let Some(relative) = normalize_relative_archive_path(&raw_path)? else {
            continue;
        };
        let target_path = destination.join(&relative);
        match entry_type {
            EntryType::Directory => {
                fs::create_dir_all(&target_path)?;
            }
            EntryType::Symlink => {
                let link_target = entry
                    .link_name()?
                    .context("Payload symlink entry is missing its target.")?
                    .into_owned();
                validate_symlink_target(&relative, &link_target)?;
                if let Some(parent) = target_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                if fs::symlink_metadata(&target_path).is_ok() {
                    let _ = fs::remove_file(&target_path);
                }
                std::os::unix::fs::symlink(&link_target, &target_path)?;
            }
            EntryType::Regular => {
                let mode = entry.header().mode()?;
                if let Some(parent) = target_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                let mut output = File::create(&target_path)?;
                io::copy(&mut entry, &mut output)?;
                drop(output);
                let normalized_mode = if mode & 0o111 != 0 { 0o755 } else { 0o644 };
                fs::set_permissions(&target_path, fs::Permissions::from_mode(normalized_mode))?;
            }
            other => bail!("Unsupported entry type in embedded payload: {other:?}"),
        }
    }
    Ok(())
}

fn normalize_relative_archive_path(raw: &Path) -> Result<Option<PathBuf>> {
    let mut clean = PathBuf::new();
    for component in raw.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => clean.push(part),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                bail!("Embedded AppDir contains an unsafe path: {}", raw.display());
            }
        }
    }
    if clean.as_os_str().is_empty() {
        Ok(None)
    } else {
        Ok(Some(clean))
    }
}

fn validate_symlink_target(entry_rel: &Path, target: &Path) -> Result<()> {
    ensure!(
        !target.is_absolute(),
        "Embedded AppDir symlink uses an absolute target: {}",
        target.display()
    );
    let mut depth = entry_rel
        .parent()
        .map_or(0_isize, |parent| parent.components().count() as isize);
    for component in target.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(_) => depth += 1,
            Component::ParentDir => {
                depth -= 1;
                ensure!(
                    depth >= 0,
                    "Embedded AppDir symlink escapes AppDir root: {} -> {}",
                    entry_rel.display(),
                    target.display()
                );
            }
            Component::RootDir | Component::Prefix(_) => {
                bail!(
                    "Embedded AppDir symlink uses an unsafe target: {}",
                    target.display()
                );
            }
        }
    }
    Ok(())
}

fn verify_unpacked_appdir(root: &Path) -> Result<()> {
    crate::release::validate_appdir_apprun(root)
        .context("The embedded Desktop payload has an invalid AppRun")?;
    for relative in ["usr/bin/vpngate", "usr/bin/vpngate-gui"] {
        let path = root.join(relative);
        let metadata = fs::symlink_metadata(&path)
            .with_context(|| format!("The embedded Desktop payload is incomplete: {relative}"))?;
        ensure!(
            metadata.is_file()
                && !metadata.file_type().is_symlink()
                && metadata.permissions().mode() & 0o111 != 0,
            "The embedded Desktop payload is incomplete: {relative}"
        );
    }
    let icon = root.join(ICON_RELATIVE_PATH);
    let icon_meta = fs::symlink_metadata(&icon)
        .with_context(|| format!("The embedded Desktop icon is missing: {ICON_RELATIVE_PATH}"))?;
    ensure!(
        icon_meta.is_file() && !icon_meta.file_type().is_symlink(),
        "The embedded Desktop icon is missing: {ICON_RELATIVE_PATH}"
    );
    if let Some(found) = crate::release::find_installer_binary(root)? {
        bail!(
            "The embedded payload unexpectedly contains a separate installer application: {}",
            found.display()
        );
    }
    Ok(())
}

fn escape_exec_path(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('%', "%%")
}

fn escape_entry_value(value: &str) -> String {
    value.replace('\\', "\\\\")
}

fn write_desktop_entry(install_dir: &Path, desktop_dir: &Path, desktop_file: &Path) -> Result<()> {
    let exec_path = escape_exec_path(&install_dir.join("AppRun").to_string_lossy());
    let icon_path = escape_entry_value(&install_dir.join(ICON_RELATIVE_PATH).to_string_lossy());
    let content = format!(
        "{DESKTOP_MARKER}\n\
[Desktop Entry]\n\
Type=Application\n\
Name=VPN Gate Connect\n\
Comment=Connect with VPN Gate relays\n\
Exec=\"{exec_path}\"\n\
Icon={icon_path}\n\
Terminal=false\n\
Categories=Network;Utility;\n\
StartupNotify=true\n"
    );
    let mut temp = NamedTempFile::new_in(desktop_dir)
        .context("Could not create the VPN Gate Connect application shortcut.")?;
    temp.write_all(content.as_bytes())?;
    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o644))?;
    temp.persist(desktop_file)
        .map_err(|error| error.error)
        .context("Could not write the VPN Gate Connect application shortcut.")?;
    Ok(())
}

fn refresh_desktop_database(desktop_dir: &Path) {
    if let Some(program) = find_on_path("update-desktop-database") {
        let _ = Command::new(program)
            .arg(desktop_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn run_gui_flow(
    backend: GuiBackend,
    payload_path: &Path,
    install_dir: &Path,
    desktop_dir: &Path,
    desktop_file: &Path,
) -> Result<()> {
    let action = if !is_symlink(install_dir) && has_install_marker(install_dir) {
        let upgrade_prompt = format!(
            "VPN Gate Connect is already installed at:\n{}\n\nUpgrade or repair it?",
            install_dir.display()
        );
        if gui_confirm(
            backend,
            "VPN Gate Connect",
            &upgrade_prompt,
            "Upgrade",
            "More options",
        ) {
            Mode::Install
        } else if gui_confirm(
            backend,
            "Uninstall VPN Gate Connect",
            "Remove the managed application directory and application-menu shortcut?",
            "Uninstall",
            "Keep installed",
        ) {
            Mode::Uninstall
        } else {
            return Ok(());
        }
    } else {
        if fs::symlink_metadata(install_dir).is_ok() {
            bail!(
                "Refusing to overwrite an unrecognized install directory: {}",
                install_dir.display()
            );
        }
        let install_prompt = format!(
            "Install the GUI and CLI for this user?\n\nInstall location:\n{}",
            install_dir.display()
        );
        if gui_confirm(
            backend,
            "Install VPN Gate Connect",
            &install_prompt,
            "Install",
            "Cancel",
        ) {
            Mode::Install
        } else {
            return Ok(());
        }
    };

    let (title, message) = match action {
        Mode::Install => (
            "Installing VPN Gate Connect",
            "Installing or updating the app for this user...",
        ),
        Mode::Uninstall => (
            "Removing VPN Gate Connect",
            "Removing the app and its managed shortcut...",
        ),
        Mode::Help => return Ok(()),
    };

    let done = Arc::new(AtomicBool::new(false));
    let worker_done = Arc::clone(&done);
    let payload_owned = payload_path.to_path_buf();
    let install_owned = install_dir.to_path_buf();
    let desktop_dir_owned = desktop_dir.to_path_buf();
    let desktop_file_owned = desktop_file.to_path_buf();
    let (sender, receiver) = mpsc::channel();
    let worker = thread::spawn(move || {
        let outcome = match action {
            Mode::Install => install_from_payload(
                &payload_owned,
                &install_owned,
                &desktop_dir_owned,
                &desktop_file_owned,
            ),
            Mode::Uninstall => {
                uninstall_appdir(&install_owned, &desktop_dir_owned, &desktop_file_owned)
            }
            Mode::Help => Ok(()),
        };
        worker_done.store(true, Ordering::Release);
        let _ = sender.send(outcome);
    });

    match backend {
        GuiBackend::Zenity | GuiBackend::Yad => gui_progress_pipe(backend, title, message, &done),
        GuiBackend::Kdialog => gui_progress_kdialog(title, message, &done),
    }
    let _ = worker.join();
    let outcome = receiver
        .recv()
        .unwrap_or_else(|_| Err(anyhow::anyhow!("No diagnostic output was produced.")));
    match outcome {
        Ok(()) => {
            if action == Mode::Install {
                let complete = format!(
                    "Installation complete.\n\nApp directory:\n{}\n\nThe application-menu shortcut is ready.",
                    install_dir.display()
                );
                gui_info(backend, "VPN Gate Connect", &complete);
                if gui_confirm(
                    backend,
                    "VPN Gate Connect",
                    "Launch VPN Gate Connect now?",
                    "Launch",
                    "Not now",
                ) {
                    let _ = Command::new(install_dir.join("AppRun"))
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .spawn();
                }
            } else {
                gui_info(
                    backend,
                    "VPN Gate Connect",
                    "VPN Gate Connect and its managed application shortcut have been removed.",
                );
            }
            Ok(())
        }
        Err(error) => {
            let detail =
                format!("The operation did not finish successfully. Details:\n\n{error:#}");
            gui_error(Some(backend), "VPN Gate Connect Installer", &detail);
            bail!("{error:#}");
        }
    }
}

fn detect_gui_backend() -> Option<GuiBackend> {
    if find_on_path("zenity").is_some() {
        Some(GuiBackend::Zenity)
    } else if find_on_path("yad").is_some() {
        Some(GuiBackend::Yad)
    } else if find_on_path("kdialog").is_some() {
        Some(GuiBackend::Kdialog)
    } else {
        None
    }
}

fn find_on_path(program: &str) -> Option<PathBuf> {
    let path_env = env::var_os("PATH")?;
    for dir in env::split_paths(&path_env) {
        let candidate = dir.join(program);
        if let Ok(metadata) = fs::metadata(&candidate)
            && metadata.is_file()
            && metadata.permissions().mode() & 0o111 != 0
        {
            return Some(candidate);
        }
    }
    None
}

fn gui_confirm(
    backend: GuiBackend,
    title: &str,
    message: &str,
    yes_label: &str,
    no_label: &str,
) -> bool {
    let status = match backend {
        GuiBackend::Zenity => Command::new("zenity")
            .args([
                "--question",
                "--no-markup",
                &format!("--title={title}"),
                &format!("--text={message}"),
                &format!("--ok-label={yes_label}"),
                &format!("--cancel-label={no_label}"),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status(),
        GuiBackend::Yad => Command::new("yad")
            .args([
                "--question",
                "--no-markup",
                &format!("--title={title}"),
                &format!("--text={message}"),
                &format!("--button={yes_label}:0"),
                &format!("--button={no_label}:1"),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status(),
        GuiBackend::Kdialog => Command::new("kdialog")
            .args([
                "--title",
                title,
                "--yesno",
                message,
                "--yes-label",
                yes_label,
                "--no-label",
                no_label,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status(),
    };
    status.is_ok_and(|exit| exit.success())
}

fn gui_info(backend: GuiBackend, title: &str, message: &str) {
    let status = match backend {
        GuiBackend::Zenity => Command::new("zenity")
            .args([
                "--info",
                "--no-markup",
                &format!("--title={title}"),
                &format!("--text={message}"),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status(),
        GuiBackend::Yad => Command::new("yad")
            .args([
                "--info",
                "--no-markup",
                &format!("--title={title}"),
                &format!("--text={message}"),
                "--button=OK:0",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status(),
        GuiBackend::Kdialog => Command::new("kdialog")
            .args(["--title", title, "--msgbox", message])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status(),
    };
    let _ = status;
}

fn gui_error(backend: Option<GuiBackend>, title: &str, message: &str) {
    match backend {
        Some(GuiBackend::Zenity) => {
            let _ = Command::new("zenity")
                .args([
                    "--error",
                    "--no-markup",
                    &format!("--title={title}"),
                    &format!("--text={message}"),
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        Some(GuiBackend::Yad) => {
            let _ = Command::new("yad")
                .args([
                    "--error",
                    "--no-markup",
                    &format!("--title={title}"),
                    &format!("--text={message}"),
                    "--button=OK:0",
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        Some(GuiBackend::Kdialog) => {
            let _ = Command::new("kdialog")
                .args(["--title", title, "--error", message])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        None => {
            if find_on_path("xmessage").is_some() {
                let _ = Command::new("xmessage")
                    .args(["-center", "-title", title, message])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            } else if find_on_path("notify-send").is_some() {
                let _ = Command::new("notify-send")
                    .args(["-u", "critical", title, message])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }
    }
}

fn gui_progress_pipe(backend: GuiBackend, title: &str, message: &str, done: &AtomicBool) {
    let mut command = match backend {
        GuiBackend::Zenity => {
            let mut cmd = Command::new("zenity");
            cmd.args([
                "--progress",
                "--no-cancel",
                "--auto-close",
                &format!("--title={title}"),
                &format!("--text={message}"),
                "--percentage=0",
            ]);
            cmd
        }
        GuiBackend::Yad => {
            let mut cmd = Command::new("yad");
            cmd.args([
                "--progress",
                "--no-buttons",
                "--auto-close",
                &format!("--title={title}"),
                &format!("--text={message}"),
                "--percentage=0",
            ]);
            cmd
        }
        GuiBackend::Kdialog => return,
    };
    let Ok(mut child) = command
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return;
    };
    if let Some(mut stdin) = child.stdin.take() {
        let mut percentage = 0_u32;
        while !done.load(Ordering::Acquire) {
            if writeln!(stdin, "#{message}\n{percentage}").is_err() {
                break;
            }
            if percentage < 90 {
                percentage += 5;
            }
            thread::sleep(Duration::from_millis(300));
        }
        let _ = writeln!(stdin, "#Finishing up...\n100");
        drop(stdin);
    }
    let _ = child.wait();
}

fn gui_progress_kdialog(title: &str, message: &str, done: &AtomicBool) {
    let qdbus = ["qdbus", "qdbus6", "qdbus-qt5"]
        .into_iter()
        .find_map(find_on_path);
    let Some(qdbus) = qdbus else {
        let notice = format!(
            "{message}\n\nThe operation is running. Close this message; a completion dialog will appear when it finishes."
        );
        gui_info(GuiBackend::Kdialog, title, &notice);
        return;
    };
    let Ok(output) = Command::new("kdialog")
        .args(["--title", title, "--progressbar", message, "100"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    else {
        return;
    };
    if !output.status.success() {
        return;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut parts = stdout.split_whitespace();
    let (Some(service), Some(object)) = (parts.next(), parts.next()) else {
        return;
    };
    let mut progress = 0_u32;
    while !done.load(Ordering::Acquire) {
        if progress < 90 {
            progress += 5;
        }
        let value = progress.to_string();
        let ok = Command::new(&qdbus)
            .args([service, object, "Set", "", "value", &value])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|exit| exit.success());
        if !ok {
            break;
        }
        thread::sleep(Duration::from_millis(300));
    }
    let _ = Command::new(&qdbus)
        .args([service, object, "Set", "", "value", "100"])
        .status();
    let _ = Command::new(&qdbus)
        .args([service, object, "close"])
        .status();
}

fn stdin_is_tty() -> bool {
    unsafe { libc::isatty(0) != 0 }
}

fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

fn env_non_empty(name: &str) -> bool {
    env::var_os(name).is_some_and(|value| !value.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_sample_payload(dir: &Path) -> PathBuf {
        let appdir = dir.join("appdir");
        fs::create_dir_all(appdir.join("usr/bin")).expect("create bin");
        fs::create_dir_all(appdir.join("usr/lib")).expect("create lib");
        fs::create_dir_all(appdir.join("usr/share/icons/hicolor/512x512/apps"))
            .expect("create icon dir");
        for rel in ["usr/bin/vpngate", "usr/bin/vpngate-gui"] {
            let path = appdir.join(rel);
            fs::write(&path, b"#!/bin/sh\nexit 0\n").expect("write bin");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("chmod");
        }
        std::os::unix::fs::symlink("usr/bin/vpngate-gui", appdir.join("AppRun"))
            .expect("symlink AppRun");
        fs::write(appdir.join("usr/lib/libsample.so.1"), b"so").expect("write lib");
        std::os::unix::fs::symlink("libsample.so.1", appdir.join("usr/lib/libsample.so"))
            .expect("symlink lib");
        fs::write(appdir.join(ICON_RELATIVE_PATH), b"png").expect("write icon");

        let payload = dir.join("payload.tar.gz");
        crate::release::archive_appdir(&appdir, &payload).expect("archive appdir");
        payload
    }

    #[test]
    fn parse_args_supports_install_dir_uninstall_and_help() {
        let help = parse_args(&[OsString::from("--help")]).expect("help");
        assert_eq!(help.mode, Mode::Help);

        let install = parse_args(&[
            OsString::from("--install-dir"),
            OsString::from("/tmp/vpngate"),
            OsString::from("--yes"),
        ])
        .expect("install");
        assert_eq!(install.mode, Mode::Install);
        assert_eq!(
            install.install_dir_override,
            Some(PathBuf::from("/tmp/vpngate"))
        );

        let uninstall = parse_args(&[
            OsString::from("--uninstall"),
            OsString::from("--install-dir"),
            OsString::from("/tmp/vpngate"),
        ])
        .expect("uninstall");
        assert_eq!(uninstall.mode, Mode::Uninstall);
        assert!(parse_args(&[OsString::from("--bogus")]).is_err());
    }

    #[test]
    fn resolve_install_dir_rejects_unsafe_paths() {
        let home = Path::new("/home/tester");
        assert!(resolve_install_dir(home, Some(PathBuf::from("/"))).is_err());
        assert!(resolve_install_dir(home, Some(home.to_path_buf())).is_err());
        assert!(resolve_install_dir(home, Some(PathBuf::from("relative"))).is_err());
        assert!(resolve_install_dir(home, Some(PathBuf::from("/tmp/../x"))).is_err());
        assert!(resolve_install_dir(home, Some(PathBuf::from("/tmp/./x"))).is_err());
        let ok = resolve_install_dir(home, Some(PathBuf::from("/tmp/app///"))).expect("valid");
        assert_eq!(ok, PathBuf::from("/tmp/app"));
    }

    #[test]
    fn symlink_escape_is_rejected() {
        assert!(validate_symlink_target(Path::new("usr/lib/a.so"), Path::new("a.so.1")).is_ok());
        assert!(validate_symlink_target(Path::new("usr/lib/a.so"), Path::new("/etc/x")).is_err());
        assert!(
            validate_symlink_target(Path::new("usr/lib/a.so"), Path::new("../../../etc/x"))
                .is_err()
        );
    }

    #[test]
    fn install_upgrade_symlink_refusal_and_uninstall_roundtrip() {
        let temp = tempfile::tempdir().expect("tempdir");
        let payload = create_sample_payload(temp.path());
        let home = temp.path().join("home");
        let install_dir = home.join(".local/opt/vpngate-connect");
        let desktop_dir = home.join(".local/share/applications");
        let desktop_file = desktop_dir.join("vpngate-connect.desktop");

        install_from_payload(&payload, &install_dir, &desktop_dir, &desktop_file).expect("install");
        assert!(install_dir.join("AppRun").is_file());
        assert!(is_symlink(&install_dir.join("AppRun")));
        assert!(
            Command::new(install_dir.join("AppRun"))
                .status()
                .expect("launch AppRun")
                .success()
        );
        assert!(install_dir.join("usr/bin/vpngate").is_file());
        assert!(install_dir.join("usr/bin/vpngate-gui").is_file());
        assert!(is_symlink(&install_dir.join("usr/lib/libsample.so")));
        let desktop = fs::read_to_string(&desktop_file).expect("desktop");
        assert!(desktop.contains(&format!("Exec=\"{}/AppRun\"", install_dir.display())));
        assert!(desktop.contains(&format!(
            "Icon={}/{ICON_RELATIVE_PATH}",
            install_dir.display()
        )));

        install_from_payload(&payload, &install_dir, &desktop_dir, &desktop_file).expect("upgrade");

        let bad_link = temp.path().join("bad-link");
        std::os::unix::fs::symlink(&install_dir, &bad_link).expect("create symlink");
        assert!(install_from_payload(&payload, &bad_link, &desktop_dir, &desktop_file).is_err());

        uninstall_appdir(&install_dir, &desktop_dir, &desktop_file).expect("uninstall");
        assert!(!install_dir.exists());
        assert!(!desktop_file.exists());
    }
}
