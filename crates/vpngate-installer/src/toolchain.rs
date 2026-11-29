#[cfg(windows)]
use std::collections::HashSet;
use std::env;
#[cfg(windows)]
use std::ffi::OsStr;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use reqwest::blocking::Client;
#[cfg(windows)]
use serde_json::Value;
use sha2::{Digest, Sha256};
use tempfile::TempDir;

#[cfg(windows)]
const WINLIBS_RELEASE_API: &str =
    "https://api.github.com/repos/brechtsanders/winlibs_mingw/releases/latest";

pub struct BuildToolchain {
    cargo: PathBuf,
    target: String,
    environment: Vec<(OsString, OsString)>,
    _temporary: Option<TempDir>,
}

impl BuildToolchain {
    pub fn cargo_command(&self) -> Command {
        let mut command = Command::new(&self.cargo);
        command.envs(self.environment.iter().cloned());
        command
    }

    pub fn target(&self) -> &str {
        &self.target
    }
}

pub fn prepare<F>(
    working_dir: &Path,
    keep_toolchain: bool,
    remove_toolchain: bool,
    report: &F,
) -> Result<BuildToolchain>
where
    F: Fn(String) + ?Sized,
{
    let keep_toolchain = keep_toolchain && !remove_toolchain;
    if let Some(cargo) = find_program(if cfg!(windows) { "cargo.exe" } else { "cargo" }) {
        if let Some(rustc) = find_rustc_near(&cargo)
            .or_else(|| find_program(if cfg!(windows) { "rustc.exe" } else { "rustc" }))
        {
            if let Ok(target) = rust_host(&rustc) {
                if native_linker_available(&target) {
                    report(format!(
                        "[ok] Using existing Rust toolchain at {} (target {target}).",
                        cargo.display()
                    ));
                    return Ok(BuildToolchain {
                        cargo,
                        target,
                        environment: Vec::new(),
                        _temporary: None,
                    });
                }
                report(format!(
                    "[warn] Existing Rust toolchain {target} has no usable native linker; preparing an isolated toolchain."
                ));
            }
        }
    }

    let mut temporary = None;
    let root = if keep_toolchain {
        let home = user_home().context("could not determine the user's home directory")?;
        let cargo_home = home.join(".cargo");
        let rustup_home = home.join(".rustup");
        fs::create_dir_all(&cargo_home)?;
        fs::create_dir_all(&rustup_home)?;
        report(
            "[*] Installing a persistent Rust toolchain because --keep-toolchain was requested."
                .to_string(),
        );
        None
    } else {
        let dir = TempDir::new_in(working_dir)
            .context("could not create temporary compiler workspace")?;
        let path = dir.path().to_path_buf();
        temporary = Some(dir);
        report("[*] Preparing an isolated temporary compiler; it will be removed after the client build.".to_string());
        Some(path)
    };

    let (cargo_home, rustup_home, tool_root) = if keep_toolchain {
        let home = user_home().context("could not determine the user's home directory")?;
        (
            home.join(".cargo"),
            home.join(".rustup"),
            working_dir.to_path_buf(),
        )
    } else {
        let root = root.context("temporary compiler directory was not created")?;
        (root.join("cargo"), root.join("rustup"), root)
    };
    fs::create_dir_all(&cargo_home)?;
    fs::create_dir_all(&rustup_home)?;

    let (target, mingw_bin) = choose_bootstrap_target(&tool_root, report)?;
    let rustup_init = download_rustup_init(&tool_root, &target, report)?;
    let mut environment = vec![
        (
            OsString::from("CARGO_HOME"),
            cargo_home.clone().into_os_string(),
        ),
        (
            OsString::from("RUSTUP_HOME"),
            rustup_home.clone().into_os_string(),
        ),
    ];
    if let Some(mingw_bin) = mingw_bin {
        let old_path = env::var_os("PATH").unwrap_or_default();
        let mut paths = vec![mingw_bin.clone(), cargo_home.join("bin")];
        paths.extend(env::split_paths(&old_path));
        let joined = env::join_paths(paths).context("could not build compiler PATH")?;
        environment.push((OsString::from("PATH"), joined));
        environment.push((
            OsString::from("CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER"),
            mingw_bin.join("gcc.exe").into_os_string(),
        ));
        environment.push((
            OsString::from("CC_x86_64_pc_windows_gnu"),
            mingw_bin.join("gcc.exe").into_os_string(),
        ));
        environment.push((
            OsString::from("RUSTFLAGS"),
            OsString::from("-C target-feature=+crt-static"),
        ));
    } else {
        let old_path = env::var_os("PATH").unwrap_or_default();
        let mut paths = vec![cargo_home.join("bin")];
        paths.extend(env::split_paths(&old_path));
        let joined = env::join_paths(paths).context("could not build compiler PATH")?;
        environment.push((OsString::from("PATH"), joined));
    }

    report(format!(
        "[*] Installing stable Rust into {}",
        cargo_home.display()
    ));
    let mut command = Command::new(&rustup_init);
    command
        .args([
            "-y",
            "--profile",
            "minimal",
            "--default-toolchain",
            "stable",
            "--default-host",
        ])
        .arg(&target)
        .arg("--no-modify-path")
        .envs(environment.iter().cloned());
    run_checked(command, "rustup bootstrap", report)?;

    let cargo = cargo_home
        .join("bin")
        .join(if cfg!(windows) { "cargo.exe" } else { "cargo" });
    ensure!(
        cargo.is_file(),
        "rustup completed but Cargo was not found at {}",
        cargo.display()
    );
    let rustc = cargo_home
        .join("bin")
        .join(if cfg!(windows) { "rustc.exe" } else { "rustc" });
    ensure!(
        rustc.is_file(),
        "rustup completed but rustc was not found at {}",
        rustc.display()
    );
    let installed_host = rust_host_with_env(&rustc, &environment)?;
    ensure!(
        installed_host == target,
        "temporary Rust toolchain host mismatch: expected {target}, got {installed_host}"
    );
    report(format!("[ok] Temporary compiler ready for {target}."));
    Ok(BuildToolchain {
        cargo,
        target,
        environment,
        _temporary: temporary,
    })
}

#[allow(unused_variables, unreachable_code)]
fn choose_bootstrap_target<F>(tool_root: &Path, report: &F) -> Result<(String, Option<PathBuf>)>
where
    F: Fn(String) + ?Sized,
{
    #[cfg(target_os = "windows")]
    {
        let arch = env::consts::ARCH;
        if arch == "aarch64" {
            ensure!(
                find_program("cl.exe").is_some(),
                "Windows ARM64 source builds require the native MSVC C++ linker. Install Visual Studio Build Tools, then retry."
            );
            return Ok(("aarch64-pc-windows-msvc".to_string(), None));
        }
        if find_program("cl.exe").is_some() {
            return Ok(("x86_64-pc-windows-msvc".to_string(), None));
        }
        if let Some(gcc) =
            find_program("gcc.exe").or_else(|| find_program("x86_64-w64-mingw32-gcc.exe"))
        {
            let bin = gcc
                .parent()
                .context("MinGW gcc has no parent directory")?
                .to_path_buf();
            report(format!(
                "[ok] Using existing MinGW toolchain at {}.",
                bin.display()
            ));
            return Ok(("x86_64-pc-windows-gnu".to_string(), Some(bin)));
        }
        let bin = install_temporary_mingw(tool_root, report)?;
        return Ok(("x86_64-pc-windows-gnu".to_string(), Some(bin)));
    }
    #[cfg(target_os = "macos")]
    {
        ensure!(
            find_program("clang").is_some() || find_program("cc").is_some(),
            "building the macOS client requires Apple's Command Line Tools (clang and the macOS SDK); install them and retry"
        );
        let target = if env::consts::ARCH == "aarch64" {
            "aarch64-apple-darwin"
        } else {
            "x86_64-apple-darwin"
        };
        return Ok((target.to_string(), None));
    }
    #[cfg(target_os = "linux")]
    {
        ensure!(
            find_program("cc").is_some()
                || find_program("gcc").is_some()
                || find_program("clang").is_some(),
            "building the Linux client requires a native C linker (cc, gcc, or clang); install build-essential and retry"
        );
        let target = if env::consts::ARCH == "aarch64" {
            "aarch64-unknown-linux-gnu"
        } else {
            "x86_64-unknown-linux-gnu"
        };
        return Ok((target.to_string(), None));
    }
    bail!("this operating system is not supported by the installer")
}

fn native_linker_available(target: &str) -> bool {
    if target.ends_with("-windows-msvc") {
        return find_program("cl.exe").is_some() || env::var_os("VCINSTALLDIR").is_some();
    }
    if target.ends_with("-windows-gnu") {
        return find_program("gcc.exe").is_some()
            || find_program("x86_64-w64-mingw32-gcc.exe").is_some();
    }
    find_program("cc").is_some() || find_program("gcc").is_some() || find_program("clang").is_some()
}

fn rust_host(rustc: &Path) -> Result<String> {
    rust_host_with_env(rustc, &[])
}

fn rust_host_with_env(rustc: &Path, environment: &[(OsString, OsString)]) -> Result<String> {
    let mut command = Command::new(rustc);
    command.arg("-vV").envs(environment.iter().cloned());
    let output = command
        .output()
        .context("could not query the Rust compiler target")?;
    ensure!(output.status.success(), "rustc -vV failed");
    let text = String::from_utf8_lossy(&output.stdout);
    text.lines()
        .find_map(|line| line.strip_prefix("host: ").map(str::to_string))
        .context("rustc did not report its host target")
}

fn find_rustc_near(cargo: &Path) -> Option<PathBuf> {
    let candidate = cargo
        .parent()?
        .join(if cfg!(windows) { "rustc.exe" } else { "rustc" });
    candidate.is_file().then_some(candidate)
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

fn download_rustup_init<F>(tool_root: &Path, target: &str, report: &F) -> Result<PathBuf>
where
    F: Fn(String) + ?Sized,
{
    fs::create_dir_all(tool_root)?;
    let name = if cfg!(windows) {
        "rustup-init.exe"
    } else {
        "rustup-init"
    };
    let destination = tool_root.join(name);
    let url = if cfg!(windows) {
        format!(
            "https://win.rustup.rs/{}",
            if target.starts_with("aarch64-") {
                "aarch64"
            } else {
                "x86_64"
            }
        )
    } else {
        format!("https://static.rust-lang.org/rustup/dist/{target}/{name}")
    };
    report(format!(
        "[*] Downloading temporary Rust bootstrap from {url}"
    ));
    download_https(&url, &destination, None, report)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut permissions = fs::metadata(&destination)?.permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&destination, permissions)?;
    }
    Ok(destination)
}

#[cfg(windows)]
fn install_temporary_mingw<F>(tool_root: &Path, report: &F) -> Result<PathBuf>
where
    F: Fn(String) + ?Sized,
{
    fs::create_dir_all(tool_root)?;
    report(
        "[*] No native Windows linker was found; downloading a temporary MinGW-w64 toolchain."
            .to_string(),
    );
    let client = Client::builder()
        .user_agent(concat!(
            "VPNGate-Connect-Installer/",
            env!("CARGO_PKG_VERSION")
        ))
        .timeout(Duration::from_secs(600))
        .build()?;
    let response: Value = client
        .get(WINLIBS_RELEASE_API)
        .send()
        .context("could not query the temporary MinGW release metadata")?
        .error_for_status()?
        .json()
        .context("invalid MinGW release metadata")?;
    let assets = response
        .get("assets")
        .and_then(Value::as_array)
        .context("MinGW release has no asset list")?;
    let asset = assets
        .iter()
        .find(|asset| {
            asset
                .get("name")
                .and_then(Value::as_str)
                .is_some_and(|name| {
                    name.starts_with("winlibs-x86_64-posix-seh-gcc-")
                        && name.contains("ucrt")
                        && name.ends_with(".7z")
                })
        })
        .context("latest WinLibs release does not include an x86_64 UCRT 7z archive")?;
    let url = asset
        .get("browser_download_url")
        .and_then(Value::as_str)
        .context("MinGW asset has no download URL")?;
    let digest = asset
        .get("digest")
        .and_then(Value::as_str)
        .and_then(|value| value.strip_prefix("sha256:"))
        .context("MinGW release metadata has no SHA-256 digest")?;
    let archive_path = tool_root.join("temporary-mingw.7z");
    report(format!("[*] Downloading temporary MinGW archive: {url}"));
    download_https(url, &archive_path, Some(digest), report)?;

    let extraction_root = tool_root.join("mingw");
    fs::create_dir_all(&extraction_root)?;
    let mut extracted_paths = HashSet::new();
    let mut extracted_bytes = 0u64;
    sevenz_rust::decompress_file_with_extract_fn(
        &archive_path,
        &extraction_root,
        |entry, reader, _destination| {
            use std::path::Component;

            if entry.is_anti_item() || entry.windows_attributes() & 0x0000_0400 != 0 {
                return Err(sevenz_rust::Error::other(
                    "temporary MinGW archive contains a reparse-point or anti-item",
                ));
            }
            let name = entry.name();
            let relative = Path::new(name);
            if name.is_empty()
                || relative.is_absolute()
                || relative
                    .components()
                    .any(|component| !matches!(component, Component::Normal(_)))
            {
                return Err(sevenz_rust::Error::other(format!(
                    "temporary MinGW archive contains an unsafe path: {name}"
                )));
            }
            for component in relative.components() {
                let Component::Normal(component) = component else {
                    return Err(sevenz_rust::Error::other(format!(
                        "temporary MinGW archive contains an unsafe path: {name}"
                    )));
                };
                let component = component.to_string_lossy();
                let upper = component
                    .split('.')
                    .next()
                    .unwrap_or_default()
                    .to_ascii_uppercase();
                let reserved = matches!(
                    upper.as_str(),
                    "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" | "CLOCK$"
                ) || upper
                    .strip_prefix("COM")
                    .or_else(|| upper.strip_prefix("LPT"))
                    .is_some_and(|suffix| {
                        matches!(suffix, "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9")
                    });
                if component.is_empty()
                    || component.ends_with(' ')
                    || component.ends_with('.')
                    || component.chars().any(|character| {
                        character.is_control()
                            || matches!(character, '<' | '>' | ':' | '"' | '|' | '?' | '*')
                    })
                    || reserved
                {
                    return Err(sevenz_rust::Error::other(format!(
                        "temporary MinGW archive contains an invalid Windows path: {name}"
                    )));
                }
            }
            let normalized = name.replace('/', "\\").to_ascii_lowercase();
            if !extracted_paths.insert(normalized) {
                return Err(sevenz_rust::Error::other(format!(
                    "temporary MinGW archive contains a duplicate path: {name}"
                )));
            }
            extracted_bytes = extracted_bytes
                .checked_add(entry.size())
                .filter(|total| *total <= 8 * 1024 * 1024 * 1024)
                .ok_or_else(|| {
                    sevenz_rust::Error::other(
                        "temporary MinGW archive exceeds the extraction size limit",
                    )
                })?;
            let output = extraction_root.join(relative);
            if entry.is_directory() {
                fs::create_dir_all(&output)?;
            } else {
                if let Some(parent) = output.parent() {
                    fs::create_dir_all(parent)?;
                }
                let mut destination = File::create(&output)?;
                if entry.has_stream() {
                    std::io::copy(reader, &mut destination)?;
                }
            }
            Ok(true)
        },
    )
    .context("could not safely extract the temporary MinGW archive")?;
    let bin = find_named_file(&extraction_root, "gcc.exe", 5)
        .context("temporary MinGW extraction did not contain gcc.exe")?;
    let bin_dir = bin
        .parent()
        .context("gcc.exe has no parent directory")?
        .to_path_buf();
    ensure!(
        bin_dir.join("ld.exe").is_file(),
        "temporary MinGW archive is missing ld.exe"
    );
    report(format!(
        "[ok] Temporary MinGW compiler is ready at {}.",
        bin_dir.display()
    ));
    Ok(bin_dir)
}

#[cfg(windows)]
fn find_named_file(root: &Path, name: &str, max_depth: usize) -> Option<PathBuf> {
    fn visit(path: &Path, name: &str, depth: usize, max_depth: usize) -> Option<PathBuf> {
        if depth > max_depth {
            return None;
        }
        for entry in fs::read_dir(path).ok()? {
            let entry = entry.ok()?;
            let child = entry.path();
            if entry.file_type().ok()?.is_symlink() {
                continue;
            }
            if child
                .file_name()
                .is_some_and(|candidate| candidate.eq_ignore_ascii_case(OsStr::new(name)))
                && child.is_file()
            {
                return Some(child);
            }
            if child.is_dir() {
                if let Some(found) = visit(&child, name, depth + 1, max_depth) {
                    return Some(found);
                }
            }
        }
        None
    }
    visit(root, name, 0, max_depth)
}

fn download_https<F>(
    url: &str,
    destination: &Path,
    expected_sha256: Option<&str>,
    report: &F,
) -> Result<()>
where
    F: Fn(String) + ?Sized,
{
    let client = Client::builder()
        .user_agent(concat!(
            "VPNGate-Connect-Installer/",
            env!("CARGO_PKG_VERSION")
        ))
        .connect_timeout(Duration::from_secs(30))
        .timeout(Duration::from_secs(900))
        .build()?;
    let mut response = client
        .get(url)
        .send()
        .with_context(|| format!("download failed: {url}"))?
        .error_for_status()
        .with_context(|| format!("download returned an HTTP error: {url}"))?;
    let expected_length = response.content_length();
    let mut output = File::create(destination)
        .with_context(|| format!("could not create {}", destination.display()))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    let mut total = 0_u64;
    loop {
        let count = response.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        output.write_all(&buffer[..count])?;
        hasher.update(&buffer[..count]);
        total = total.saturating_add(count as u64);
        if let Some(expected) = expected_length {
            if total == expected || total % (16 * 1024 * 1024) < count as u64 {
                report(format!("[*] Downloaded {total} / {expected} bytes."));
            }
        }
    }
    output.sync_all()?;
    if let Some(expected) = expected_sha256 {
        let actual = format!("{:x}", hasher.finalize());
        ensure!(
            actual.eq_ignore_ascii_case(expected),
            "downloaded compiler archive failed SHA-256 validation"
        );
    }
    Ok(())
}

fn run_checked<F>(mut command: Command, label: &str, report: &F) -> Result<Output>
where
    F: Fn(String) + ?Sized,
{
    report(format!("[*] Running {label}..."));
    let output = command
        .output()
        .with_context(|| format!("could not start {label}"))?;
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        report(line.to_string());
    }
    for line in String::from_utf8_lossy(&output.stderr).lines() {
        report(line.to_string());
    }
    ensure!(
        output.status.success(),
        "{label} exited with status {}",
        output.status
    );
    Ok(output)
}
