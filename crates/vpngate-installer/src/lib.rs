#[cfg(target_os = "linux")]
mod appimage_installer;
mod cli;
mod client_package;
mod gui;
mod host;
mod install;
mod logger;
pub mod process;
mod release;
mod transaction;

use clap::Parser;
use cli::{Action, Cli};
use logger::Logger;
use std::process::ExitCode;

pub fn run() -> ExitCode {
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    #[cfg(target_os = "linux")]
    if appimage_installer::should_dispatch(&args) {
        return appimage_installer::run(&args);
    }
    if args.len() == 1 {
        launch_gui();
        return match gui::launch() {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                write_stderr(&format!(
                    "[error] Could not launch installer GUI: {error:#}"
                ));
                ExitCode::from(1)
            }
        };
    }

    let cli = Cli::parse();
    let logger = match Logger::open() {
        Ok(logger) => logger,
        Err(error) => {
            write_stderr(&format!("[warn] Could not open installer log: {error}"));
            Logger::stderr_only()
        }
    };
    logger.info(format!(
        "VPN Gate Connect Rust installer {}",
        env!("CARGO_PKG_VERSION")
    ));
    logger.info(format!("Log file: {}", logger.path().display()));

    let Some(action) = cli.action else {
        launch_gui();
        return match gui::launch() {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                logger.error(format!("Could not launch installer GUI: {error:#}"));
                ExitCode::from(1)
            }
        };
    };
    let reporter = logger.reporter();
    let result = match action {
        Action::Install(options) => install::install(&options, reporter.as_ref()),
        Action::Uninstall(options) => install::uninstall(&options, reporter.as_ref()),
        Action::Verify(options) => install::verify(&options, reporter.as_ref()),
        Action::PackageClient(options) => release::package_client(&options),
        Action::GenerateWixPayload(options) => release::generate_wix_payload(&options),
        Action::PackageAppImage(options) => release::package_appimage(&options),
        Action::ValidateMsi(options) => release::validate_msi(&options),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            logger.error(format!("[error] {}", format_error(&error)));
            ExitCode::from(1)
        }
    }
}

/// Guarantees the installer GUI never keeps a console window on screen.
///
/// The GUI-subsystem build owns no console of its own, but a launcher, terminal or IDE can hand
/// it one; detaching here keeps the installer window-only while the CLI actions keep their
/// terminal output.
fn launch_gui() {
    process::detach_console_window();
}

fn write_stderr(text: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr().lock(), "{text}");
}

fn format_error(error: &anyhow::Error) -> String {
    let mut text = error.to_string();
    for cause in error.chain().skip(1) {
        text.push_str("\n  caused by: ");
        text.push_str(&cause.to_string());
    }
    text
}
