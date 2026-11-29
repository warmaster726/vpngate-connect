mod cli;
mod gui;
mod host;
mod install;
mod logger;
mod source;
mod toolchain;
mod transaction;

use clap::Parser;
use cli::{Action, Cli};
use logger::Logger;
use std::process::ExitCode;

pub fn run() -> ExitCode {
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    if args.len() == 1 {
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
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            logger.error(format!("[error] {}", format_error(&error)));
            ExitCode::from(1)
        }
    }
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
