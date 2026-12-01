//! Console-free process launching for the installer, the maintenance CLI and the installer GUI.
//!
//! The installer ships as a GUI-subsystem binary on Windows, so it owns no console. Windows
//! would therefore allocate a fresh console window for every helper it started (`reg.exe`,
//! `netsh.exe`, `rasdial.exe`, `powershell.exe`, `vpngate.exe`, …), which is exactly the
//! command-line pop-up 0.5.6 removes. Every helper is now created with `CREATE_NO_WINDOW`.
//!
//! These helpers are no-ops on Linux and macOS, where a process only ever gets a terminal by
//! inheriting one; captured output and exit codes are unchanged on all platforms.

use std::process::{Command, Output};

/// `CREATE_NO_WINDOW`: suppress the console window Windows would otherwise create for a
/// console-subsystem child of a windowless process.
#[cfg(windows)]
pub const WIN_CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[cfg(windows)]
mod win_console {
    use std::ffi::c_void;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetConsoleWindow() -> *mut c_void;
        fn FreeConsole() -> i32;
    }

    /// Detaches an implicitly attached console, if this process owns one.
    pub fn detach_owned_console() {
        // SAFETY: `GetConsoleWindow` is a pure query, and `FreeConsole` only runs when the
        // process really has an attached console window.
        unsafe {
            if !GetConsoleWindow().is_null() {
                let _ = FreeConsole();
            }
        }
    }
}

/// Detaches a console that was implicitly attached to this process, for example because a
/// terminal, IDE or launcher started a GUI-subsystem build.
///
/// No-op on Linux/macOS, where a process only gets a terminal by inheriting one.
pub fn detach_console_window() {
    #[cfg(windows)]
    win_console::detach_owned_console();
}

/// Applies console-suppressing creation flags to `command` (Windows only, no-op elsewhere).
pub fn hide_console(command: &mut Command) -> &mut Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(WIN_CREATE_NO_WINDOW);
    }
    command
}

/// Builds a `Command` that can never pop a console window on Windows.
pub fn quiet_command(program: impl AsRef<std::ffi::OsStr>) -> Command {
    let mut command = Command::new(program);
    hide_console(&mut command);
    command
}

/// Runs `command` to completion, capturing its output without letting Windows allocate a
/// console window for it. The caller's stdio configuration is preserved.
pub fn quiet_output(command: &mut Command) -> std::io::Result<Output> {
    hide_console(command).output()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quiet_commands_still_run_and_capture_output() {
        let mut command = quiet_command(if cfg!(windows) { "cmd.exe" } else { "echo" });
        if cfg!(windows) {
            command.args(["/c", "echo", "vpngate-quiet"]);
        } else {
            command.arg("vpngate-quiet");
        }
        let output = quiet_output(&mut command).expect("helper process should start");
        assert!(output.status.success());
        assert!(String::from_utf8_lossy(&output.stdout).contains("vpngate-quiet"));
    }

    #[test]
    fn console_hiding_is_idempotent() {
        let mut command = quiet_command(if cfg!(windows) { "cmd.exe" } else { "echo" });
        hide_console(&mut command);
        if cfg!(windows) {
            command.args(["/c", "echo", "ok"]);
        } else {
            command.arg("ok");
        }
        let status = command.status().expect("helper process should start");
        assert!(status.success());
    }
}
