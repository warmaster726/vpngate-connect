#![cfg_attr(all(windows, feature = "gui-subsystem"), windows_subsystem = "windows")]

fn main() -> std::process::ExitCode {
    vpngate_installer::run()
}
