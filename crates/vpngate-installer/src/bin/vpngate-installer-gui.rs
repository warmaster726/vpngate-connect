// The installer GUI is a windowless application: without this it would always spawn a console
// window alongside the download/install progress window on Windows.
#![cfg_attr(windows, windows_subsystem = "windows")]

fn main() -> std::process::ExitCode {
    vpngate_installer::process::detach_console_window();
    vpngate_installer::run()
}
