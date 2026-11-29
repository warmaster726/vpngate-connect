use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

use eframe::egui;

use crate::cli::{CommonArgs, InstallArgs, UninstallArgs, VerifyArgs};
use crate::install;
use crate::logger::Logger;

pub fn launch() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("VPN Gate Connect Installer")
            .with_inner_size([720.0, 540.0])
            .with_min_inner_size([580.0, 420.0]),
        ..Default::default()
    };
    eframe::run_native(
        "net.vpngate.connect.installer",
        options,
        Box::new(|_| Ok(Box::new(InstallerUi::default()))),
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RequestedAction {
    Install,
    Uninstall,
    Verify,
}

enum UiMessage {
    Log(String),
    Finished(Result<(), String>),
}

struct InstallerUi {
    prefix: String,
    log_lines: Vec<String>,
    receiver: Option<Receiver<UiMessage>>,
    busy: bool,
    pending_confirmation: Option<RequestedAction>,
    status: String,
}

impl Default for InstallerUi {
    fn default() -> Self {
        Self {
            prefix: default_prefix(),
            log_lines: vec![
                "This installer downloads a version-matched prebuilt client package from GitHub Releases.".to_string(),
                "No Rust toolchain or local client compilation is required.".to_string(),
            ],
            receiver: None,
            busy: false,
            pending_confirmation: None,
            status: "Ready".to_string(),
        }
    }
}

impl eframe::App for InstallerUi {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let mut messages = Vec::new();
        if let Some(receiver) = &self.receiver {
            while let Ok(message) = receiver.try_recv() {
                messages.push(message);
            }
        }
        for message in messages {
            match message {
                UiMessage::Log(line) => self.push_log(line),
                UiMessage::Finished(result) => {
                    self.busy = false;
                    self.receiver = None;
                    self.status = match result {
                        Ok(()) => "Operation completed".to_string(),
                        Err(error) => format!("Operation failed: {error}"),
                    };
                    break;
                }
            }
        }
        ctx.request_repaint_after(if self.busy {
            Duration::from_millis(160)
        } else {
            Duration::from_secs(2)
        });
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        egui::Panel::top("installer-header")
            .exact_size(76.0)
            .frame(egui::Frame::new().inner_margin(egui::Margin::same(16)))
            .show(ui, |ui| {
                ui.heading("VPN Gate Connect Installer");
                ui.label("Native Rust installer • prebuilt client package • no local compilation");
            });

        egui::CentralPanel::default().show(ui, |ui| {
            ui.add_space(8.0);
            ui.label("Install location");
            ui.add_enabled(
                !self.busy,
                egui::TextEdit::singleline(&mut self.prefix).desired_width(f32::INFINITY),
            );
            ui.add_space(8.0);
            ui.label("The installer downloads the prebuilt client package matching this desktop version. No compiler or source checkout is needed on this PC.");
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                let enabled = !self.busy;
                if ui.add_enabled(enabled, egui::Button::new("Install / Upgrade")).clicked() {
                    self.pending_confirmation = Some(RequestedAction::Install);
                }
                if ui.add_enabled(enabled, egui::Button::new("Verify")).clicked() {
                    self.start_operation(RequestedAction::Verify);
                }
                if ui.add_enabled(enabled, egui::Button::new("Uninstall")).clicked() {
                    self.pending_confirmation = Some(RequestedAction::Uninstall);
                }
            });
            ui.horizontal(|ui| {
                ui.label("Status:");
                if self.busy {
                    ui.spinner();
                }
                ui.label(&self.status);
            });
            ui.separator();
            ui.label("Installer log");
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .stick_to_bottom(true)
                .max_height(f32::INFINITY)
                .show(ui, |ui| {
                    for line in &self.log_lines {
                        ui.label(line);
                    }
                });
        });

        if let Some(action) = self.pending_confirmation {
            let title = match action {
                RequestedAction::Install => "Install VPN Gate Connect?",
                RequestedAction::Uninstall => "Uninstall VPN Gate Connect?",
                RequestedAction::Verify => "Verify VPN Gate Connect?",
            };
            egui::Window::new(title)
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(&ctx, |ui| {
                    match action {
                        RequestedAction::Install => {
                            ui.label("A matching prebuilt client package will be downloaded and installed for this user.");
                            ui.label("The package version, target platform, and file hashes are verified before installation.");
                        }
                        RequestedAction::Uninstall => {
                            ui.label("Only manifest-owned files that still match their recorded hashes will be removed.");
                        }
                        RequestedAction::Verify => {
                            ui.label("Check the installed files against the installer manifest.");
                        }
                    }
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if ui.button("Continue").clicked() {
                            self.pending_confirmation = None;
                            self.start_operation(action);
                        }
                        if ui.button("Cancel").clicked() {
                            self.pending_confirmation = None;
                        }
                    });
                });
        }
    }
}

impl InstallerUi {
    fn start_operation(&mut self, action: RequestedAction) {
        if self.busy {
            return;
        }
        let prefix = PathBuf::from(self.prefix.trim());
        if self.prefix.trim().is_empty() {
            self.push_log("[error] Install location cannot be empty.".to_string());
            return;
        }
        let (sender, receiver) = mpsc::channel();
        self.receiver = Some(receiver);
        self.busy = true;
        self.status = match action {
            RequestedAction::Install => "Downloading prebuilt client package".to_string(),
            RequestedAction::Uninstall => "Removing manifest-owned files".to_string(),
            RequestedAction::Verify => "Checking installed files".to_string(),
        };
        let logger = Logger::open().unwrap_or_else(|_| Logger::stderr_only());
        std::thread::spawn(move || {
            let log_sender = sender.clone();
            let report = move |line: String| {
                logger.info(&line);
                let _ = log_sender.send(UiMessage::Log(line));
            };
            let common = CommonArgs {
                client_package: None,
                prefix: Some(prefix),
                target_home: None,
                cache_dir: None,
                dry_run: false,
                yes: true,
                user_only: true,
                skip_deps: false,
                skip_openvpn: true,
                install_openvpn: false,
                restore_natt: false,
                purge_packages: false,
            };
            let result = match action {
                RequestedAction::Install => install::install(&InstallArgs { common }, &report),
                RequestedAction::Uninstall => install::uninstall(
                    &UninstallArgs {
                        common,
                        force: false,
                    },
                    &report,
                ),
                RequestedAction::Verify => install::verify(&VerifyArgs { common }, &report),
            }
            .map_err(|error| error.to_string());
            let _ = sender.send(UiMessage::Finished(result));
        });
    }

    fn push_log(&mut self, line: String) {
        self.log_lines.push(line);
        if self.log_lines.len() > 2_000 {
            self.log_lines.drain(0..self.log_lines.len() - 2_000);
        }
    }
}

fn default_prefix() -> String {
    #[cfg(windows)]
    {
        return std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("USERPROFILE")
                    .map(|home| PathBuf::from(home).join("AppData/Local"))
            })
            .unwrap_or_else(|| PathBuf::from("C:/Users/Default/AppData/Local"))
            .join("Programs/VPNGate")
            .display()
            .to_string();
    }
    #[cfg(target_os = "macos")]
    {
        return std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/Users/Shared"))
            .join("Applications/VPN Gate Connect.app")
            .display()
            .to_string();
    }
    #[cfg(target_os = "linux")]
    {
        return std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/tmp"))
            .join(".local")
            .display()
            .to_string();
    }
    #[allow(unreachable_code)]
    String::new()
}
