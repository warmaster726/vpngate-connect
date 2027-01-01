use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "vpngate-installer",
    version,
    about = "Install, verify, and remove VPN Gate Connect",
    long_about = "A native Rust archive and host-maintenance tool for Windows and Linux. The source-only host installer supports Windows and Linux; macOS uses the ad-hoc-signed .pkg package. The package-client helper builds standalone client archives on supported platforms. No Rust toolchain or local client compilation is required when installing a prebuilt client package."
)]
pub struct Cli {
    #[command(subcommand)]
    pub action: Option<Action>,
}

#[derive(Debug, Subcommand)]
pub enum Action {
    Install(InstallArgs),
    Uninstall(UninstallArgs),
    Verify(VerifyArgs),
    PackageClient(PackageClientArgs),
    GenerateWixPayload(GenerateWixPayloadArgs),
    PackageAppImage(PackageAppImageArgs),
    ValidateMsi(ValidateMsiArgs),
}

#[derive(Debug, Args, Clone)]
pub struct PackageClientArgs {
    #[arg(long)]
    pub repository_root: PathBuf,
    #[arg(long)]
    pub cli: PathBuf,
    #[arg(long)]
    pub gui: PathBuf,
    #[arg(long)]
    pub target: String,
    #[arg(long)]
    pub version: String,
    #[arg(long)]
    pub output: PathBuf,
}

#[derive(Debug, Args, Clone)]
pub struct GenerateWixPayloadArgs {
    #[arg(long)]
    pub payload_dir: PathBuf,
    #[arg(long)]
    pub output: PathBuf,
}

#[derive(Debug, Args, Clone)]
pub struct PackageAppImageArgs {
    #[arg(long)]
    pub repository_root: PathBuf,
    #[arg(long)]
    pub appdir: PathBuf,
    #[arg(long)]
    pub output: PathBuf,
    #[arg(long)]
    pub linuxdeploy: PathBuf,
    #[arg(long)]
    pub installer_binary: PathBuf,
    #[arg(long)]
    pub version: String,
}

#[derive(Debug, Args, Clone)]
pub struct ValidateMsiArgs {
    #[arg(long)]
    pub installer_msi: PathBuf,
    #[arg(long)]
    pub wix_path: PathBuf,
    #[arg(long)]
    pub payload_wxs_path: PathBuf,
    #[arg(long)]
    pub product_version: String,
    #[arg(long)]
    pub product_icon_path: PathBuf,
    #[arg(long)]
    pub temp_directory: PathBuf,
    #[arg(long, value_parser = ["x64", "arm64"])]
    pub architecture: String,
}

#[derive(Debug, Args, Clone)]
pub struct InstallArgs {
    #[command(flatten)]
    pub common: CommonArgs,
}

#[derive(Debug, Args, Clone)]
pub struct UninstallArgs {
    #[command(flatten)]
    pub common: CommonArgs,
    /// Permit removal of modified files that are still listed in the installer manifest.
    #[arg(long)]
    pub force: bool,
}

#[derive(Debug, Args, Clone)]
pub struct VerifyArgs {
    #[command(flatten)]
    pub common: CommonArgs,
}

#[derive(Debug, Args, Clone)]
pub struct CommonArgs {
    /// Use a local prebuilt client archive instead of downloading it from the versioned GitHub Release.
    #[arg(long)]
    pub client_package: Option<PathBuf>,
    /// Override the product-specific install prefix.
    #[arg(long)]
    pub prefix: Option<PathBuf>,
    /// Home directory of the active console user for package postinstall actions.
    #[arg(long)]
    pub target_home: Option<PathBuf>,
    /// Override the installer working/cache directory.
    #[arg(long)]
    pub cache_dir: Option<PathBuf>,
    /// Preview without writing files or changing host settings.
    #[arg(long)]
    pub dry_run: bool,
    /// Confirm all planned changes without an interactive prompt.
    #[arg(long)]
    pub yes: bool,
    /// Install only the user's client files; skip machine-wide host integration.
    #[arg(long)]
    pub user_only: bool,
    /// Skip operating-system VPN runtime dependency provisioning.
    #[arg(long)]
    pub skip_deps: bool,
    /// Skip optional OpenVPN provisioning.
    #[arg(long)]
    pub skip_openvpn: bool,
    /// Install the optional OpenVPN Community runtime when supported.
    #[arg(long)]
    pub install_openvpn: bool,
    /// Remove the Windows NAT-T override during uninstall.
    #[arg(long)]
    pub restore_natt: bool,
    /// Remove the installer-managed xl2tpd package on Linux.
    #[arg(long)]
    pub purge_packages: bool,
}

#[cfg(test)]
mod tests {
    use super::Cli;
    use clap::Parser;

    #[test]
    fn client_package_override_is_available_for_local_and_ci_installs() {
        let parsed = Cli::try_parse_from([
            "vpngate-installer",
            "install",
            "--client-package",
            "client.tar.gz",
        ])
        .expect("local package override should parse");
        let Some(super::Action::Install(install)) = parsed.action else {
            panic!("expected install action");
        };
        assert_eq!(
            install.common.client_package.as_deref(),
            Some(std::path::Path::new("client.tar.gz"))
        );
        assert!(
            Cli::try_parse_from(["vpngate-installer", "install", "--source", "checkout"]).is_err()
        );
    }
}
