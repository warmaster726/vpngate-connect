use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "vpngate-installer",
    version,
    about = "Install, verify, and remove VPN Gate Connect",
    long_about = "A native Rust installer for Windows, Linux, and macOS. The installer downloads the Rust source and builds the client locally; compiled client binaries are not embedded in the installer package."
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
    /// Use an existing source checkout instead of downloading the selected repository branch.
    #[arg(long)]
    pub source: Option<PathBuf>,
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
    /// Keep a Rust toolchain bootstrapped by this installer after the client build.
    #[arg(long)]
    pub keep_toolchain: bool,
    /// Always use an isolated temporary Rust toolchain when one must be bootstrapped.
    #[arg(long)]
    pub remove_toolchain: bool,
    /// Do not install or provision operating-system build/runtime dependencies.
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
    /// GitHub repository to download when --source is not provided.
    #[arg(long, default_value = "warmaster726/vpngate-connect")]
    pub repo: String,
    /// Git branch to download when --source is not provided.
    #[arg(long, default_value = "main")]
    pub branch: String,
}

#[cfg(test)]
mod tests {
    use super::Cli;
    use clap::Parser;

    #[test]
    fn no_build_override_is_not_accepted() {
        assert!(Cli::try_parse_from(["vpngate-installer", "install", "--no-build"]).is_err());
    }
}
