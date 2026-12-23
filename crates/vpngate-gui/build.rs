#[path = "../../installer-packaging/windows/version_resource.rs"]
mod version_resource;

fn main() {
    version_resource::embed("vpngate-gui.exe", "VPN Gate Connect");
}
