pub fn render_portal_html() -> String {
    include_str!("../assets/portal.html.in")
        .replace("${PORTAL_CSS}", include_str!("../assets/portal.css"))
        .replace("${PORTAL_JS}", include_str!("../assets/portal.js"))
}

pub const ICON_SVG: &str = include_str!("../assets/icon.svg");

#[cfg(test)]
mod tests {
    #[test]
    fn portal_js_has_no_uninterpolated_placeholders() {
        let js = include_str!("../assets/portal.js");
        assert!(
            !js.contains("${"),
            "portal.js still contains a Worker template placeholder; the console would stay on BOOTING"
        );
    }

    #[test]
    fn parallel_discovery_shows_four_uniform_cards_including_the_lead() {
        let js = include_str!("../assets/portal.js");
        let css = include_str!("../assets/portal.css");
        // Four handshakes run at once, and the lead relay is one of those four slots.
        assert!(js.contains("var WALK_PARALLEL = 4;"));
        assert!(!js.contains("WALK_BOXES"));
        assert!(js.contains("var from = headJobIdx;"));
        assert!(js.contains("Math.min(jobs.length, from + WALK_PARALLEL)"));
        // The lead is drawn by the same hop card as every other in-flight relay.
        assert!(js.contains("if (h.lead) cls += \" head\";"));
        assert!(js.contains("function renderWalkPanelHtml()"));
        assert!(js.contains("wrap.innerHTML = renderWalkPanelHtml();"));
        assert!(js.contains("Same card for all \" + hops.length + \" handshakes in this batch — lead included."));
        assert!(css.contains(".hop-card.head"));
        assert!(css.contains(".hop-lead"));
    }

    #[test]
    fn portal_lets_users_add_several_countries() {
        let html = include_str!("../assets/portal.html.in");
        let js = include_str!("../assets/portal.js");
        assert!(html.contains("id=\"selected-country-chips\""));
        assert!(html.contains("id=\"all-country-pills\""));
        assert!(html.contains("aria-multiselectable=\"true\""));
        assert!(html.contains("id=\"connect-country-list\""));
        assert!(js.contains("function toggleCountryCode"));
        assert!(js.contains("function setCountryMenuOpen"));
        assert!(js.contains("function rebuildCountryList"));
    }

    #[test]
    fn portal_links_to_versioned_release_installer_assets() {
        let html = include_str!("../assets/portal.html.in");
        let js = include_str!("../assets/portal.js");
        assert!(html.contains("id=\"desktop-installer-link\""));
        assert!(html.contains("data-install-os=\"macos\""));
        assert!(html.contains("releases/latest"));
        assert!(html.contains("installs the Desktop app directly"));
        assert!(html.contains("No client archive download or separate installer app"));
        assert!(!html.contains("14 days"));
        assert!(js.contains("releases/latest"));
        assert!(js.contains("vpngate-installer-linux-x64.AppImage"));
        assert!(js.contains("vpngate-installer-windows-x64.msi"));
        assert!(js.contains("vpngate-installer-windows-arm64.msi"));
        assert!(js.contains("vpngate-installer-macos-arm64.pkg"));
        assert!(!js.contains("vpngate-installer-macos-x64.pkg"));
        assert!(!js.contains("actions/workflows/build-installers.yml"));
        for retired in [
            "install-vpngate.sh",
            "install-vpngate.ps1",
            "install-vpngate.cmd",
        ] {
            assert!(!html.contains(retired));
            assert!(!js.contains(retired));
        }
    }
}
