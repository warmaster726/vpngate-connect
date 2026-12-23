# SignPath Foundation application notes

Working notes based on the [SignPath terms](https://signpath.org/terms.html) as read on
2026-12-23. The terms are marked as a draft; reread them before applying.

## Text for the application

- **Project:** VPN Gate Connect
- **Repository:** https://github.com/warmaster726/vpngate-connect
- **Licence:** MIT
- **Download page:** https://github.com/warmaster726/vpngate-connect/releases/latest
- **Code signing policy:** `CODE_SIGNING.md`; **privacy statement:** `PRIVACY.md`
- **Description:** An open-source desktop client for Linux and Windows 11 that connects to the
  public relay servers of the University of Tsukuba's VPN Gate academic project over L2TP/IPsec
  or OpenVPN. It helps people reach the internet from restrictive networks. It is not affiliated
  with the University of Tsukuba or SoftEther.
- **Build:** GitHub-hosted runners, `.github/workflows/build-installers.yml`, restricted to `main`
  and release tags on its history.
- **Files to sign:** `vpngate.exe`, `vpngate-gui.exe`, x64 and ARM64 MSI installers.

## Owner checklist before applying

- [ ] Turn on multi-factor authentication for the GitHub account.
- [ ] Merge the 0.6.0 groundwork to `main`, so both policy pages are public on the default branch.
- [ ] Publish a release containing the file details and these system-change notices.
- [ ] Run `cargo tree` on both workspaces and confirm every shipped dependency has an
      OSI-approved licence.
- [ ] Submit the form at https://signpath.org/apply.html.
- [ ] Never share the SignPath API token in chat or commit it.

## Risks and open questions

- **Reputation.** SignPath requires "a certain verifiable reputation" for downloadable programs.
  On 2026-12-23 the repository was two months old, with no stars or forks and 65 release-asset
  downloads. Rejection is a real possibility. Fallback: Certum Open Source.
- **"No hacking tools".** The terms bar software that circumvents security measures of its
  execution environment. This client is built for censored networks; describe it plainly and let
  SignPath decide.
- **Automatic update check.** The GUI checks for updates at startup with no setting to turn it
  off. The app collects no user data, but adding an off switch would remove a possible objection.
- **Upstream files.** Sign only this project's binaries.

## After approval

1. Add this line to `CODE_SIGNING.md`, the README and release notes, and remove the "not signed
   yet" wording there and in the app's update notices:
   > Free code signing provided by [SignPath.io](https://about.signpath.io/), certificate by
   > [SignPath Foundation](https://signpath.org/)
2. Store the API token as a secret in a protected GitHub environment.
3. In each Windows job: build the executables, submit them for signing, **then** create the client
   archive and MSI from the signed copies. Submit the MSI for signing before the smoke test.
4. Pin `signpath/github-action-submit-signing-request` to a commit, and allow time for the manual
   approval in the step and job timeouts.
5. In SignPath, require product name `VPN Gate Connect` and the release's product version.
6. Before publishing, fail the release unless `Get-AuthenticodeSignature` reports `Valid` for
   both executables and the MSI.
