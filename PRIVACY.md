# Privacy

This describes the VPN Gate Connect desktop app (`vpngate-gui` and `vpngate`). The project runs no
server that the desktop app reports to, and the app has no analytics, telemetry, crash reporting or
accounts.

## Connections the app makes

Every service below can see your IP address and the time of the request, and handles it under its
own policy.

| Purpose | Contacted | When |
| --- | --- | --- |
| Check for a newer version | GitHub (`github.com`, `raw.githubusercontent.com`), jsDelivr (`cdn.jsdelivr.net`, `fastly.jsdelivr.net`) | Automatically when the GUI starts, and from some CLI commands |
| Get the list of relays | VPN Gate (`vpngate.net`) and its volunteer mirror sites, relay lists on GitHub and jsDelivr, the Internet Archive (`web.archive.org`) | When the relay list is refreshed |
| Look up host names | Cloudflare DNS over HTTPS (`1.1.1.1`, `1.0.0.1`) | When normal lookup is not used or fails |
| Show your public IP address and country | Cloudflare (`1.1.1.1`, `1.0.0.1`), then Amazon (`checkip.amazonaws.com`) | Around connecting and status checks |
| Test and use a relay | The volunteer VPN Gate relay | When you probe or connect |

Some VPN Gate addresses and mirror sites use plain HTTP, so your network can see those requests.

While connected, your traffic goes through a volunteer relay. DNS uses the servers from the
connection plus Cloudflare and Google (`8.8.8.8`, `8.8.4.4` and IPv6 equivalents). Relays keep
connection logs under the
[VPN Gate anti-abuse policy](https://www.vpngate.net/en/about_abuse.aspx) and can see traffic that
is not encrypted end to end.

## Data kept on your computer

The app caches relay and mirror lists, update-check results, preferences and connection state in
its per-user cache directory (shown in the GUI's System page). Generated VPN profiles are deleted
when you disconnect; see [SECURITY.md](SECURITY.md).

## Third-party policies

[GitHub](https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement),
[jsDelivr](https://www.jsdelivr.com/terms/privacy-policy),
[Cloudflare](https://www.cloudflare.com/privacypolicy/),
[Google Public DNS](https://developers.google.com/speed/public-dns/privacy),
[Amazon Web Services](https://aws.amazon.com/privacy/),
[Internet Archive](https://archive.org/about/terms.php),
[VPN Gate](https://www.vpngate.net/en/about_abuse.aspx).

The separate web profile portal (`web/`) is hosted on Cloudflare Workers with request logging
turned on. It is not part of the desktop app.
