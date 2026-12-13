# Changelog

## [0.6.0] — 2026-12-13 — Speed widget: live download / upload

### Added
- **Speed widget** (off until you show it): a floating card with your **live download and upload speed**, updated every second, each with a **60-second graph**.
  - **KB / MB / GB / Auto** buttons right on the card, or **bits** (Mb/s, like broadband speeds).
  - **Totals**: download / upload since your last reset, kept across restarts (↺ on the card or right-click › Reset Totals).
  - Show or hide download, upload and totals separately; mini mode, lock position, keep on top, click-through, opacity.
  - Right-click the menu bar icon › **Show Speed Widget**, or the new Settings tab **Speed widget**.
- Measures the network you're connected to (Wi-Fi, Ethernet, iPhone USB) from macOS's own counters; VPN traffic isn't counted twice. Read-only: sends nothing, needs no permission.
- 80 tests (10 new).

### Install / update
Download `WiSecured-0.6.0.dmg` below (optional: compare with `SHA256SUMS.txt`), drag it to Applications (replace) and open it. Your settings and Keychain entries are kept.

## [0.5.1] — 2026-10-24 — IPv6-only networks, no false green, IPv6 masking, hardened runtime

- **Fixed — IPv6 support.** On IPv6-only networks (e.g. an iPhone hotspot on an IPv6-only mobile network, where macOS translates IPv4 through a virtual router 192.0.0.1) four checks couldn't run: DNS answers, router identity, DNSSEC and the network DNS server. Now link-local DNS servers (fe80::…) are asked with their interface, the real IPv6 router and its hardware address are watched, and DNSSEC and encrypted DNS use the services' IPv6 addresses when IPv4 can't be reached.
- **Fixed a false green**: DNS interception showed "Not intercepted" on IPv6-only networks although the test couldn't be sent. It now also tests over IPv6, and shows "Couldn't test" if nothing could be sent.
- **Owner lookups over IPv6**: your provider is found on IPv6-only networks too.
- **Copy report masks IPv6 addresses** (privacy fix).
- **Clearer DNS answers text**: shows the correct answer next to the rewritten one, and explains why filters block DNS services' names.
- **Universal app: Apple Silicon + Intel** in one download (the Intel build is not yet tested on an Intel Mac).
- **Hardened runtime** (blocks code injection).
- Tested by Daniel on his iPhone hotspot in IPv6-only mode.
- 70 tests.


## [0.5.0] — 2026-10-23 — Evidence instead of guesses; Secure my DNS, DNS rules, Proxy Auto

- **DNS answers — evidence-based:** a rewritten answer stays 🔴 unless there's proof. 🟡 **"Rewritten by your provider"** when the address is registered to the same organisation as your network's own public address (shared registry handle or abuse-mail domain); 🟢 **"Your filter"** for a filter device you confirmed (address + hardware ID, on that Trusted network); 🔵 an unconfirmed local device on a Trusted network; a confirmed filter answering with a different hardware ID → 🔴. Without that evidence, results are exactly as in 0.4.1.
- **Owner lookups** (Settings › General, on by default) and a manual **Who owns this?** button: RDAP straight to the regional registries, over HTTPS accepting only Apple's built-in certificate authorities. The dropdown names your internet provider.
- **My filter devices:** "This is my filter" for a Pi-hole or similar; listed in Settings › My networks.
- **Network DNS server:** warns when DNS set by hand isn't reachable on the network you're on ("DNS not on this network").
- **System proxy:** a private proxy reachable through a connected work VPN is info, not a warning.
- **New reference providers:** AdGuard (94.140.14.14) and DNS4EU (86.54.11.1), both tested for DoH and DNSSEC.
- **Secure my DNS** (off until you install it): encrypted-DNS profile for your chosen provider, with networks to stay off on and domains to leave to the VPN.
- **DNS rules** and **Proxy Auto** (both off by default), a new **Office** network type, **Copy report** (masked), **Back to …** that survives a restart, **Switch to "<trusted network>"** while on the hotspot, and a clearer Location prompt.
- 62 tests.


## [0.4.1] — 2026-10-23 — System proxy check; tests skip proxies

- **System proxy** (12th check): warns (🟡) when a proxy set on your Mac points at a private address that isn't on the network you're on — plain web traffic then hangs, or goes to whoever takes that address (often a forgotten work proxy). A proxy on this network, a local proxy app, a public proxy or automatic proxy configuration are shown as info.
- **Fixed:** with such a proxy set, the captive-portal and page-integrity tests hung and showed "Couldn't test". All test connections now skip system proxies, so WiSecured always tests the network itself.
- 39 tests.


## [0.4.0] — 2026-10-23 — Switch to your hotspot and back

- **Settings › Hotspot:** pick your own phone hotspot and type its password once — stored only in the macOS Keychain (WiSecured's own entry); remove it anytime. A list of saved Wi-Fi passwords with Delete.
- **Switch to my hotspot** in the dropdown (prominent when the network isn't safe), the right-click menu and as a **button on the red notification**. **Back to "<previous network>"** afterwards (asks for that network's password once if needed, optionally remembered). Every switch asks first; a full check runs right after.
- Joins happen in-process with the password only in memory — never on a command line, in a file or a log. Clear messages when it can't join (hotspot not visible, password not accepted, …).
- 34 tests.


## [0.3.0] — 2026-10-23 — Network memory, evil-twin warnings, Google as a reference

- **Known network** (11th check): networks you use are remembered on your Mac (name, router hardware address, access points, strongest security seen). Warns (yellow) when a **trusted** name shows up with a **different router**, or a name that was **encrypted is now open / WEP** — classic evil-twin signs. New networks and "same name, new router" (another branch of a chain café) are info. A network judged "don't trust" is never remembered.
- **Trust this network** in the dropdown and the right-click menu; **Settings › My networks** to mark Trusted / Phone hotspot / Public or forget a network. Dropdown tag shows Trusted / Phone hotspot / Public.
- **Reference DNS:** choose Quad9 (9.9.9.9, threat blocking + DNSSEC), Cloudflare (now **1.1.1.2**, malware blocking + DNSSEC) or **Google** (8.8.8.8, DNSSEC); the others are the backup, in order. All reached by IP; certificates checked valid for the IPs.
- 33 tests.


## [0.2.1] — 2026-10-23 — First public release

- Menu bar shield with one verdict: Looks safe / Be careful / Don't trust this network / Checking.
- 10 checks: captive portal, DNS interception, DNS answers vs encrypted DNS (Quad9, Cloudflare backup; reached by IP), DNSSEC, certificates (company proxies = yellow), router identity (watched every 5 s), network DNS server (incl. DNS set by hand on the Mac), page integrity / HTTPS stripping, Wi-Fi security, routing health (read-only).
- Network tests pinned to the Wi-Fi / Ethernet interface, so a VPN doesn't hide the network being judged; "VPN on" shown.
- A pending login page never produces a false red.
- Dropdown with "Seen / Means / Do" for every check; right-click menu; settings; one notification per network and problem; launch at login.
- Read-only, local, no telemetry, no third-party dependencies. 24 tests from simulated readings.

Earlier versions were private development builds.
