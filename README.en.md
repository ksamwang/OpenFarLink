<div align="center">

# OpenFarLink

**Your devices, wherever they are, on one private LAN. No accounts, no servers to run.**

English | [简体中文](README.md) | [Website](https://openfar.link/)

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)
![Platforms: Windows | macOS | Linux | Android](https://img.shields.io/badge/platforms-Windows%20%7C%20macOS%20%7C%20Linux%20%7C%20Android-lightgrey)
![Rust 1.91+](https://img.shields.io/badge/rust-1.91%2B-informational)

</div>

OpenFarLink is a peer-to-peer virtual LAN for personal devices. Install it on the NAS at home, the desktop at the office, the laptop you travel with and the Raspberry Pi at your parents' place, and they behave as if they were plugged into the same router: each gets a fixed virtual IP and a name, and remote desktop, file sharing, SSH and games work unchanged.

There is no account to register and no server you must rent. Every device runs the same program; devices that can be reached from the internet volunteer to help others find each other and, when a direct path is impossible, to forward encrypted traffic. No company sits between you and your network.

[![Watch the video (in Chinese)](site/intro-play.jpg)](https://openfar.link/#video)

## Contents

- [Use cases](#use-cases)
- [Features](#features)
- [How it compares](#how-it-compares)
- [How it works](#how-it-works)
- [Security model](#security-model)
- [Getting started](#getting-started)
- [Running a public node](#running-a-public-node)
- [Building from source](#building-from-source)
- [Status and roadmap](#status-and-roadmap)
- [Documentation](#documentation) · [Contributing](#contributing) · [License](#license)

## Use cases

- **Open your home NAS from anywhere.** Browse shared folders and back up photos while travelling, without uploading them to a cloud drive first. `\\nas.home.ofl.internal`
- **Remote desktop.** Pick up work on the computer in your study or studio, without exposing the remote desktop port to the internet. `mstsc /v:pc.home.ofl.internal`
- **LAN games with distant friends.** For games with LAN play, join by the other player's virtual IP. If a game finds rooms by broadcast, turn on LAN discovery and add its port. `10.60.56.4`
- **Look after your parents' devices.** Leave a Raspberry Pi (Linux) running at their place and reach the printer, cameras and router page through it, with nothing installed on them. `http://192.168.5.1`
- **Use the services you host.** Open your photo library, media server or smart home panel from a computer elsewhere. No public IP needed, and nothing is published to the internet. `http://nas.home.ofl.internal:8123`
- **Manage scattered machines.** Put dev boxes, cloud hosts and Raspberry Pis in one network and log in by fixed names. Keep databases and admin pages open to members only. `ssh dev.home.ofl.internal`
- **Share just one thing.** Invite someone's device, set the network to default-deny, and allow only what they need, such as file sharing on the NAS. `ofl rule add --from @alex --to nas --proto tcp --port 445`

It runs on Windows, macOS and Linux computers and on Android phones; there is no iOS version yet. On phones, use virtual IPs for now: device names do not work there yet.

## Features

- **Direct connections first.** Devices punch through NAT and talk to each other directly, using port prediction and port collision for many symmetric NATs, UPnP-IGD / NAT-PMP / PCP port mapping, and IPv6 where available.
- **Works alongside proxies.** When Clash, sing-box or similar runs in TUN mode, OpenFarLink bypasses it and uses the physical adapter directly, falling back to the proxy only if that fails.
- **Relays when needed, never in the clear.** If no direct path exists, traffic goes through your own devices or volunteer public nodes. Relays only ever see end-to-end encrypted QUIC packets.
- **Names, not IP addresses.** `ssh nas.home.ofl.internal` works on every member; only the `.ofl.internal` suffix is handled, your other DNS is left alone.
- **Access control.** Default-allow or default-deny per network, with rules by device, owner tag, protocol and port, enforced by the receiving device.
- **Subnet routing.** Reach printers, cameras and other devices on a member's physical LAN without installing anything on them.
- **Port forwarding.** Map a local port to a port on a remote device without touching network settings.
- **LAN discovery across sites.** Optional, rate-limited forwarding of mDNS, SSDP and chosen UDP broadcasts, so casting and printer discovery work between locations.
- **Multiple isolated networks.** One device can join, say, a family network and a work network that cannot see each other.
- **Desktop app and CLI.** A Tauri tray app (English and Chinese) and the `ofl` command line, both talking to the `ofld` background service.
- **Explains failures.** When a connection is relayed or fails, `ofl status` and the app say why (for example, both sides behind symmetric NAT) and what would fix it.

## How it compares

Many good tools already connect devices. They mostly ask you to pick one of two trade-offs: use a vendor's hosted coordination service and account, or run and maintain your own server with a public IP. OpenFarLink tries a third way: every device is equal, devices with public reachability help the rest, and **membership is decided by signatures from your own admin devices**, not by whoever runs the infrastructure.

| | Account | Who coordinates | Usable without your own server | Who decides membership | Data plane |
|---|---|---|---|---|---|
| **OpenFarLink** | None | Any reachable device: built-in seed nodes, volunteer public nodes, a DHT, or your own nodes | Yes | Your admin devices sign member certificates; keys never leave devices | QUIC, falls back to TCP on the same port |
| [Tailscale](https://tailscale.com) | Required (identity provider login) | Tailscale's hosted coordination server (proprietary) | Yes | Your tailnet's admin console | WireGuard |
| [Headscale](https://github.com/juanfont/headscale) | None (self-hosted) | Your Headscale server | No | Your Headscale server | WireGuard (Tailscale clients) |
| [ZeroTier](https://www.zerotier.com) | Required for the hosted controller | ZeroTier's root servers, plus a hosted or self-hosted network controller | Yes | The network controller | Own protocol with emulated Ethernet (layer 2) |
| [NetBird](https://netbird.io) | Required for the cloud service | NetBird cloud, or your own management, signal and relay services | Yes | The management service | WireGuard |
| [Nebula](https://github.com/slackhq/nebula) | None | Lighthouses you run | No: needs a host with a stable public IP | Your certificate authority | Own Noise-based protocol |
| [EasyTier](https://github.com/EasyTier/EasyTier) | None | Peers, optionally community shared nodes | Yes | Anyone who knows the network name and secret | Own tunnels over TCP, UDP, WSS or WireGuard |

*Based on each project's public documentation as of December 2026. Projects change; corrections are welcome.*

### What is actually different

1. **Neither an account nor a server.** It works out of the box with built-in seed nodes and volunteer public nodes, and it also works with only your own nodes if you prefer not to use public ones.
2. **Infrastructure has no authority.** A network ID is the public key of a network key kept offline as a recovery phrase. It appoints admin devices, which sign member certificates. Nodes that coordinate or relay for you cannot add a device to your network, cannot read your traffic, and register you only under anonymous identifiers that change daily and that only members can compute. Compared with EasyTier, which is the closest project in spirit, this replaces a shared network secret with per-device keys and admin approval: a leaked invite still needs an admin to check the fingerprint, and a removed device can be locked out without re-keying everyone by hand.
3. **A volunteer network that grows with its users.** Devices that are publicly reachable become public nodes after an hour of stable operation (with clear notice and a one-click opt-out). Devices behind address-restricted NATs can also relay, after being introduced by a public node. Once there are many nodes, devices find each other through a self-built Kademlia-style DHT instead of any fixed server.
4. **QUIC end to end.** One QUIC connection per device pair carries everything. Where UDP is blocked, the same QUIC packets are carried over TCP on the same port.

### When you should choose something else

- **You need an iOS client today.** Tailscale, ZeroTier, NetBird and EasyTier all have one; OpenFarLink does not yet.
- **You need a mature, widely deployed product** with commercial support, SSO, audit logs or device posture checks. Tailscale and NetBird are built for this.
- **You need layer 2** (Ethernet frames, non-IP protocols, bridging). ZeroTier emulates Ethernet; OpenFarLink only carries IP.
- **You already run infrastructure and want everything on it**, with no involvement of anyone else's nodes. Headscale and Nebula fit well; OpenFarLink can do this too (use only your own nodes), but it is far less proven.

## How it works

```mermaid
flowchart LR
  A["Device A"] -->|"1. direct, after hole punching"| B["Device B"]
  A -.->|"2. relayed by one of your own devices"| M["Your device"] -.-> B
  A -.->|"3. relayed by a public node"| P["Public node"] -.-> B
  A -.->|"4. relayed by an introduced home device"| R["Device behind NAT"] -.-> B
```

- **Finding each other.** Each device stays connected to two or three helper nodes, preferring its own network's devices, then public nodes spread across different address ranges. There it registers only anonymous identifiers, `HMAC(addressing key, device key ‖ date)`. Peers look for each other via shared helpers, signed presence records, a hash ranking over known nodes, and finally the DHT.
- **Connecting.** Coordination messages are end-to-end encrypted and signed; helpers pass them along without being able to read them. Both sides then probe each other's candidate addresses at the same time. If that fails, both present the same random ticket to a relay, which only forwards between two parties holding matching tickets, so it cannot be used as an open proxy.
- **Choosing a relay.** Both sides exchange the relays they can use together with their round-trip times, and pick the one with the lowest combined latency. Public nodes can restrict themselves to forwarding within a region.
- **Telling who can help.** A device checks whether it can be reached from the internet by having a node call it back from a new port, and having an ordinary third device call it back from an IP it has never contacted. Only devices that pass both become public nodes. Those that only pass the first (address-restricted NAT with stable port mapping) relay after an introduction.

The full design, including the reasoning behind each decision, is in the [design document](docs/DESIGN.md) (in Chinese).

## Security model

| Party | Can | Cannot |
|---|---|---|
| A public node coordinating for you | See your IP address, when you are online, and which devices connect to each other | Read traffic, learn device names or network membership, add devices to your network |
| A relay | See both IP addresses and traffic volume; drop or delay packets | Read or modify traffic; impersonate either side |
| A leaked ordinary invite | Request to join | Join without an admin checking the fingerprint and approving |
| A stolen admin device | Add and remove ordinary members until revoked | Appoint or revoke admins: only the network key, held as an offline recovery phrase, can |

- Cryptography is standard only: TLS 1.3 (via QUIC), Ed25519, HPKE, HMAC-SHA256. Nothing is home-made.
- Device keys are generated locally and never leave the device. There is no web console and no password to phish.
- Access rules are enforced by the receiving device, so a misbehaving sender cannot bypass them.
- If a TUN-mode proxy or full-tunnel VPN is running on the computer, OpenFarLink bypasses it: nodes and peers see your real public IP address, and the VPN's kill switch does not cover OpenFarLink.
- If metadata exposure to public nodes concerns you, turn off public nodes for a network and use only your own nodes.

See section 10 of the design document for the full threat table, including known residual risks.

## Getting started

### Windows

Download `OpenFarLink-<version>-windows-x86_64-setup.exe` from [Releases](https://github.com/ksamwang/OpenFarLink/releases) and run it as administrator. It installs the background service, the `ofl` command line and the desktop app, adds the firewall rules, and starts the app in the tray at login. The app is available in English and Chinese.

If you only want the command line, download the `windows-x86_64.zip` from the same page, unpack it and run `ofld install` as administrator.

### Linux

Download the `linux-*.tar.gz` for your architecture (x86_64 or aarch64) from [Releases](https://github.com/ksamwang/OpenFarLink/releases), unpack it and install the service as root. The programs only need glibc 2.17 or later, so they run on common distributions. You can also [build from source](#building-from-source).

```sh
tar xzf openfarlink-<version>-linux-x86_64.tar.gz
cd openfarlink-<version>-linux-x86_64
sudo ./ofld install
```

This registers a systemd service and copies the programs into place. Members of the `openfarlink` group can use `ofl` without root.

### macOS

Download one of these from [Releases](https://github.com/ksamwang/OpenFarLink/releases). Both contain the desktop app, the background service and the command line, for Apple silicon and Intel:

- `macos-universal.pkg` installs everything in one step and then opens the app.
- `macos-universal.dmg`: drag the app to Applications. It asks for your password when first opened, to install the background service.

The app is not signed or notarised by Apple, so macOS blocks it the first time. Choose "Open Anyway" in System Settings → Privacy & Security.

### Android

Requires Android 10 or later on a 64-bit ARM phone. Download `android-arm64.apk` from [Releases](https://github.com/ksamwang/OpenFarLink/releases) and allow the installation when prompted. Open the app, then scan the invite QR code shown on an admin device or enter a pairing code to join. A phone can only use one VPN app at a time, so other VPNs disconnect while OpenFarLink is running.

### Create a network and add devices

On the first device, create a network and an invite:

```sh
ofl create home
ofl invite
```

On another device, join with the invite link, then approve it on the first device after checking that the fingerprints match:

```sh
ofl join "<invite link>"     # on the new device
ofl approve <fingerprint>    # on the first device
```

If the new device is right next to you, it's simpler: run `ofl invite --code` on the first device to show a 10-digit pairing code, then run `ofl join <code>` on the new device. No fingerprint check is needed. The two devices must be on the same local network, or both able to reach public nodes.

`ofl status` shows every device's virtual IP, name and current path (direct, relayed and through whom). The desktop app offers the same operations.

Other things to try:

```sh
ofl rule add --from @alice --to nas --proto tcp --port 22,445   # allow alice's devices to reach the NAS
ofl share 192.168.1.0/24                                       # offer this device's LAN to the network
ofl --help
```

## Running a public node

A machine with a public IP can help everyone's devices connect, including yours:

```sh
sudo ./ofld install --public-only
```

Allow **UDP 27272**, **UDP 27273** and **TCP 27272** through the firewall. You can cap monthly relay traffic and per-session bandwidth, and restrict relaying to a region by placing a `region.txt` of address ranges in the state directory. You can also run it in a container; host networking is recommended so that UDP source ports are not rewritten:

```sh
docker run -d --name openfarlink --restart unless-stopped --network host \
  -v openfarlink:/var/lib/openfarlink ghcr.io/ksamwang/openfarlink
```

The image is built from [docker/Dockerfile](docker/Dockerfile).

The project runs four seed nodes (Los Angeles, Hong Kong, Yiwu and Hangzhou) that are built into the program. The more people run public nodes, the faster and more resilient the network becomes.

## Building from source

Requires Rust 1.91 or later and a C compiler.

```sh
cargo build --release -p ofl-daemon -p ofl-cli
```

This produces `ofld` (background service) and `ofl` (command line) in `target/release`. On Windows, also put Wintun next to them: `python scripts/wintun.py target/release`. The desktop app is built separately; see [gui/README.md](gui/README.md). For Linux binaries that run on older distributions, see the notes in [docs/TESTING.md](docs/TESTING.md).

The workspace is split into small crates:

| Crate | Purpose |
|---|---|
| `ofl-identity` | Keys, network records, certificates, invites |
| `ofl-transport` | QUIC over shared UDP sockets, relay paths, TCP fallback |
| `ofl-nat` | NAT classification and hole punching |
| `ofl-proto` | Wire messages between devices and nodes |
| `ofl-assist` | What a node offers others: coordination, address probing, relaying, reachability checks |
| `ofl-discovery`, `ofl-dht` | Public node directory and the DHT |
| `ofl-net` | Virtual network interface and local DNS |
| `ofl-node` | Ties everything together for one device |
| `ofl-service` | Request handling and status reporting, shared by desktop and Android |
| `ofl-daemon`, `ofl-cli`, `ofl-api` | Background service, command line and the local API between them |

## Status and roadmap

| Area | Status |
|---|---|
| Own nodes, direct connections, relaying, membership | Done |
| Names, access control, subnet routing, LAN discovery, desktop app | Done |
| Public nodes, relaying for strangers, DHT | Done; DHT verified on the real network with five public nodes |
| Classifying reachability, relaying by introduced devices | Done; the latter verified only in simulation so far |
| Working alongside TUN proxies | Done; not yet verified on a real Mac |
| macOS | Done; sharing the local network is not supported yet |
| Android | First version available; device names and approving new devices on the phone are not supported yet |
| iOS | Planned |

Connection scenarios are tested end to end in a network simulator built on Linux network namespaces, covering stable and symmetric port mapping, unfiltered, address-restricted and port-restricted NATs, router port mapping, packet loss, small MTUs, sleep, power loss, switching networks and TUN proxies. See [docs/TESTING.md](docs/TESTING.md).

## Documentation

- [Design document](docs/DESIGN.md): architecture, hole punching, identity and membership, relaying, security (Chinese)
- [Testing guide](docs/TESTING.md): automated tests, NAT simulation, real-network tests (Chinese)
- [Desktop app](gui/README.md): building the app and the Windows and macOS installers (Chinese)
- [Android app](android/README.md): building the app (Chinese)

## Contributing

Issues for design discussion and bug reports are welcome, in English or Chinese. Please open an issue before starting on a large change.

- [Contributing guide](CONTRIBUTING.md): development setup, checks before submitting, code style and pull requests
- [Code of Conduct](CODE_OF_CONDUCT.md)
- [Security policy](SECURITY.md): report vulnerabilities privately, not in public issues

## License

Licensed under either of

- [Apache License, Version 2.0](LICENSE-APACHE)
- [MIT License](LICENSE-MIT)

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this project by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
