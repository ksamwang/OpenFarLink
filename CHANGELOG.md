# 更新说明 / Changelog

每个版本的说明分中英文两部分。发布流程取对应版本一节作为 GitHub Release 的说明。

## 未发布

**修正**：

- 切换网络后，一方已恢复直连，另一方有时仍一直经转发发送，延迟偏高。由发起连接的一方通知，两台设备都更新后才能完全避免。
- 切换网络后，不再因混用旧的公网地址而误判为“双方的 NAT 都难以打洞”，恢复直连不再偶尔拖到半分钟左右。

---

**Fixed**:

- After switching networks, one device could return to a direct connection while the other kept sending through a relay, with higher latency. The connecting side sends the notice, so both devices need this version to avoid it completely.
- After switching networks, outdated public addresses no longer cause a false "both NATs are hard to punch" verdict, which could delay the direct connection by about half a minute.

## v0.4.0

**新功能**：

- **自动绕过 TUN 模式的代理**：电脑开启 Clash、sing-box、v2ray 等的 TUN 模式时，直接使用物理网卡通信，打洞得到的是真实的公网地址，延迟不再受代理影响，也不消耗代理流量。物理网卡走不通时自动改经代理，恢复后切回。`ofl status` 和界面会显示当前的情况。
  注意：协助节点和对方设备因此会看到你真实的公网 IP，其他 VPN 的“断网保护”也不覆盖本程序。

**修正**：

- 经代理上网时，不再把代理服务器的地址当作本机的公网地址公布，也不会因此成为公共节点。
- 网络正常时，不再把备用的转发路径误判为中断。双方都需要更新。

与 v0.3.0 的设备可以互通。绕过代理在 macOS 上还没有在真机测试过。

---

**New**:

- **TUN-mode proxies are bypassed automatically.** When Clash, sing-box, v2ray or similar runs in TUN mode on the computer, OpenFarLink now uses the physical network adapter directly. Hole punching sees your real public address, latency no longer depends on the proxy, and no proxy traffic is used. If the physical adapter cannot get through, it falls back to the proxy and switches back later. `ofl status` and the app show which one is in use.
  Note: coordinating nodes and your peers therefore see your real public IP address, and another VPN's kill switch does not cover OpenFarLink.

**Fixed**:

- When traffic goes through a proxy, the proxy server's address is no longer announced as this device's public address, and the device no longer becomes a public node because of it.
- The standby relay path is no longer reported as down while the network is fine. Both devices need this version.

Works with devices running v0.3.0. Bypassing proxies has not been tested on a real Mac yet.

## v0.3.0

**新平台**：

- **Android**：首个手机版，需要 Android 10 以上、64 位 ARM 处理器。扫码、邀请链接或配对短码加入网络；支持同时加入多个网络、访问其他成员共享的局域网、快捷开关和始终开启的 VPN。锁屏后保持连接。暂不支持用设备名访问，也不能在手机上创建和管理网络。
- **macOS**：桌面程序、后台服务和命令行，同时支持 Apple 芯片和 Intel 芯片。`.pkg` 一键安装，`.dmg` 拖入“应用程序”后首次打开时安装后台服务。程序没有经过 Apple 签名和公证，首次打开时须在“系统设置 → 隐私与安全性”中点“仍要打开”。暂不支持共享所在的局域网。Intel 版还没有在真机上测试过。感谢 @JeremyLiaoZY 完成 macOS 移植。

**改进**：

- 设备列表和设备详情中，设备名和虚拟 IP 后面增加复制图标。

**安全和稳定性**：

- 伪造来源的大量握手不再使真实设备连不进来；未通过验证的连接断开后不再残留任务。
- 陌生人不能再借验证身份之机写入大量网络记录，也不会在验证前得到本机的设备名和虚拟 IP。
- 为陌生人协调和转发时，限制单个来源可用的速率、流量、通道和信箱空间。每月协调流量用完后，进入新周期会自动恢复服务，此前会一直拒绝。
- 修改网络失败时完整撤销，不再留下一半的改动；自动续签失败后不再持续占用 CPU。
- 已在网络中的设备再次使用邀请时，不再丢失尚未备份的恢复密钥；删除恢复密钥失败时会提示。
- 同时修改设置或访问规则时，不再互相覆盖。
- 子网路由添加失败后自动重试，虚拟网卡重建后重新添加。其他成员发布的公网网段不再添加路由。
- 修正网络名、设备名自动加后缀后仍可能重复的问题。
- 本机局域网使用 10.0.0.0/8 时，创建网络不再卡住。

与 v0.2.0 的设备可以互通。

---

**New platforms**:

- **Android**: the first mobile app, for Android 10 or later on 64-bit ARM. Join a network by QR code, invite link or pairing code; use several networks at once, reach LANs shared by other members, and use the quick settings tile and always-on VPN. It stays connected while the screen is locked. Device names do not work on the phone yet, and networks cannot be created or managed from it.
- **macOS**: desktop app, background service and command line, for both Apple silicon and Intel. The `.pkg` installs everything in one step; with the `.dmg`, drag the app to Applications and it installs the service when first opened. The app is not signed or notarised by Apple, so the first time you must choose "Open Anyway" in System Settings → Privacy & Security. Sharing the local network is not supported yet, and the Intel version has not been tested on real hardware. Thanks to @JeremyLiaoZY for the macOS port.

**Improved**:

- Copy icons next to device names and virtual IPs, in the device list and on the device page.

**Security and reliability**:

- Floods of handshakes with forged sources no longer keep real devices out, and connections that fail verification no longer leave tasks behind.
- Strangers can no longer write large numbers of network records while proving their identity, and no longer learn this device's name and virtual IP before doing so.
- When helping strangers, the rate, traffic, channels and mailbox space available to a single source are limited. After the monthly coordination quota runs out, service now resumes in the next period; previously it stayed refused.
- Failed network changes are undone completely instead of being half applied, and a failed automatic renewal no longer keeps the CPU busy.
- Using an invite again on a device already in the network no longer loses a recovery key that has not been backed up. Failure to delete the recovery key is now reported.
- Simultaneous changes to settings or access rules no longer overwrite each other.
- Subnet routes are retried after a failure and added again after the virtual adapter is recreated. Public address ranges shared by other members are no longer routed.
- Automatically numbered network and device names can no longer collide.
- Creating a network no longer hangs when the local network uses 10.0.0.0/8.

Devices on v0.3.0 work with devices on v0.2.0.

## v0.2.0

**新功能**：

- **配对短码**：新设备在手边时，在管理员设备上生成 10 位数字（界面中“邀请设备”→“用短码添加”，或 `ofl invite --code`），在新设备上输入即可加入，无需核对指纹。经种子节点或局域网交换消息，没有任何节点时也能在同一局域网中完成。输错一次，短码即作废。
- **在界面中备份恢复短语**：提醒可以暂时关闭；创建网络后可直接输入核对并确认备份。新增 `ofl backup`，显示恢复短语后清屏，再输入一遍核对。确认备份不再需要管理员权限，因为须提供恢复短语本身。

**改进**：

- 重新设计桌面界面：侧栏显示各网络的在线设备数；待批准的申请集中显示；设备列表直接显示直连、转发及延迟；本机页先给出状态概览，设置改用开关。

与 v0.1.0 的设备可以互通，配对短码需要双方都升级到 v0.2.0。

---

**New**:

- **Pairing codes**: when the new device is at hand, create a 10-digit code on an administrator's device ("Invite device" → "Add with a code" in the app, or `ofl invite --code`) and enter it on the new device to join, with no fingerprint to check. Messages go through seed nodes or the local network, so it also works on a LAN with no nodes at all. One wrong guess invalidates the code.
- **Back up the recovery phrase in the app**: the reminder can be put off, and right after creating a network you can type the phrase back to confirm the backup. New `ofl backup` shows the phrase, clears the screen and asks you to type it back. Confirming no longer needs administrator rights, since it requires the phrase itself.

**Improved**:

- Redesigned desktop app: the sidebar shows how many devices are online in each network, pending requests are gathered in one place, the device list shows direct or relayed connections with latency, and the device page opens with a status overview and uses switches for settings.

Devices on v0.2.0 work with devices on v0.1.0; pairing codes need both devices on v0.2.0.

## v0.1.0

首个公开版本。

**下载**：Windows 安装程序（含界面，中英文）、Windows 命令行压缩包、Linux x86_64 和 aarch64 压缩包（glibc 2.17 以上），以及公共节点的容器镜像 `ghcr.io/ksamwang/openfarlink`。各文件的 SHA-256 见 `SHA256SUMS`。

**主要功能**：

- 把自己的设备组成一个虚拟局域网，设备之间经 QUIC 端到端加密，能直连时直连。
- 不需要账号。网络由管理员设备签名的记录定义，用邀请链接加入，核对指纹后批准。
- 打洞、端口映射（UPnP、NAT-PMP、PCP）、IPv6；UDP 被封锁时经 TCP 连接节点。
- 无法直连时，经自己的设备、公共节点，或经介绍连入的 NAT 后设备转发。
- 寻址经自己的节点、公共节点或 DHT，节点只看到匿名标识。
- 按设备和端口的访问规则、共享所在局域网、端口转发、设备名解析。
- 有公网地址的设备默认协助其他用户，首次运行时告知，可一键关闭并设流量上限。

**已知限制**：只支持 Windows 和 Linux，还没有 macOS、Android 和 iOS 版本；没有自动更新。

---

First public release.

**Downloads**: Windows installer (with the desktop app, English and Chinese), Windows command-line zip, Linux x86_64 and aarch64 tarballs (glibc 2.17 or later), and the public node container image `ghcr.io/ksamwang/openfarlink`. SHA-256 sums are in `SHA256SUMS`.

**Highlights**:

- Joins your own devices into one virtual LAN, end-to-end encrypted over QUIC, connecting directly whenever possible.
- No accounts. A network is defined by records signed by its administrator devices; devices join with an invitation link and are approved after comparing fingerprints.
- Hole punching, port mapping (UPnP, NAT-PMP, PCP) and IPv6; falls back to TCP to reach nodes when UDP is blocked.
- When a direct connection is impossible, traffic is relayed by your own devices, public nodes, or devices behind NAT that can be reached through an introduction.
- Peers are found through your own nodes, public nodes or a DHT; nodes only see anonymous tokens.
- Per-device and per-port access rules, LAN sharing, port forwarding and device name resolution.
- Devices with a public address help other users by default; this is explained on first run and can be turned off or capped.

**Known limitations**: Windows and Linux only, with no macOS, Android or iOS version yet; no automatic updates.
