# 测试指南

## 自动测试

```text
cargo test --workspace
```

在本机回环上运行多个节点，不需要管理员权限。覆盖连接与切换、加入与移除成员、冒充与伪造、记录合并、公共节点协助等。

## 网络模拟

```text
cargo build --release -p ofl-daemon -p ofl-cli
sudo python3 tests/netsim/netsim.py target/release
```

需要 Linux（WSL2 可用）、root 和 Python 3.12 以上。模拟的 NAT 可选映射方式（稳定、变化、按规律递增）和过滤方式（按地址和端口、只按地址、不过滤）。脚本在隔离的网络命名空间中运行真实的 `ofld`、`ofl` 和虚拟网卡，不改动主机网络，结束后自动清理。可在命令末尾指定场景名，只运行部分场景。全部运行约需 15 分钟。

| 场景 | 验证内容 |
|---|---|
| `stable_stable` | 双方均为稳定映射，直接打通 |
| `varying_stable` | 一方为变化映射，通过端口碰撞打通 |
| `varying_varying` | 双方均为变化映射，经节点转发 |
| `regular_ports` | 双方均为变化映射但端口递增，通过端口预测打通 |
| `lossy` | 5% 丢包下建立直连 |
| `failover` | 直连中断后转发、恢复后切回，TCP 连接不断开 |
| `two_networks` | 四台设备、两个网络，一台同时加入两者，网络互相隔离 |
| `coordinated_by_member` | 停掉公网节点后，经同网络设备协调建立直连 |
| `relayed_by_member` | 经同网络设备转发，可以直连后自动切回 |
| `port_mapping` | 难以打洞时，通过路由器的端口映射直连 |
| `local_network` | 没有任何节点且地址已变化，靠局域网发现重新连接 |
| `public_nodes` | 不指定自己的节点，只靠公共节点组网 |
| `introduced_relay` | 只按 IP 过滤的设备经公共节点介绍，为两台对称 NAT 之后的设备转发 |
| `callback_retry` | 第三方与请求者有过联系时回答不适合，节点改请其他设备 |
| `pair_code` | 不同 NAT 之后的两台设备经种子节点的信箱用短码配对；输错口令使短码作废 |
| `pair_code_lan` | 没有任何节点，同一局域网的两台设备经组播用短码配对 |
| `reach_classes` | 按 NAT 的映射和过滤方式分出可达、可介绍和只能向外连接三类，第三方回连由普通设备完成 |
| `switch_network` | 切换到另一个网络，TCP 连接不断开 |
| `switch_both` | 两台设备先后换网，双方都很快恢复直连，不误判为对称 NAT |
| `sleeping` | 休眠后醒来，自动恢复直连 |
| `proxy_bypass` | 开启 TUN 代理后仍经物理网卡直连；物理网卡中断时改经代理，恢复后切回，TCP 连接不断开 |
| `proxy_at_start` | 启动时代理已开启，域名解析为假 IP：连上种子节点，并向物理网络的路由器申请端口映射 |
| `proxy_second_lan` | 绕过代理时，仍能经第二块网卡与其局域网中的设备直连 |
| `small_mtu` | 路径只能通过 1280 字节的包 |
| `private` | 抓包和公网节点的日志中，没有设备名、网络名和网络 ID |
| `restart` | 设备突然断电后重启，自动恢复连接 |
| `idle_mapping` | NAT 很快清除空闲映射时保持连接 |
| `steady` | 网络正常时，空闲和低流量下不误判中断 |
| `names` | 用设备名查询其他设备的虚拟地址 |
| `recovery_backup` | `ofl backup` 显示恢复短语，输错时要求重新输入，核对一致后从本机删除 |
| `access_rules` | 默认拒绝时只放行规则允许的访问，本机发起连接的回包不受影响 |
| `subnet_routes` | 经发布设备访问其局域网中没有安装客户端的设备。主机没有 nft 和 iptables 时，只检查包能到达，不检查源地址转换 |
| `port_forward` | 本机端口经 QUIC 流转发到对方，并受访问规则约束 |
| `broadcast` | 开启后转发 mDNS 和列出端口的广播，未列出的端口不转发 |

模拟网络只传递 UDP，TCP 备用通道由 `ofl-node` 的 `falls_back_to_tcp_when_udp_is_blocked` 测试覆盖。

## 性能

```text
sudo python3 tests/netsim/bench.py target/release
```

用内核的 netem 限制带宽、延迟和丢包，测量吞吐量和满载时的延迟，并与不经虚拟网络的 TCP 对比。

## 真实网络

需要一台有公网 IP 的机器，以及两台处于不同网络的设备，例如家庭宽带和手机热点。以下命令均需管理员权限（Windows 在“以管理员身份运行”的终端中执行，Linux 和 macOS 使用 `sudo`）。`ofld` 和 `ofl` 须放在同一目录，在该目录中执行时，Windows 写作 `.\ofld`，Linux 和 macOS 写作 `./ofld`。

在别的机器上编译 Linux 版时，应限定 glibc 版本，否则旧系统会提示 `GLIBC_2.xx not found`。使用 [cargo-zigbuild](https://github.com/rust-cross/cargo-zigbuild)：

```text
cargo zigbuild --release --target x86_64-unknown-linux-gnu.2.17 -p ofl-daemon -p ofl-cli
```

### 1. 公网机器

安装为独立节点，它不加入网络，也不创建虚拟网卡。口令请换成自己的：

```text
ofld install --public-only
ofl set node-password <口令>
ofl set relay-members on
ofl status
```

公共节点默认使用端口 27272。在防火墙和云服务商的安全组中放行 **UDP 27272、UDP 27273 和 TCP 27272**。记下 `ofl status` 显示的节点 ID。确认可从公网访问后，节点自动参与 DHT，`ofl status` 中出现“参与 DHT”一行。

也可以用容器运行，见 [docker/Dockerfile](../docker/Dockerfile) 开头的说明。

`relay-members` 为持有口令的设备转发，默认关闭。首次运行 `ofl` 时会说明为陌生人协调和转发的默认设置：只关闭转发执行 `ofl set relay-strangers off`，全部关闭执行 `ofl set assist-strangers off`。为陌生人转发默认不限流量，可用 `relay-session-kbps`、`relay-total-kbps`、`relay-monthly-mb` 设定上限。

只为本地区转发时，在状态目录（Linux 为 `/var/lib/openfarlink`）放置 `region.txt`，每行一个网段（如 `1.0.1.0/24`）或“起始地址 数量”，然后重启服务。例如由 APNIC 的分配记录生成中国大陆的网段：

```text
curl -s https://ftp.apnic.net/stats/apnic/delegated-apnic-latest \
  | awk -F'|' '$2=="CN" && $3=="ipv4" {print $4, $5} $2=="CN" && $3=="ipv6" {print $4"/"$5}' \
  | sudo tee /var/lib/openfarlink/region.txt > /dev/null
sudo systemctl restart openfarlink
```

启动日志中会出现“只为本地区的陌生人转发，共 N 个网段”。

### 2. 第一台设备

```text
ofld install
ofl create home
ofl node add <节点 ID>@<公网 IP>:27272#<口令>
ofl invite
```

`create` 会显示 24 个单词的恢复短语，请离线抄写，再用 `ofl confirm-backup` 确认；也可以用 `ofl backup` 查看并核对。

### 3. 其他设备

```text
ofld install
ofl join "<邀请链接>"
```

回到第一台设备，用 `ofl status` 查看申请，与对方屏幕上的指纹核对一致后批准：

```text
ofl approve <指纹>
```

### 4. 检查结果

`ofl status` 显示每台设备的虚拟 IP，以及当前是直连还是转发。`ofl status -w` 持续刷新。然后 `ping` **对方的**虚拟 IP：往返时间若小于 1 毫秒，多半是 ping 了本机。

| 检查项 | 做法 |
|---|---|
| 远程桌面、SSH | 用虚拟 IP 连接，并确认对方已开启该服务 |
| 转发与切回 | 让双方难以直连，例如都使用手机热点 |
| 网络切换 | 保持 SSH 连接，从 Wi-Fi 换到有线 |
| 休眠唤醒 | 合上笔记本几分钟后再打开 |
| 移除成员 | 执行 `ofl member remove <设备名>`，对方应立即断开 |
| 设备名 | `ping <设备名>.<网络名>.ofl.internal`，并确认访问其他网站不受影响。macOS 上也可用 `dscacheutil -q host -a name <设备名>.<网络名>.ofl.internal`；`dig` 和 `nslookup` 不读取 `/etc/resolver`，不能用来检查 |
| 访问控制 | 在界面中改为按需开放后，只有放行的服务能访问；“为什么连不上”的结论与实际一致 |
| 子网路由 | 在 Linux 设备的界面或 `ofl share` 中共享所在网段，管理员批准后，从另一台设备访问该网段中的打印机或 NAS |
| 界面权限 | Windows 上在界面中关闭“为其他用户转发”，应弹出管理员确认，确认后生效、取消后不变 |
| 广播 | 开启后，在另一台设备上能发现对方局域网中的 mDNS 服务，或局域网游戏能互相看到 |
| UDP 被封锁 | 在只放行 TCP 的网络中加入并互访，节点的 TCP 端口与 UDP 端口相同 |

请记录双方的网络类型、最终路径和建立用时。

### 5. 查看日志

- Windows：`%ProgramData%\OpenFarLink\ofld.log`，需要管理员权限。
- Linux：`journalctl -u openfarlink`。
- macOS：`/Library/Application Support/OpenFarLink/ofld.log`，需要 `sudo`。

**日志含有公网 IP，公开前请先处理。邀请链接和恢复短语不要发给他人或贴到公开场合。**

### 6. 卸载

`ofld uninstall` 停止并删除服务，保留密钥和网络数据。再次 `install` 后继续使用原来的身份。macOS 上用安装包安装的，运行 `sudo /Applications/OpenFarLink.app/Contents/Resources/uninstall.sh`，它还会删除登录启动项。
