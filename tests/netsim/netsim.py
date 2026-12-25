#!/usr/bin/env python3
"""在隔离的网络命名空间中模拟公网和 NAT，验证 ofld 与 ofl 的端到端行为。

    sudo python3 tests/netsim/netsim.py <ofld 所在目录> [场景名...]

需要 root 和 Python 3.12 以上，不需要 nft 或 iptables，也不改动主机网络。
每台设备的默认路由指向一个 TUN，由本程序读取数据包、执行 NAT 并转交，
因此可以精确控制映射方式、延迟、丢包和中断。只转发 IPv4 UDP。

NAT 默认使用最严格的过滤：只接收曾经发送过的地址和端口。也可以只按地址过滤，或不过滤。
"""

import fcntl
import heapq
import ipaddress
import json
import os
import random
import re
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

TUNSETIFF, IFF_TUN, IFF_NO_PI = 0x400454CA, 0x0001, 0x1000
PASSWORD = "node-secret"


def sh(cmd):
    subprocess.run(cmd, shell=True, check=True)


def ns(name):
    return f"oflsim-{name}"


def in_ns(name, *cmd):
    return ["ip", "netns", "exec", ns(name), *cmd]


def open_tun(name, dev, ip, gateway=None):
    """在命名空间内创建 TUN，返回的描述符可在命名空间外使用。没有网关时不改动默认路由。"""
    home = os.open("/proc/self/ns/net", os.O_RDONLY)
    target = os.open(f"/var/run/netns/{ns(name)}", os.O_RDONLY)
    os.setns(target, os.CLONE_NEWNET)
    try:
        fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
        fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH", dev.encode(), IFF_TUN | IFF_NO_PI))
        sh(f"ip link set lo up && ip addr add {ip}/24 dev {dev} && ip link set {dev} mtu 1500 up")
        if gateway:
            sh(f"ip route replace default via {gateway} dev {dev} onlink")
    finally:
        os.setns(home, os.CLONE_NEWNET)
        os.close(home)
        os.close(target)
    return fd


def open_router(name, dev, ip, gateway):
    """经另一个命名空间中的路由器上网，设备上看到的是普通以太网卡，而不是 TUN。"""
    router = f"{name}-gw"
    here, there = ns(name), ns(router)
    sh(f"ip netns add {there}")
    # 路由器自身的地址不会用到
    fd = open_tun(router, "up0", "10.255.255.2", "10.255.255.1")
    sh(f"ip -n {here} link set lo up && ip -n {here} link add {dev} type veth peer name lan0 netns {there} "
       f"&& ip -n {there} link set lan0 up && ip -n {there} route add {ip}/32 dev lan0 "
       f"&& ip netns exec {there} sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.lan0.proxy_arp=1 "
       f"&& ip -n {here} addr add {ip}/24 dev {dev} && ip -n {here} link set {dev} up "
       f"&& ip -n {here} route add default via {gateway}")
    return fd


def dns_answer(query, ip):
    """对 A 查询回答 ip，其他类型没有记录。"""
    end = query.index(b"\0", 12) + 5
    found = ip is not None and query[end - 4:end - 2] == b"\0\1"
    head = query[:2] + struct.pack("!5H", 0x8180, 1, int(found), 0, 0)
    record = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(ip) if found else b""
    return head + query[12:end] + record


def checksum(header):
    total = sum(struct.unpack("!10H", header))
    total = (total & 0xFFFF) + (total >> 16)
    return ~(total + (total >> 16)) & 0xFFFF


def dns_name(name):
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"


def udp(src, dst, data):
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28 + len(data), 0, 0, 64, 17, 0,
                       socket.inet_aton(src[0]), socket.inet_aton(dst[0]))
    head = head[:10] + struct.pack("!H", checksum(head)) + head[12:]
    return head + struct.pack("!HHHH", src[1], dst[1], 8 + len(data), 0) + data


class Nat:
    """mapping：stable 为稳定映射，varying 为无规律的变化映射，整数为每次新建映射时端口的增量。
    filtering：port 只接收发送过的地址和端口，address 只要求发送过该地址，none 不过滤。"""

    def __init__(self, public, mapping="stable", portmap=False, filtering="port"):
        self.public, self.mapping, self.portmap, self.filtering = public, mapping, portmap, filtering
        self.lifetime = None
        self.reset()

    def reset(self):
        self.out, self.back, self.allowed, self.mapped = {}, {}, set(), {}
        self.used = {}
        self.next = random.randint(20000, 50000)

    def outbound(self, src, dst):
        for external, (inner, _) in self.mapped.items():
            if inner == src:
                return (self.public, external)
        self.expire()
        stable = self.mapping == "stable"
        key = (src, None if stable else dst)
        if key not in self.out:
            port = src[1]
            while not stable or port in self.back:
                if isinstance(self.mapping, int):
                    # 偶尔有其他流量占用端口
                    self.next += self.mapping * random.choice([1] * 9 + [2])
                    port = self.next
                else:
                    port = random.randint(1024, 65535)
                if port not in self.back:
                    break
            self.out[key], self.back[port] = port, src
        port = self.out[key]
        self.used[port] = time.monotonic()
        self.allowed.add((port, dst))
        return (self.public, port)

    def expire(self):
        if self.lifetime is None:
            return
        for port in [p for p, t in self.used.items() if time.monotonic() - t > self.lifetime]:
            del self.used[port], self.back[port]
            self.out = {k: p for k, p in self.out.items() if p != port}
            self.allowed = {a for a in self.allowed if a[0] != port}

    def inbound(self, src, port):
        self.expire()
        if port in self.mapped:
            return self.mapped[port][0]
        if self.filtering == "none":
            passed = port in self.back
        elif self.filtering == "address":
            passed = any(p == port and d[0] == src[0] for p, d in self.allowed)
        else:
            passed = (port, src) in self.allowed
        return self.back.get(port) if passed else None

    def pmp(self, src, data):
        """NAT-PMP（RFC 6886）：查询公网地址，以及映射 UDP 端口。"""
        if data[:2] == b"\0\0":
            return struct.pack("!BBHI4s", 0, 128, 0, 1, socket.inet_aton(self.public))
        if len(data) >= 12 and data[:2] == b"\0\1":
            inner, wanted, life = struct.unpack("!HHI", data[4:12])
            external = wanted or 40000
            if life == 0:
                self.mapped = {e: v for e, v in self.mapped.items() if v[0] != (src[0], inner)}
            else:
                self.mapped[external] = ((src[0], inner), life)
            return struct.pack("!BBHIHHI", 0, 129, 0, 1, inner, external, life)
        return None


class Host:
    """nat 为空表示直接位于公网。lan 相同的设备处于同一局域网。"""

    def __init__(self, ip, nat=None, lan=None, router=False):
        self.ip, self.nat, self.lan, self.router = ip, nat, lan, router
        self.gateway = ip.rsplit(".", 1)[0] + ".1"
        # 上网是否中断，以及发往公网的包数
        self.down, self.sent = False, 0


class Proxy(Host):
    """TUN 模式的代理：策略路由把流量引入虚拟网卡，再从另一个允许任何人连入的公网地址发出。"""

    FAKE = "198.18.0.9"

    def __init__(self, public):
        super().__init__("172.19.0.1", Nat(public, filtering="none"))
        # 用假 IP 发起的会话，回包也要换成假 IP
        self.faked = set()


class Internet(threading.Thread):
    def __init__(self, hosts, delay=0.015, loss=0.0, mtu=1500):
        super().__init__(daemon=True)
        self.delay, self.loss, self.mtu, self.running = delay, loss, mtu, True
        self.blocked, self.capture, self.lock = set(), None, threading.Lock()
        self.links, self.names = {}, {}
        for name, host in hosts.items():
            self.attach(name, host, "wan0")
        self.traffic = {}

    def attach(self, name, host, dev):
        if isinstance(host, Proxy):
            fd = open_tun(name, dev, host.ip)
            run = f"ip -n {ns(name)}"
            sh(f"{run} route add default dev {dev} table 2022 && ({run} rule | grep -q 2022 || "
               f"({run} rule add pref 9000 lookup main suppress_prefixlength 0 && {run} rule add pref 9001 lookup 2022))")
        elif host.router:
            fd = open_router(name, dev, host.ip, host.gateway)
        else:
            fd = open_tun(name, dev, host.ip, None if host.lan and not host.nat else host.gateway)
        with self.lock:
            self.links[fd] = (name, host)

    def detach(self, name, host):
        with self.lock:
            for fd in [fd for fd, (n, h) in self.links.items() if n == name and h is host]:
                del self.links[fd]
                os.close(fd)

    def block(self, a, b, blocked=True):
        pair = frozenset((a, b))
        self.blocked.add(pair) if blocked else self.blocked.discard(pair)

    def run(self):
        queue, n = [], 0
        while self.running:
            wait = max(0, queue[0][0] - time.monotonic()) if queue else 0.1
            with self.lock:
                links = dict(self.links)
            try:
                ready = select.select(list(links), [], [], min(wait, 0.1))[0]
            except (OSError, ValueError):
                continue
            for fd in ready:
                for _ in range(64):
                    try:
                        packet = os.read(fd, 65536)
                    except OSError:
                        break
                    for delay, target, out in self.route(links, fd, packet):
                        if random.random() >= self.loss:
                            n += 1
                            heapq.heappush(queue, (time.monotonic() + delay, n, target, out))
            while queue and queue[0][0] <= time.monotonic():
                _, _, fd, packet = heapq.heappop(queue)
                try:
                    os.write(fd, packet)
                except OSError:
                    pass
        for fd in list(self.links):
            os.close(fd)

    def route(self, links, fd, p):
        if not 28 <= len(p) <= self.mtu or p[0] != 0x45 or p[9] != 17:
            return []
        name, host = links[fd]
        src = (socket.inet_ntoa(p[12:16]), int.from_bytes(p[20:22]))
        dst = (socket.inet_ntoa(p[16:20]), int.from_bytes(p[22:24]))
        data = bytes(p[28:])
        if self.capture is not None:
            self.capture.append((name, src, dst, data))
        # 同一局域网内直接到达，包括组播。转发其他网段的包时源地址不是本机
        if host.lan:
            near = [(f, n) for f, (n, h) in links.items() if h.lan == host.lan and f != fd]
            multicast = 224 <= int(dst[0].split(".")[0]) < 240
            hits = [(0.001, f, bytes(p)) for f, n in near
                    if (multicast or links[f][1].ip == dst[0]) and frozenset((n, name)) not in self.blocked]
            if hits or multicast:
                return hits
        if src[0] != host.ip or host.down or host.lan and not host.nat:
            return []
        if dst == ("172.19.0.2" if isinstance(host, Proxy) else host.gateway, 53):
            ip = next((ip for n, ip in self.names.items() if data[12:].startswith(dns_name(n))), None)
            ip = host.FAKE if ip and isinstance(host, Proxy) else ip
            return [(0.001, fd, udp(dst, src, dns_answer(data, ip)))]
        # 发往对方私有地址的探测包按系统路由走，不计入
        host.sent += not dst[0].startswith("192.168.")
        if isinstance(host, Proxy) and dst[0] == host.FAKE:
            dst = (next(iter(self.names.values())), dst[1])
            host.faked.add((src, dst))
        if dst == (host.gateway, 5351) and host.nat and host.nat.portmap:
            reply = host.nat.pmp(src, data)
            return [(0.001, fd, udp(dst, src, reply))] if reply else []
        if host.nat:
            src = host.nat.outbound(src, dst)
        for f, (n, h) in links.items():
            if (h.nat.public if h.nat else h.ip) != dst[0] or h.down:
                continue
            to = h.nat.inbound(src, dst[1]) if h.nat else dst
            if to is None or to[0] != h.ip or frozenset((n, name)) in self.blocked:
                continue
            pair = frozenset((n, name))
            self.traffic[pair] = self.traffic.get(pair, 0) + 1
            if isinstance(h, Proxy) and (to, src) in h.faked:
                src = (h.FAKE, src[1])
            return [(self.delay, f, udp(src, to, data))]
        return []


def home(i, mapping="stable", **nat):
    return Host(f"192.168.{i}.2", Nat(f"198.51.100.{i}", mapping, **nat))


class Lab:
    """默认有一个公网节点 helper，凭口令使用。"""

    def __init__(self, bins, *, public=None, relay=True, settings=None, args=None, plain=None, **kw):
        """plain 中的主机不运行 OpenFarLink。"""
        net = {k: kw.pop(k) for k in ("delay", "loss", "mtu") if k in kw}
        self.bins, self.devices, self.relay = bins, kw, relay
        self.public = {"helper": Host("203.0.113.10")} if public is None else public
        self.net_args, self.settings, self.args = net, settings or {}, args or {}
        self.procs, self.hosts = {}, self.public | self.devices | (plain or {})

    def __enter__(self):
        self.dir = tempfile.TemporaryDirectory()
        try:
            for name in self.hosts:
                sh(f"ip netns add {ns(name)}")
            self.net = self.connect()
            self.net.start()
            for name in self.public | self.devices:
                self.start(name)
            if "helper" in self.public:
                self.ofl("helper", "set", "node-password", PASSWORD)
                self.ofl("helper", "set", "relay-members", "on" if self.relay else "off")
        except BaseException:
            self.__exit__(True)
            raise
        return self

    def connect(self):
        return Internet(self.hosts, **self.net_args)

    def __exit__(self, kind, *_):
        for p in self.procs.values():
            p.terminate()
        for p in self.procs.values():
            p.wait()
        self.net.running = False
        self.net.join()
        for name in self.hosts:
            subprocess.run(["ip", "netns", "del", ns(name)], check=False)
            if self.hosts[name].router:
                subprocess.run(["ip", "netns", "del", ns(name + "-gw")], check=False)
            shutil.rmtree(f"/etc/netns/{ns(name)}", ignore_errors=True)
        if kind:
            for name in self.hosts:
                print(f"--- {name} 日志\n{self.log(name)}")
        self.dir.cleanup()

    def path(self, name):
        return os.path.join(self.dir.name, name)

    def start(self, name):
        """已有状态时相当于重启。"""
        host = self.hosts[name]
        # 命名空间中的 resolvectl 会改到主机的 DNS 设置
        args = ["--state-dir", self.path(name), "--socket", self.path(name + ".sock"), "--no-ipv6", "--no-dns-config"]
        args += ["--public-only", "--port", "7000"] if name in self.public else []
        args += self.args.get(name, [])
        # 测试地址属于保留网段，需要显式允许；也不连接真实的种子节点
        args += ["--allow-private", "--no-builtin-seeds", "--ignore-power"]
        log = open(self.path(name + ".log"), "a")
        env = os.environ | {"NO_COLOR": "1"}
        os.makedirs(self.path(name), exist_ok=True)
        settings = os.path.join(self.path(name), "settings.json")
        if not os.path.exists(settings):
            values = {"device_name": f"device-{name}", "assist_strangers": False} | self.settings.get(name, {})
            with open(settings, "w") as f:
                json.dump(values, f)
        self.procs[name] = subprocess.Popen(
            in_ns(name, os.path.join(self.bins, "ofld"), "run", *args), stdout=log, stderr=log, env=env)
        self.until(f"{name} 启动", 10, lambda: os.path.exists(self.path(name + ".sock")))
        assert host

    def stop(self, name):
        p = self.procs.pop(name)
        p.terminate()
        p.wait()

    def log(self, name):
        try:
            with open(self.path(name + ".log")) as f:
                return f.read()
        except FileNotFoundError:
            return ""

    def ofl(self, name, *args, ok=True, stdin=None):
        cmd = [os.path.join(self.bins, "ofl"), "--socket", self.path(name + ".sock"), *args]
        r = subprocess.run(cmd, capture_output=True, text=True, input=stdin)
        assert (r.returncode == 0) == ok, f"ofl {args}：{r.stdout}{r.stderr}"
        return r.stdout.strip() if ok else r.stderr.strip()

    def status(self, name):
        return json.loads(self.ofl(name, "status", "--json"))

    def node(self, name="helper", password=PASSWORD):
        host, assist = self.hosts[name], self.status(name)["assist"]
        ip = host.nat.public if host.nat else host.ip
        return f"{assist['node']}@{ip}:{assist['port']}" + (f"#{password}" if password else "")

    def until(self, what, limit, check):
        start = time.monotonic()
        while not check():
            if time.monotonic() - start > limit:
                detail = {n: [(m["name"], m["path"], m["reason"]) for w in self.status(n)["networks"]
                              for m in w["members"] if not m["me"]] for n in self.devices if n in self.procs}
                raise AssertionError(f"{limit} 秒内未达到“{what}”：{detail}")
            time.sleep(0.1)
        return time.monotonic() - start

    def create(self, admin, network="homenet"):
        self.ofl(admin, "create", network)
        if "helper" in self.public:
            self.ofl(admin, "node", "add", "-n", network, self.node())

    def join(self, admin, guest, network="homenet"):
        link = ""

        def invite():
            nonlocal link
            r = subprocess.run([os.path.join(self.bins, "ofl"), "--socket", self.path(admin + ".sock"), "invite",
                                "-n", network], capture_output=True, text=True)
            link = r.stdout.split("\n")[0]
            return r.returncode == 0

        self.until(f"{admin} 能生成邀请", 30, invite)
        self.ofl(guest, "join", "--no-wait", link)
        mark = self.status(guest)["fingerprint"]
        self.until(f"{admin} 收到 {guest} 的申请", 30, lambda: any(
            r["fingerprint"] == mark for n in self.status(admin)["networks"] for r in n["requests"]))
        self.ofl(admin, "approve", mark)
        self.until(f"{guest} 加入", 30, lambda: any(
            n["name"] == network and n["standing"] == "member" and n["interface"]
            for n in self.status(guest)["networks"]))
        return link

    def member(self, at, other, network="homenet"):
        for n in self.status(at)["networks"]:
            for m in n["members"]:
                if n["name"] == network and m["name"] == f"device-{other}":
                    return m
        return None

    def ip(self, name, network="homenet", key="ipv4"):
        return self.member(name, name, network)[key]

    def wait(self, a, b, kind, limit, network="homenet"):
        """等待双方都使用指定类型的路径，返回用时。"""

        def ready():
            paths = [(self.member(x, y, network) or {}).get("path") or "" for x, y in ((a, b), (b, a))]
            return all(kind in p for p in paths)

        return self.until(f"{a} 与 {b} {kind}", limit, ready)

    def ping(self, a, b, count=20, interval=0.05, size=56, network="homenet", key="ipv4"):
        out = subprocess.run(in_ns(a, "ping", "-n", "-q", "-c", str(count), "-i", str(interval), "-s", str(size),
                                   "-W", "2", self.ip(b, network, key)), capture_output=True, text=True).stdout
        got = int(re.search(r"(\d+) received", out).group(1))
        rtt = re.search(r"= [\d.]+/([\d.]+)/", out)
        return got, float(rtt.group(1)) if rtt else None

    def expect_ping(self, a, b, network="homenet"):
        # 第二种正好填满 1280 字节的 MTU
        for size, key in ((56, "ipv4"), (1252, "ipv4"), (56, "ipv6")):
            got, rtt = self.ping(a, b, size=size, network=network, key=key)
            assert got >= 19, f"{a}→{b}：{key} {size} 字节 ping 只收到 {got}/20"
            print(f"  {a}→{b} ping（{key}，{size} 字节）：{got}/20，平均 {rtt} ms")

    def tcp(self, a, b, seconds):
        """在一条 TCP 连接上持续往返，返回对象的 finish() 给出次数和最长停顿。"""
        return Session(self, a, b, seconds)


ECHO = """
import socket, sys
s = socket.create_server((sys.argv[1], 9000))
print('ready', flush=True)
c, _ = s.accept()
c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
while d := c.recv(4096): c.sendall(d)
"""

CLIENT = """
import socket, sys, time
c = socket.create_connection((sys.argv[1], 9000), timeout=5)
c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
c.settimeout(40)
end, worst, n = time.monotonic() + float(sys.argv[2]), 0, 0
while time.monotonic() < end:
    t = time.monotonic(); c.sendall(b'x' * 32)
    left = 32
    while left: left -= len(c.recv(left)) or sys.exit('closed')
    worst = max(worst, time.monotonic() - t); n += 1
    time.sleep(0.02)
print(f'{n} {worst:.2f}')
"""


class Session:
    def __init__(self, lab, a, b, seconds):
        ip = lab.ip(b)
        self.server = subprocess.Popen(in_ns(b, "python3", "-c", ECHO, ip), stdout=subprocess.PIPE)
        self.server.stdout.readline()
        self.client = subprocess.Popen(in_ns(a, "python3", "-c", CLIENT, ip, str(seconds)),
                                       stdout=subprocess.PIPE, text=True)

    def finish(self, limit):
        out = self.client.communicate(timeout=120)[0]
        self.server.wait(timeout=5)
        assert self.client.returncode == 0, "TCP 连接中断"
        n, worst = out.split()
        assert float(worst) < limit, f"停顿 {worst} 秒，过长"
        print(f"  同一 TCP 连接完成 {n} 次往返，最长停顿 {worst} 秒")


DIG = """
import socket, struct, sys
name, server = sys.argv[1], sys.argv[2]
q = struct.pack('!6H', 7, 0x100, 1, 0, 0, 0)
q += b''.join(bytes([len(p)]) + p.encode() for p in name.split('.')) + b'\\0' + struct.pack('!HH', 1, 1)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(3)
s.sendto(q, (server, 53))
r = s.recv(512)
print(r[3] & 15, socket.inet_ntoa(r[-4:]) if r[7] else '-')
"""


UDP_ECHO = """
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('0.0.0.0', 9000))
print('ready', flush=True)
while True:
    d, a = s.recvfrom(2048)
    with open(sys.argv[1], 'a') as f:
        f.write(a[0] + '\\n')
    s.sendto(d, a)
"""

UDP_ASK = """
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(1)
s.sendto(b'hello', (sys.argv[1], 9000))
d, a = s.recvfrom(2048)
print(a[0] if d == b'hello' else '-')
"""


TCP_ECHO = """
import socket, sys, threading
s = socket.create_server((sys.argv[1], 9100))
print('ready', flush=True)
def serve(c):
    while d := c.recv(65536):
        c.sendall(d)
    c.close()
while True:
    threading.Thread(target=serve, args=(s.accept()[0],), daemon=True).start()
"""

TCP_ASK = """
import os, socket, sys
data = os.urandom(int(sys.argv[2]))
c = socket.create_connection(('127.0.0.1', int(sys.argv[1])), timeout=5)
c.sendall(data)
got = b''
while len(got) < len(data):
    d = c.recv(65536)
    if not d:
        break
    got += d
print('ok' if got == data else 'bad %d' % len(got))
"""


GROUP_LISTEN = """
import socket, struct, sys
group, port, local = sys.argv[1], int(sys.argv[2]), sys.argv[3]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('', port))
if group != 'broadcast':
    s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton(group) + socket.inet_aton(local))
print('ready', flush=True)
while True:
    d, a = s.recvfrom(2048)
    print(a[0], d.decode(), flush=True)
"""

GROUP_SEND = """
import socket, sys
dst, port, local = sys.argv[1], int(sys.argv[2]), sys.argv[3]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local))
s.bind((local, 0))
s.sendto(b'hello', (dst, port))
"""


def group_heard(lab, dst, port, tries=5):
    """a 发往 dst:port 的报文是否到达 b。"""
    group = dst if 224 <= int(dst.split(".")[0]) < 240 else "broadcast"
    listener = subprocess.Popen(in_ns("b", "python3", "-c", GROUP_LISTEN, group, str(port), lab.ip("b")),
                                stdout=subprocess.PIPE, text=True)
    try:
        listener.stdout.readline()
        os.set_blocking(listener.stdout.fileno(), False)
        for _ in range(tries):
            subprocess.run(in_ns("a", "python3", "-c", GROUP_SEND, dst, str(port), lab.ip("a")), check=True)
            time.sleep(0.3)
            line = listener.stdout.readline()
            if line:
                return line.split()[0] == lab.ip("a")
        return False
    finally:
        listener.kill()


def tcp_forward(at, port, size):
    out = subprocess.run(in_ns(at, "python3", "-c", TCP_ASK, str(port), str(size)), capture_output=True, text=True)
    return out.stdout.strip() == "ok"


def udp_echo(at, ip):
    """从 at 向 ip 的 9000 端口发一个 UDP 包，返回是否收到来自 ip 的回复。"""
    out = subprocess.run(in_ns(at, "python3", "-c", UDP_ASK, ip), capture_output=True, text=True)
    return out.stdout.strip() == ip


def dig(lab, at, name):
    """向 at 本机的设备名解析服务查询 A 记录，返回 (rcode, 地址)。"""
    out = subprocess.run(in_ns(at, "python3", "-c", DIG, name, lab.ip(at)), capture_output=True, text=True)
    rcode, addr = out.stdout.split()
    return int(rcode), addr


def pair(lab):
    lab.create("a")
    lab.join("a", "b")


def stable_stable(bins):
    """双方都是稳定映射，应直接打通。"""
    with Lab(bins, a=home(1), b=home(2)) as lab:
        pair(lab)
        print(f"  直连用时 {lab.wait('a', 'b', '直连', 10):.1f} 秒")
        lab.expect_ping("a", "b")


def varying_stable(bins):
    """一方为变化映射（对称 NAT），需要端口碰撞。"""
    with Lab(bins, a=home(1, "varying"), b=home(2)) as lab:
        pair(lab)
        print(f"  直连用时 {lab.wait('a', 'b', '直连', 60):.1f} 秒")
        assert "端口碰撞" in lab.log("a") + lab.log("b"), "应使用端口碰撞"
        lab.expect_ping("a", "b")


def varying_varying(bins):
    """双方都是无规律的变化映射，经节点转发，并说明原因。"""
    with Lab(bins, a=home(1, "varying"), b=home(2, "varying")) as lab:
        pair(lab)
        print(f"  转发用时 {lab.wait('a', 'b', '经节点', 20):.1f} 秒")
        lab.expect_ping("a", "b")
        assert frozenset("ab") not in lab.net.traffic, "不应有直连流量"
        lab.until("说明原因", 20, lambda: any(
            "BOTH_NAT_HARD" in (lab.member(x, y)["reason"] or "") for x, y in ("ab", "ba")))


def regular_ports(bins):
    """双方都是变化映射，但端口递增，靠预测打通。"""
    with Lab(bins, a=home(1, 1), b=home(2, 2)) as lab:
        pair(lab)
        print(f"  直连用时 {lab.wait('a', 'b', '直连', 90):.1f} 秒")
        lab.expect_ping("a", "b")


def lossy(bins):
    """5% 丢包下仍能建立直连。"""
    with Lab(bins, a=home(1), b=home(2), loss=0.05) as lab:
        pair(lab)
        print(f"  直连用时 {lab.wait('a', 'b', '直连', 20):.1f} 秒")
        got, _ = lab.ping("a", "b", count=100)
        assert got >= 75, f"只收到 {got}/100"
        print(f"  ping：{got}/100（往返理论值约 90）")


def failover(bins):
    """直连中断后改用转发，恢复后切回，期间 TCP 连接不断开。"""
    with Lab(bins, a=home(1), b=home(2)) as lab:
        pair(lab)
        lab.wait("a", "b", "直连", 10)
        time.sleep(1)
        tcp = lab.tcp("a", "b", 25)
        time.sleep(3)
        lab.net.block("a", "b")
        print(f"  切换到转发用时 {lab.wait('a', 'b', '经节点', 15):.1f} 秒")
        time.sleep(3)
        lab.net.block("a", "b", False)
        print(f"  恢复直连用时 {lab.wait('a', 'b', '直连', 40):.1f} 秒")
        tcp.finish(4)


def steady(bins):
    """网络正常时，空闲和低流量下都不应离开直连。"""
    with Lab(bins, a=home(1), b=home(2)) as lab:
        pair(lab)
        lab.wait("a", "b", "直连", 10)
        time.sleep(60)
        got, _ = lab.ping("a", "b", count=60, interval=1)
        false_alarms = sum(lab.log(n).count("没有回应") for n in "ab")
        assert false_alarms == 0, f"网络正常，却误判中断 {false_alarms} 次"
        assert got == 60, f"ping 只收到 {got}/60"
        print("  空闲 60 秒、每秒 ping 一次持续 60 秒，均未误切换")


def two_networks(bins):
    """四台设备、两个网络，a 同时加入两者，网络互相隔离。"""
    with Lab(bins, a=home(1), b=home(2), c=home(3), d=home(4)) as lab:
        lab.create("a", "homenet")
        lab.create("c", "worknet")
        lab.join("a", "b", "homenet")
        lab.join("c", "a", "worknet")
        lab.join("c", "d", "worknet")
        for x, y, n in (("a", "b", "homenet"), ("a", "c", "worknet"), ("a", "d", "worknet"), ("c", "d", "worknet")):
            lab.wait(x, y, "直连", 20, n)
            got, _ = lab.ping(x, y, network=n)
            assert got >= 19, f"{x}→{y}：{got}/20"
        target = lab.ip("d", "worknet")
        out = subprocess.run(in_ns("b", "ping", "-c", "3", "-i", "0.2", "-W", "1", target), capture_output=True, text=True)
        assert "0 received" in out.stdout, "b 不应能访问另一个网络"
        # b 强行把另一网络的包送入隧道，a 不应代为转交
        dev = lab.status("b")["networks"][0]["interface"]
        sh(f"ip netns exec {ns('b')} ip route add {target}/32 dev {dev}")
        out = subprocess.run(in_ns("b", "ping", "-c", "3", "-i", "0.2", "-W", "1", target), capture_output=True, text=True)
        assert "0 received" in out.stdout, "网络之间应互相隔离"
        assert [n["name"] for n in lab.status("b")["networks"]] == ["homenet"]
        print("  同网络互通，不同网络不通")


def coordinated_by_member(bins):
    """公网节点停掉后，a、b 经共同连接的 c 协调建立直连。"""
    with Lab(bins, relay=False, a=home(1), b=home(2), c=home(3)) as lab:
        lab.net.block("a", "b")
        lab.create("a")
        lab.join("a", "b")
        lab.join("a", "c")
        lab.wait("a", "c", "直连", 20)
        lab.wait("b", "c", "直连", 20)
        lab.stop("helper")
        time.sleep(3)
        lab.net.block("a", "b", False)
        print(f"  节点停止后，直连用时 {lab.wait('a', 'b', '直连', 90):.1f} 秒")
        lab.expect_ping("a", "b")


def relayed_by_member(bins):
    """无法直连时经同网络设备转发，NAT 变好后自动切回直连。"""
    with Lab(bins, relay=False, a=home(1, "varying"), b=home(2, "varying"), c=home(3),
             settings={"c": {"relay_members": True}}) as lab:
        lab.create("a")
        lab.join("a", "b")
        lab.join("a", "c")
        print(f"  转发用时 {lab.wait('a', 'b', '经同网络设备', 90):.1f} 秒")
        lab.expect_ping("a", "b")
        for n in "ab":
            lab.hosts[n].nat.mapping = "stable"
            lab.hosts[n].nat.reset()
        print(f"  NAT 变好后，切回直连用时 {lab.wait('a', 'b', '直连', 330):.1f} 秒")
        lab.expect_ping("a", "b")


def private(bins):
    """抓包和公网节点的日志中，没有设备名、网络名和网络 ID。"""
    os.environ["RUST_LOG"] = "trace"
    try:
        with Lab(bins, a=home(1, "varying"), b=home(2, "varying")) as lab:
            lab.net.capture = []
            pair(lab)
            lab.wait("a", "b", "经节点", 30)
            lab.expect_ping("a", "b")
            secrets = ["homenet", "device-a", "device-b", lab.ip("a"), lab.ip("b")]
            ids = [lab.status("a")["networks"][0]["id"], lab.status("a")["device"], lab.status("b")["device"]]
            packets = [d for *_, d in lab.net.capture]
            for s in secrets + ids:
                forms = [s.encode()] + ([bytes.fromhex(s)] if s in ids else [])
                assert not any(f in d for f in forms for d in packets), f"抓包中出现 {s}"
            log = lab.log("helper")
            assert len(log) > 1000, "应有详细日志"
            for s in secrets + ids + [i[:8] for i in ids]:
                assert s not in log, f"节点日志中出现 {s}"
            print(f"  检查了 {len(packets)} 个包和 {len(log) // 1024} KB 日志")
    finally:
        del os.environ["RUST_LOG"]


def restart(bins):
    """设备突然断电后重启，能自动恢复连接。"""
    with Lab(bins, a=home(1), b=home(2)) as lab:
        pair(lab)
        lab.wait("a", "b", "直连", 10)
        for victim in "ab":
            lab.procs[victim].kill()
            lab.procs[victim].wait()
            os.remove(lab.path(victim + ".sock"))
            lab.start(victim)
            start = time.monotonic()
            lab.until("重新连通", 60, lambda: lab.ping("a", "b", count=2, interval=0.2)[0] == 2)
            print(f"  {victim} 重启后 {time.monotonic() - start:.1f} 秒恢复")


def port_mapping(bins):
    """双方 NAT 都难以打洞，但路由器支持 NAT-PMP，应能直连。"""
    with Lab(bins, relay=False, a=home(1, "varying", portmap=True), b=home(2, "varying")) as lab:
        pair(lab)
        print(f"  直连用时 {lab.wait('a', 'b', '直连', 60):.1f} 秒")
        assert lab.hosts["a"].nat.mapped, "应已申请端口映射"
        lab.expect_ping("a", "b")


def local_network(bins):
    """同一局域网的两台设备，在没有任何节点、地址也变化后，靠局域网发现重新连接。"""
    nat = Nat("198.51.100.1")
    with Lab(bins, a=Host("192.168.1.2", nat, "home"), b=Host("192.168.1.3", nat, "home")) as lab:
        pair(lab)
        lab.wait("a", "b", "直连", 10)
        assert "192.168.1." in lab.member("a", "b")["path"], "应使用局域网地址"
        for n in ("helper", "a", "b"):
            lab.stop(n)
        time.sleep(1)
        for n, ip in (("a", "192.168.1.12"), ("b", "192.168.1.13")):
            lab.net.detach(n, lab.hosts[n])
            lab.hosts[n] = Host(ip, nat, "home")
            lab.net.attach(n, lab.hosts[n], "wan1")
            lab.start(n)
        print(f"  直连用时 {lab.wait('a', 'b', '直连', 30):.1f} 秒")
        lab.expect_ping("a", "b")


def public_nodes(bins):
    """不指定自己的节点，只靠公共节点组网。种子节点停掉后仍能工作。"""
    public = {f"p{i}": Host(f"203.0.{113 + i}.10") for i in range(3)}
    quick = ["--publish-after", "0"]
    with Lab(bins, public=public, a=home(1), b=home(2), c=home(3), args={n: quick for n in public}) as lab:
        seed = lab.node("p0", password="")
        for n in ("p1", "p2", "a", "b", "c"):
            lab.ofl(n, "set", "seeds", seed)
        lab.until("节点名单传播", 100, lambda: all(lab.status(n)["assist"]["known_nodes"] >= 3 for n in "abc"))
        lab.create("a")
        lab.join("a", "b")
        print(f"  直连用时 {lab.wait('a', 'b', '直连', 20):.1f} 秒")
        lab.stop("p0")
        lab.join("a", "c")
        print(f"  种子停止后，新设备直连用时 {lab.wait('a', 'c', '直连', 60):.1f} 秒")
        lab.expect_ping("a", "c")
        # 公共节点默认也为陌生人转发
        nodes = [n for n in lab.status("a")["nodes"] if n["connected"] and not n["member"]]
        assert nodes and all(n["relay"] for n in nodes), "公共节点应愿意转发"


def show_code(lab, admin):
    """在 admin 上生成配对短码，返回等待中的进程和短码。"""
    p = subprocess.Popen([os.path.join(lab.bins, "ofl"), "--socket", lab.path(admin + ".sock"), "invite", "--code"],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    code = ""

    def shown():
        nonlocal code
        pairing = lab.status(admin).get("pairing") or {}
        code = (pairing.get("code") or "") if pairing.get("state") == "waiting" else ""
        return bool(code)

    lab.until(f"{admin} 显示短码", 10, shown)
    return p, code.replace(" ", "")


def pair_code(bins):
    """配对短码：两台设备在不同的 NAT 之后，经种子节点的信箱配对。输错口令使短码作废。"""
    public = {"p0": Host("203.0.113.10")}
    with Lab(bins, public=public, a=home(1), b=home(2), c=home(3), args={"p0": ["--publish-after", "0"]}) as lab:
        seed = lab.node("p0", password="")
        for n in "abc":
            lab.ofl(n, "set", "seeds", seed)
        lab.ofl("a", "create", "homenet")
        # 信道号相同、口令不同：只能猜一次，猜错后短码作废
        waiting, code = show_code(lab, "a")
        wrong = code[:4] + ("000000" if code[4:] != "000000" else "111111")
        lab.ofl("c", "join", "--no-wait", wrong)
        out, _ = waiting.communicate(timeout=60)
        assert waiting.returncode != 0 and "错误的短码" in out, out
        assert lab.member("a", "c") is None
        waiting, code = show_code(lab, "a")
        start = time.monotonic()
        out = lab.ofl("b", "join", code)
        print(f"  配对用时 {time.monotonic() - start:.1f} 秒")
        assert "已加入网络“homenet”" in out, out
        out, _ = waiting.communicate(timeout=30)
        assert waiting.returncode == 0 and "已添加设备“device-b”" in out, out
        print(f"  连通用时 {lab.wait('a', 'b', '直连', 30):.1f} 秒")
        lab.expect_ping("a", "b")


def pair_code_lan(bins):
    """配对短码：没有任何节点，同一局域网的两台设备经组播配对后直接连通。"""
    nat = Nat("198.51.100.1")
    with Lab(bins, public={}, a=Host("192.168.1.2", nat, "home"), b=Host("192.168.1.3", nat, "home")) as lab:
        lab.ofl("a", "create", "homenet")
        waiting, code = show_code(lab, "a")
        start = time.monotonic()
        out = lab.ofl("b", "join", code)
        print(f"  配对用时 {time.monotonic() - start:.1f} 秒")
        assert "已加入网络“homenet”" in out, out
        out, _ = waiting.communicate(timeout=30)
        assert waiting.returncode == 0, out
        print(f"  连通用时 {lab.wait('a', 'b', '直连', 30):.1f} 秒")
        lab.expect_ping("a", "b")


def stranger_relay(bins):
    """只靠陌生人的公共节点：双方都无法打洞时，由公共节点转发。"""
    public = {"p0": Host("203.0.113.10")}
    quick = ["--publish-after", "0"]
    with Lab(bins, public=public, a=home(1, "varying"), b=home(2, "varying"), args={"p0": quick}) as lab:
        seed = lab.node("p0", password="")
        for n in "ab":
            lab.ofl(n, "set", "seeds", seed)
        lab.until("节点愿意转发", 60, lambda: all(
            any(x["relay"] for x in lab.status(n)["nodes"]) for n in "ab"))
        lab.create("a")
        lab.join("a", "b")
        print(f"  转发用时 {lab.wait('a', 'b', '经节点', 30):.1f} 秒")
        lab.expect_ping("a", "b")
        assert lab.status("p0")["assist"]["stranger_relays"] == 1, "应计入为陌生人转发"


def introduced_relay(bins):
    """经介绍的转发者：r 在只按 IP 过滤的 NAT 之后，经公共节点介绍后为两台对称 NAT 之后的设备转发。"""
    public = {"p0": Host("203.0.113.10")}
    devices = {"a": home(1, "varying"), "b": home(2, "varying"), "r": home(3, filtering="address")}
    settings = {n: {"assist_strangers": True, "assist_notified": True} for n in devices}
    # 公共节点不转发，只能靠 r
    settings["p0"] = {"relay_strangers": False}
    quick = ["--publish-after", "0"]
    with Lab(bins, public=public, settings=settings, args={"p0": quick, "r": quick}, **devices) as lab:
        seed = lab.node("p0", password="")
        for n in devices:
            lab.ofl(n, "set", "seeds", seed)
        lab.until("r 被收录", 90, lambda: lab.status("r")["assist"]["class"] == "introducible"
                  and "已收录本机为经它介绍的转发者" in lab.log("r"))
        lab.until("a、b 得知 r", 90, lambda: all(lab.status(n)["assist"]["known_nodes"] >= 2 for n in "ab"))
        lab.create("a")
        lab.join("a", "b")
        print(f"  转发用时 {lab.wait('a', 'b', '经节点', 60):.1f} 秒")
        lab.expect_ping("a", "b")
        assert lab.status("r")["assist"]["stranger_relays"] == 1, "应由 r 转发"
        assert lab.status("p0")["assist"]["stranger_relays"] == 0, "公共节点不应转发"


def reach_classes(bins):
    """按 NAT 的映射和过滤方式判断本机能否被连入，第三方回连由愿意协助的普通设备完成。"""
    public = {"p0": Host("203.0.113.10")}
    devices = {
        "a": home(1, filtering="none"),
        "b": home(2, filtering="address"),
        "c": home(3),
        "d": home(4, "varying", filtering="address"),
    }
    expect = {"a": "open", "b": "introducible", "c": "closed", "d": "closed"}
    # 只当第三方的设备。两台设备互相回连过后就不能再为对方作证，设备太少时重查会找不到第三方
    devices.update({n: home(5 + i) for i, n in enumerate("efg")})
    helping = {n: {"assist_strangers": True, "assist_notified": True} for n in devices}
    with Lab(bins, public=public, settings=helping, args={"p0": ["--publish-after", "0"]}, **devices) as lab:
        seed = lab.node("p0", password="")

        def connect(names):
            for n in names:
                lab.ofl(n, "set", "seeds", seed)
            lab.until("连上节点", 30, lambda: all(
                any(x["connected"] for x in lab.status(n)["nodes"]) for n in names))

        def classes():
            return {n: lab.status(n)["assist"]["class"] for n in expect}
        # a 须有从未联系过它的第三方才能确认，因此等第三方都在后再连上，确认后才轮到其他设备
        connect("efg")
        connect("a")
        lab.until("a 确认可达", 60, lambda: classes()["a"] == expect["a"])
        connect("bcd")
        # 先等首次检查的结果。仍不符时改动设置，促使该设备重新检查
        for round in range(3):
            for n, c in classes().items():
                if round and c != expect[n]:
                    lab.ofl(n, "set", "relay-members", "on" if round % 2 else "off")
            try:
                lab.until("判断出类别", 40, lambda: classes() == expect)
                break
            except AssertionError:
                if round == 2:
                    raise
        print(f"  {classes()}")
        assert lab.status("b")["assist"]["reachable"] is False, "只按地址过滤的设备不应作为公共节点"


def callback_retry(bins):
    """第三方与请求者有过联系时回答不适合，节点改请其他设备，请求者仍能确认可达。"""
    public = {"p0": Host("203.0.113.10")}
    devices = {"a": home(1, filtering="none"), "b": home(2), "c": home(3)}
    helping = {n: {"assist_strangers": True, "assist_notified": True} for n in devices}
    with Lab(bins, public=public, settings=helping, args={"p0": ["--publish-after", "0"]}, **devices) as lab:
        seed = lab.node("p0", password="")
        # 先只有 b 能当第三方，a 由 b 回连确认可达
        for n in "ab":
            lab.ofl(n, "set", "seeds", seed)
        lab.until("a 确认可达", 60, lambda: lab.status("a")["assist"]["class"] == "open")
        # b 与 a 组网并直连后，已不适合替 a 回连
        lab.create("a")
        lab.join("a", "b")
        lab.wait("a", "b", "直连", 20)
        lab.ofl("c", "set", "seeds", seed)
        lab.until("c 连上节点", 30, lambda: any(x["connected"] for x in lab.status("c")["nodes"]))
        # 候选只有 b 和 c。b 先被选中时应回答不适合，由 c 回连
        checks = lab.log("a").count("本机可达性")
        lab.ofl("a", "set", "relay-members", "off")
        lab.until("a 重新检查", 60, lambda: lab.log("a").count("本机可达性") > checks)
        assert lab.status("a")["assist"]["class"] == "open", "重查后应仍能确认可达"
        print("  b 先被选中并回答了不适合" if "不适合替他人回连" in lab.log("b") else "  c 先被选中")


def switch_network(bins):
    """从 Wi-Fi 换到有线：本机地址和公网地址都变化，TCP 连接不断开。"""
    for victim in "ab":
        with Lab(bins, a=home(1), b=home(2)) as lab:
            pair(lab)
            lab.wait("a", "b", "直连", 10)
            time.sleep(2)
            tcp = lab.tcp("a", "b", 30)
            time.sleep(3)
            lab.net.detach(victim, lab.hosts[victim])
            time.sleep(1)
            lab.hosts[victim] = home(7)
            lab.net.attach(victim, lab.hosts[victim], "wan1")
            time.sleep(6)
            print(f"  {victim} 切换后，恢复直连用时不超过 {6 + lab.wait('a', 'b', '直连', 20):.1f} 秒")
            tcp.finish(12)


def switch_both(bins):
    """两台设备先后换网：不把旧的公网地址当作对称 NAT，也不长时间停留在转发。"""
    with Lab(bins, a=home(1), b=home(2)) as lab:
        pair(lab)
        lab.wait("a", "b", "直连", 10)
        time.sleep(2)
        for i, victim in enumerate("abab"):
            lab.net.detach(victim, lab.hosts[victim])
            time.sleep(1)
            lab.hosts[victim] = home(7 + i)
            lab.net.attach(victim, lab.hosts[victim], f"wan{i + 1}")
            time.sleep(4)
            print(f"  {victim} 切换后，恢复直连用时不超过 {4 + lab.wait('a', 'b', '直连', 16):.1f} 秒")
            time.sleep(2)
        assert "端口碰撞" not in lab.log("a") + lab.log("b"), "双方都是稳定映射，不应使用端口碰撞"


def sleeping(bins):
    """设备休眠一段时间，醒来后自动恢复直连。"""
    with Lab(bins, a=home(1), b=home(2)) as lab:
        pair(lab)
        lab.wait("a", "b", "直连", 10)
        for victim in "ab":
            lab.procs[victim].send_signal(signal.SIGSTOP)
            time.sleep(45)
            other = "b" if victim == "a" else "a"
            assert not lab.member(other, victim)["path"], "应已发现对方离线"
            # 路由器在此期间清除了映射
            lab.hosts[victim].nat.reset()
            lab.procs[victim].send_signal(signal.SIGCONT)
            time.sleep(0.5)
            print(f"  {victim} 唤醒后直连用时 {lab.wait('a', 'b', '直连', 30):.1f} 秒")
            lab.expect_ping("a", "b")


def small_mtu(bins):
    """路径只能通过 1280 字节的 IP 包，且不通知发送方。"""
    with Lab(bins, a=home(1), b=home(2), mtu=1280) as lab:
        pair(lab)
        lab.wait("a", "b", "直连", 10)
        lab.expect_ping("a", "b")
        # 切换前探测到的较大 MTU，不应影响切换后的路径
        lab.net.mtu = 1500
        time.sleep(30)
        lab.net.mtu = 1280
        time.sleep(15)
        lab.expect_ping("a", "b")


def names(bins):
    """用设备名查询其他设备的虚拟地址。"""
    with Lab(bins, a=home(1), b=home(2)) as lab:
        pair(lab)
        name = lab.member("a", "b")["dns_name"]
        assert name == "device-b.homenet.ofl.internal", name
        lab.until("设备名解析可用", 10, lambda: dig(lab, "a", name) == (0, lab.ip("b")))
        assert dig(lab, "a", name.upper()) == (0, lab.ip("b")), "应不区分大小写"
        assert dig(lab, "a", "nobody.homenet.ofl.internal")[0] == 3
        assert dig(lab, "a", "example.com")[0] == 5
        print(f"  {name} → {lab.ip('b')}")


def recovery_backup(bins):
    """ofl backup：显示恢复短语，输错时要求重新输入，核对一致后从本机删除。"""
    with Lab(bins, a=home(1)) as lab:
        lab.ofl("a", "create", "homenet")
        assert lab.status("a")["networks"][0]["backup_pending"]
        phrase = lab.ofl("a", "phrase")
        words = re.findall(r"\d+\. ([a-z]+)", phrase)
        assert len(words) == 24, phrase
        wrong = " ".join(words[1:] + words[:1])
        out = lab.ofl("a", "backup", stdin="\n" + wrong + "\n" + " ".join(words).upper() + "\n")
        assert "备份已确认" in out, out
        assert not lab.status("a")["networks"][0]["backup_pending"]
        err = lab.ofl("a", "phrase", ok=False)
        assert "没有保存" in err, err
        print("  输错一次后重新输入，确认后本机不再保存恢复短语")


def access_rules(bins):
    """默认拒绝时，只放行规则允许的访问；本机发起的连接的回包不受影响。"""
    with Lab(bins, a=home(1), b=home(2)) as lab:
        pair(lab)
        lab.wait("a", "b", "直连", 20)
        lab.ofl("a", "policy", "--default", "deny")
        lab.until("b 收到策略", 10, lambda: lab.status("b")["networks"][0]["default_deny"])
        assert lab.ping("a", "b", count=3)[0] == 0, "默认拒绝时不应能 ping 通"
        lab.ofl("a", "rule", "add", "--to", "device-b", "--proto", "icmp")
        took = lab.until("规则生效", 10, lambda: lab.ping("a", "b", count=2, interval=0.2)[0] == 2)
        print(f"  添加规则后 {took:.1f} 秒内 a 可以 ping 通 b")
        assert lab.ping("b", "a", count=3)[0] == 0, "规则只允许访问 b"
        lab.ofl("a", "rule", "add", "--to", "device-b", "--proto", "tcp", "--port", "9000")
        lab.until("b 收到第二条规则", 10, lambda: len(lab.status("b")["networks"][0]["rules"]) == 2)
        tcp = lab.tcp("a", "b", 3)
        tcp.finish(2)
        lab.ofl("a", "policy", "--default", "allow")
        lab.until("恢复默认允许", 10, lambda: lab.ping("b", "a", count=2, interval=0.2)[0] == 2)


def subnet_routes(bins):
    """经 b 访问其局域网中没有安装客户端的设备。"""
    # 没有这两个工具时无法做源地址转换，只检查包能经 b 到达
    translate = bool(shutil.which("nft") or shutil.which("iptables"))
    nat = Nat("198.51.100.2")
    lan = {"b": Host("192.168.2.2", nat, "lan2")}
    with Lab(bins, a=home(1), **lan, plain={"nas": Host("192.168.2.3", nat, "lan2")}) as lab:
        pair(lab)
        lab.wait("a", "b", "直连", 20)
        seen = lab.path("nas-seen")
        server = subprocess.Popen(in_ns("nas", "python3", "-c", UDP_ECHO, seen), stdout=subprocess.PIPE)

        def arrived():
            udp_echo("a", "192.168.2.3")
            return os.path.exists(seen)

        try:
            server.stdout.readline()
            lab.ofl("a", "member", "set", "device-b", "--subnet", "192.168.2.0/24")
            time.sleep(3)
            assert not arrived(), "b 未开启转发时不应能访问"
            lab.ofl("b", "set", "subnet-routing", "on")
            if translate:
                took = lab.until("经 b 访问 nas", 30, lambda: udp_echo("a", "192.168.2.3"))
                print(f"  开启后 {took:.1f} 秒内可以访问 192.168.2.3")
            else:
                took = lab.until("包经 b 到达 nas", 30, arrived)
                with open(seen) as f:
                    assert f.read().split()[0] == lab.ip("a"), "未做转换时，源地址应为 a 的虚拟地址"
                print(f"  开启后 {took:.1f} 秒内包经 b 到达 192.168.2.3（本机没有 nft 和 iptables，未验证源地址转换）")
            assert lab.member("a", "b")["subnets"] == ["192.168.2.0/24"]
            # 用 ofl share 设置后以设置为准：停止共享后不再转发，再次共享时管理员能看到
            lab.ofl("b", "share")
            lab.until("a 看到停止共享", 15, lambda: lab.member("a", "b")["offered_subnets"] == [])
            if translate:
                lab.until("停止转发", 15, lambda: not udp_echo("a", "192.168.2.3"))
            lab.ofl("b", "share", "192.168.2.0/24")
            lab.until("a 看到共享", 15, lambda: lab.member("a", "b")["offered_subnets"] == ["192.168.2.0/24"])
            if translate:
                lab.until("恢复访问", 30, lambda: udp_echo("a", "192.168.2.3"))
        finally:
            server.kill()


def port_forward(bins):
    """本机端口经 QUIC 流转发到对方虚拟地址上的 TCP 端口，并受访问规则约束。"""
    with Lab(bins, a=home(1), b=home(2)) as lab:
        pair(lab)
        lab.wait("a", "b", "直连", 20)
        server = subprocess.Popen(in_ns("b", "python3", "-c", TCP_ECHO, lab.ip("b")), stdout=subprocess.PIPE)
        try:
            server.stdout.readline()
            lab.ofl("a", "forward", "add", "device-b:9100", "--local", "2222")
            assert tcp_forward("a", 2222, 1_000_000), "经转发传输 1 MB 应原样返回"
            assert lab.status("a")["forwards"][0]["error"] is None
            lab.ofl("a", "policy", "--default", "deny")
            lab.until("b 收到策略", 10, lambda: lab.status("b")["networks"][0]["default_deny"])
            assert not tcp_forward("a", 2222, 100), "默认拒绝时转发应被拒绝"
            assert "访问规则" in (lab.status("a")["forwards"][0]["error"] or "")
            lab.ofl("a", "rule", "add", "--to", "device-b", "--proto", "tcp", "--port", "9100")
            lab.until("规则生效", 10, lambda: tcp_forward("a", 2222, 1000))
            lab.ofl("a", "forward", "remove", "2222")
            assert not tcp_forward("a", 2222, 100), "删除后端口应关闭"
        finally:
            server.kill()


def broadcast(bins):
    """开启后转发 mDNS 和列出端口的广播；默认关闭，未列出的端口不转发。"""
    with Lab(bins, a=home(1), b=home(2)) as lab:
        pair(lab)
        lab.wait("a", "b", "直连", 20)
        cast = str(ipaddress.ip_network(lab.status("a")["networks"][0]["range"]).broadcast_address)
        assert not group_heard(lab, "224.0.0.251", 5353, 2), "默认不应转发"
        lab.ofl("a", "policy", "--broadcast", "on", "--broadcast-ports", "27015")
        lab.until("b 收到策略", 10, lambda: lab.status("b")["networks"][0]["broadcast"])
        assert group_heard(lab, "224.0.0.251", 5353), "应转发 mDNS"
        assert group_heard(lab, cast, 27015), "应转发列出端口的广播"
        assert not group_heard(lab, cast, 27016, 2), "不应转发未列出的端口"


def idle_mapping(bins):
    """NAT 很快清除空闲映射时，连接仍能保持。"""
    with Lab(bins, a=home(1), b=home(2)) as lab:
        for n in "ab":
            lab.hosts[n].nat.lifetime = 25
        pair(lab)
        lab.wait("a", "b", "直连", 10)
        time.sleep(90)
        got, _ = lab.ping("a", "b", count=5, interval=0.2)
        assert got == 5, f"空闲后 ping 只收到 {got}/5"
        assert "直连" in lab.member("a", "b")["path"]
        print("  空闲 90 秒后仍为直连")


def routed(i, mapping="stable", **nat):
    host = home(i, mapping, **nat)
    host.router = True
    return host


def proxy_of(lab, name):
    """返回 ("bypassed" 或 "through", 网卡)，没有检测到代理时为空。"""
    p = lab.status(name)["assist"]["proxy"]
    return p and ("bypassed" if p["bypassed"] else "through", p["interface"])


def proxy_bypass(bins):
    """a 开启 TUN 代理：绕过它直连。物理网卡中断时改经代理，恢复后切回，期间 TCP 连接不断开。"""
    helping = {"a": {"assist_strangers": True, "assist_notified": True}}
    with Lab(bins, a=routed(1), b=home(2), settings=helping) as lab:
        pair(lab)
        lab.wait("a", "b", "直连", 10)
        assert proxy_of(lab, "a") is None
        time.sleep(2)
        tcp = lab.tcp("a", "b", 75)
        proxy = Proxy("198.51.100.99")
        lab.net.attach("a", proxy, "proxy0")
        lab.until("绕过代理", 15, lambda: proxy_of(lab, "a") == ("bypassed", "wan0"))
        time.sleep(3)
        sent = proxy.sent
        time.sleep(5)
        assert proxy.sent == sent, f"仍有 {proxy.sent - sent} 个包经过代理"
        lab.wait("a", "b", "直连", 5)

        real = lab.hosts["a"]
        real.down = True
        took = lab.until("改经代理", 45, lambda: proxy_of(lab, "a") == ("through", "proxy0"))
        took += lab.until("恢复连接", 20, lambda: all(lab.member(x, y)["path"] for x, y in ("ab", "ba")) and proxy.sent)
        print(f"  物理网卡中断后，经代理恢复用时 {took:.1f} 秒")
        # 代理的出口允许任何人连入，但不是本机的地址
        lab.until("改为不可连入", 15, lambda: lab.status("a")["assist"]["class"] == "closed")
        time.sleep(5)
        assist = lab.status("a")["assist"]
        assert (assist["class"], assist["address"]) == ("closed", None), assist
        real.down = False
        print(f"  切回用时 {lab.until('切回', 90, lambda: proxy_of(lab, 'a') == ('bypassed', 'wan0')):.1f} 秒")
        lab.wait("a", "b", "直连", 20)
        lab.net.detach("a", proxy)
        lab.until("发现代理关闭", 15, lambda: proxy_of(lab, "a") is None)
        lab.wait("a", "b", "直连", 10)
        tcp.finish(45)


def proxy_at_start(bins):
    """a 启动时代理已开启，系统把种子节点的域名解析为假 IP，NAT 也难以打洞，靠端口映射直连。"""
    public = {"p0": Host("203.0.113.10")}
    with Lab(bins, public=public, a=routed(1, "varying", portmap=True), b=home(2, "varying")) as lab:
        lab.stop("a")
        # 只影响该命名空间中的程序
        os.makedirs(f"/etc/netns/{ns('a')}", exist_ok=True)
        with open(f"/etc/netns/{ns('a')}/resolv.conf", "w") as f:
            f.write("nameserver 172.19.0.2\n")
        lab.net.names["seed.example.com"] = "203.0.113.10"
        proxy = Proxy("198.51.100.99")
        lab.net.attach("a", proxy, "proxy0")
        lab.start("a")
        seed = lab.node("p0", password="")
        lab.ofl("b", "set", "seeds", seed)
        lab.ofl("a", "set", "seeds", seed.replace("203.0.113.10", "seed.example.com"))
        took = lab.until("连上种子节点", 20, lambda: any(n["connected"] for n in lab.status("a")["nodes"]))
        print(f"  经真实地址连上种子节点用时 {took:.1f} 秒")
        pair(lab)
        lab.wait("a", "b", "直连", 60)
        assert lab.hosts["a"].nat.mapped, "应已向物理网络的路由器申请端口映射"
        assert proxy_of(lab, "a") == ("bypassed", "wan0") and proxy.sent == 0, f"{proxy.sent} 个包经过代理"
        lab.expect_ping("a", "b")

        # 物理网卡不通时，假 IP 经代理仍然可用
        lab.hosts["a"].down = True
        lab.stop("a")
        lab.start("a")
        took = lab.until("经代理连上", 60, lambda: proxy_of(lab, "a") == ("through", "proxy0")
                         and any(n["connected"] for n in lab.status("a")["nodes"]))
        print(f"  只能经代理上网时，启动后 {took:.1f} 秒连上种子节点")


def proxy_second_lan(bins):
    """绕过代理时，仍能经另一块网卡与其局域网中的设备直连。"""
    with Lab(bins, a=routed(1, "varying"), b=home(2, "varying")) as lab:
        lab.net.attach("a", Host("192.168.50.2", lan="lan50"), "lan1")
        lab.net.attach("b", Host("192.168.50.3", lan="lan50"), "lan1")
        lab.net.attach("a", Proxy("198.51.100.99"), "proxy0")
        lab.until("绕过代理", 15, lambda: proxy_of(lab, "a") == ("bypassed", "wan0"))
        pair(lab)
        lab.wait("a", "b", "直连", 30)
        lab.wait("a", "b", "192.168.50.", 5)
        lab.expect_ping("a", "b")


SCENARIOS = {f.__name__: f for f in (
    stable_stable, varying_stable, varying_varying, regular_ports, lossy, failover, two_networks,
    coordinated_by_member, relayed_by_member, port_mapping, local_network, public_nodes, stranger_relay, reach_classes,
    introduced_relay,
    callback_retry, pair_code, pair_code_lan,
    switch_network, switch_both, sleeping, proxy_bypass, proxy_at_start, proxy_second_lan,
    small_mtu, private, restart, idle_mapping, steady, names, recovery_backup, access_rules, subnet_routes, port_forward, broadcast)}


def main():
    if os.geteuid() != 0 or len(sys.argv) < 2:
        sys.exit(__doc__)
    bins = os.path.abspath(sys.argv[1])
    failed = []
    for name in sys.argv[2:] or SCENARIOS:
        func = SCENARIOS[name]
        print(f"{name}：{func.__doc__}", flush=True)
        try:
            func(bins)
            print("  通过", flush=True)
        except Exception as e:  # 一个场景失败不影响其他场景
            failed.append(name)
            print(f"  失败：{type(e).__name__} {e}", flush=True)
    sys.exit(f"失败的场景：{failed}" if failed else 0)


if __name__ == "__main__":
    main()
