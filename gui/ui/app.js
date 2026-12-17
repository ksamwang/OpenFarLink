// OpenFarLink 桌面界面。所有操作经后台服务的本地接口完成，请求格式与命令行 ofl 相同。
"use strict";

const tauri = window.__TAURI__;
const REFRESH_MS = 2000;

let status = null;
// 当前页面：某个网络（及其中的分页、设备），或本机
let view = { page: "network", net: null, tab: "devices", device: null };
let lastError = null;
// 界面语言：zh 或 en，默认跟随系统，可在侧栏切换
let lang = savedLang() || (navigator.language.toLowerCase().startsWith("zh") ? "zh" : "en");

function savedLang() {
  try {
    return localStorage.getItem("ofl-lang");
  } catch {
    return null;
  }
}
// 预览用的示例数据
let sample = null;
let checkerCache = null;
// 用户选择“稍后提醒”的网络，本次运行中不再提示备份恢复短语
const backupLater = new Set();

// 在浏览器中直接打开时（没有 Tauri）显示示例数据，便于调整界面
async function invoke(command, args) {
  if (tauri) return tauri.core.invoke(command, args);
  if (command === "qr") return "";
  return demo(args.request);
}

async function api(request) {
  const reply = await invoke("call", { request });
  if (reply.result === "error") throw new Error(TB(reply.message));
  return reply;
}

// 用文本构造元素，不使用 innerHTML，避免设备名等内容被当作 HTML
function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "class") el.className = v;
    else if (k === "value") el.value = v;
    // 页面的 CSP 不允许 style 属性，只能经脚本设置
    else if (k === "style") el.style.cssText = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : String(c));
  }
  return el;
}

const $ = (id) => document.getElementById(id);

// 翻译：以中文原文为键，{0}、{1} 为参数。英文见 i18n.js，没有译文时显示原文
function T(zh, ...args) {
  const text = lang === "en" && Object.hasOwn(EN, zh) ? EN[zh] : zh;
  return text.replace(/\{(\d+)\}/g, (_, i) => String(args[i]));
}

// 后台返回的文字：先整句查找，再按带参数的模板匹配，参数本身也可能是后台文字，逐层翻译。
// 多层错误以“: ”连接，分段翻译。都对不上时显示原文
let patterns = null;

function TB(text) {
  if (lang !== "en" || !text) return text;
  return translateBackend(String(text), 0);
}

function translateBackend(text, depth) {
  if (Object.hasOwn(EN, text)) return EN[text];
  if (depth > 4) return text;
  patterns ??= Object.entries(EN).filter(([k]) => /\{\d+\}/.test(k)).map(([k, v]) => {
    const parts = k.split(/\{\d+\}/).map((p) => p.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
    const order = [...k.matchAll(/\{(\d+)\}/g)].map((m) => Number(m[1]));
    return [new RegExp("^" + parts.join("([\\s\\S]*?)") + "$"), order, v, parts.join("").length];
  }).sort((x, y) => y[3] - x[3]);
  for (const [re, order, en] of patterns) {
    const m = text.match(re);
    if (!m) continue;
    const args = [];
    order.forEach((n, i) => { args[n] = translateBackend(m[i + 1], depth + 1); });
    return en.replace(/\{(\d+)\}/g, (_, i) => args[i]);
  }
  const cut = text.indexOf(": ");
  if (cut > 0) {
    return translateBackend(text.slice(0, cut), depth + 1) + ": " + translateBackend(text.slice(cut + 2), depth + 1);
  }
  return text;
}

function select(options, value) {
  const el = h("select", {}, options.map(([v, text]) => h("option", { value: v }, text)));
  if (value !== undefined && value !== null) el.value = value;
  return el;
}

// ── 对话框 ──

const dialog = $("dialog");

function openDialog(...children) {
  $("dialog-body").replaceChildren(...children.flat().filter((c) => c !== null && c !== undefined && c !== false));
  if (!dialog.open) dialog.showModal();
}

function closeDialog() {
  dialog.close();
}

function buttons(...list) {
  return h("div", { class: "buttons" }, ...list);
}

function cancelButton(text = T("取消")) {
  return h("button", { type: "button", class: "secondary", onclick: closeDialog }, text);
}

function errorLine() {
  return h("div", { class: "bad", id: "dialog-error" });
}

function showDialogError(e) {
  const el = $("dialog-error");
  if (el) el.textContent = e.message || String(e);
}

// 提交按钮：执行操作，成功后关闭对话框并刷新，失败时在对话框中显示原因。
// 操作返回 false 时不关闭，用于接着显示下一步
function submit(text, action, cls = "") {
  return h("button", {
    type: "submit",
    class: cls,
    onclick: async (ev) => {
      ev.preventDefault();
      try {
        if ((await action()) !== false) closeDialog();
        refresh();
      } catch (e) {
        showDialogError(e);
      }
    },
  }, text);
}

function confirmDialog(title, text, action, danger = true) {
  openDialog(
    h("h3", {}, title),
    h("p", {}, text),
    errorLine(),
    buttons(cancelButton(), submit(T("确定"), action, danger ? "danger" : "")),
  );
}

function copyButton(text, label = T("复制")) {
  const b = h("button", {
    type: "button",
    class: "secondary",
    onclick: async () => {
      await navigator.clipboard.writeText(text);
      b.textContent = T("已复制");
    },
  }, label);
  return b;
}

const ICON_COPY = '<svg viewBox="0 0 16 16" aria-hidden="true"><rect x="5.5" y="5.5" width="8" height="8" rx="1.5"/><path d="M10.5 5.5V4A1.5 1.5 0 0 0 9 2.5H4A1.5 1.5 0 0 0 2.5 4v5A1.5 1.5 0 0 0 4 10.5h1.5"/></svg>';
const ICON_DONE = '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M3 8.5 6.5 12 13 4.5"/></svg>';
const COPIED_MS = 1500;

// 刚复制的内容。界面定时重建，靠它让“已复制”的图标不会提前消失
let copied = { text: null, until: 0 };

// 文字后面的复制图标，复制后短暂显示为对勾
function copyIcon(text, label) {
  const b = h("button", {
    type: "button",
    onclick: async () => {
      try {
        await navigator.clipboard.writeText(text);
      } catch (e) {
        alertError(e);
        return;
      }
      copied = { text, until: Date.now() + COPIED_MS };
      paint();
    },
  });
  const paint = () => {
    const left = copied.text === text ? copied.until - Date.now() : 0;
    b.className = "copy" + (left > 0 ? " done" : "");
    b.innerHTML = left > 0 ? ICON_DONE : ICON_COPY;
    b.title = left > 0 ? T("已复制") : label;
    b.setAttribute("aria-label", b.title);
    if (left > 0) setTimeout(paint, left);
  };
  paint();
  return b;
}

// 可复制的值，没有值时显示“无”
function copyable(text, label) {
  return text ? h("span", { class: "copyable" }, h("span", { class: "mono" }, text), copyIcon(text, label)) : T("无");
}

// ── 服务与访问规则 ──

// 常用服务。界面上显示名称，端口只在“自定义”时出现。`local` 为端口转发时建议的本机端口
const SERVICES = [
  { key: "rdp", name: "远程桌面", protocol: "tcp", ports: "3389", local: 13389 },
  { key: "ssh", name: "SSH", protocol: "tcp", ports: "22", local: 2222 },
  { key: "smb", name: "文件共享", protocol: "tcp", ports: "445" },
  { key: "web", name: "网页", protocol: "tcp", ports: "80,443" },
  { key: "vnc", name: "VNC 远程控制", protocol: "tcp", ports: "5900", local: 15900 },
  { key: "ping", name: "Ping", protocol: "icmp", ports: "" },
  { key: "all", name: "全部服务", protocol: "", ports: "" },
];

// 规则的可编辑形式，与后台的 RuleSpec 相同
function specOf(r) {
  return {
    from: r.from_key || null,
    to: r.to_key || null,
    protocol: r.protocol === "any" ? null : r.protocol,
    ports: r.ports === "全部" ? null : r.ports,
  };
}

function serviceOf(spec) {
  return SERVICES.find((s) => s.protocol === (spec.protocol || "") && s.ports === (spec.ports || ""));
}

function serviceName(spec) {
  const s = serviceOf(spec);
  if (s) return T(s.name);
  if (spec.protocol === "icmp") return "Ping";
  const proto = spec.protocol ? spec.protocol.toUpperCase() : T("任意协议");
  return spec.ports ? T("{0} 端口 {1}", proto, spec.ports) : T("{0} 全部端口", proto);
}

function owners(net) {
  return [...new Set(net.members.map((m) => m.owner).filter(Boolean))].sort();
}

function member(net, id) {
  return net.members.find((m) => m.id === id);
}

// 规则中“谁”的说明：任何设备、某人的所有设备或某台设备
function whoName(net, key) {
  if (!key) return T("任何设备");
  if (key.startsWith("@")) return T("{0} 的所有设备", key.slice(1));
  const m = member(net, key);
  return m ? memberName(m) : T("已移除的设备 {0}", key.slice(0, 8));
}

function whoOptions(net) {
  return [
    ["", T("任何设备")],
    ...owners(net).map((o) => [`@${o}`, T("{0} 的所有设备", o)]),
    ...net.members.filter((m) => m.name).map((m) => [m.id, memberName(m)]),
  ];
}

// 服务选择：常用服务加“自定义端口”。返回元素、读取结果的函数和下拉框
function servicePicker(spec, { allowAll = true, allowPing = true } = {}) {
  const list = SERVICES.filter((s) => (allowAll || s.key !== "all") && (allowPing || s.key !== "ping"));
  const current = serviceOf(spec);
  const kind = select([...list.map((s) => [s.key, T(s.name)]), ["custom", T("自定义端口…")]],
    current && list.includes(current) ? current.key : "custom");
  const proto = select([["tcp", "TCP"], ["udp", "UDP"]], spec.protocol === "udp" ? "udp" : "tcp");
  const ports = h("input", { type: "text", placeholder: T("例如 8080 或 8000-8100"), value: current ? "" : spec.ports || "" });
  const custom = h("div", { class: "row" }, proto, ports);
  const sync = () => { custom.hidden = kind.value !== "custom"; };
  kind.addEventListener("change", sync);
  sync();
  const read = () => {
    if (kind.value !== "custom") {
      const s = SERVICES.find((x) => x.key === kind.value);
      return { protocol: s.protocol || null, ports: s.ports || null, service: s };
    }
    const p = ports.value.replace(/\s/g, "");
    if (!p) throw new Error(T("请填写端口"));
    return { protocol: proto.value, ports: p, service: null };
  };
  return { el: h("div", { class: "stack" }, kind, custom), read, kind, ports };
}

async function saveAccess(net, changes) {
  await api({
    cmd: "access", network: net.id, base: net.policy_version,
    default_deny: changes.defaultDeny ?? null, rules: changes.rules ?? null,
  });
}

// 添加或修改一条规则。`index` 为空时添加，`preset` 预先填好部分内容
function editRule(net, index, preset = {}) {
  const old = index == null ? { ...preset } : specOf(net.rules[index]);
  const from = select(whoOptions(net), old.from || "");
  const to = select(whoOptions(net), old.to || "");
  const service = servicePicker(old);
  openDialog(
    h("h3", {}, index == null ? T("允许访问") : T("修改规则")),
    h("label", {}, T("谁"), from),
    h("label", {}, T("可以访问"), to),
    h("label", {}, T("使用"), service.el),
    h("p", { class: "sub" }, T("只需放行发起访问的一方，对方的回应会自动放行。")),
    errorLine(),
    buttons(cancelButton(), submit(T("保存"), async () => {
      const s = service.read();
      const spec = { from: from.value || null, to: to.value || null, protocol: s.protocol, ports: s.ports };
      if (spec.from && spec.from === spec.to && !spec.from.startsWith("@")) {
        throw new Error(T("访问方和被访问方是同一台设备"));
      }
      const rules = net.rules.map(specOf);
      if (index == null) rules.push(spec); else rules[index] = spec;
      await saveAccess(net, { rules });
    })),
  );
}

function removeRule(net, index) {
  const spec = specOf(net.rules[index]);
  confirmDialog(T("删除规则"),
    T("不再允许{0}访问{1}的{2}？", whoName(net, spec.from), whoName(net, spec.to), serviceName(spec)),
    () => saveAccess(net, { rules: net.rules.map(specOf).filter((_, i) => i !== index) }));
}

// 切换到按需开放：说明影响，并可一并加入常用的规则
function switchToDeny(net) {
  const ping = h("input", { type: "checkbox", checked: true });
  const names = owners(net);
  const same = h("input", { type: "checkbox" });
  const me = net.members.find((m) => m.me);
  const mine = h("input", { type: "checkbox", checked: true });
  openDialog(
    h("h3", {}, T("改为按需开放")),
    h("p", {}, T("改为按需开放后，设备之间只有规则放行的访问才能进行，其他正在进行的访问会中断。设备之间仍保持连接，管理网络不受影响，随时可以改回全部互通。")),
    net.rules.length > 0 && h("p", { class: "sub" }, T("现有的 {0} 条规则会开始生效。", net.rules.length)),
    h("p", {}, T("同时加入以下规则：")),
    h("label", { class: "check" }, ping, T("所有设备之间可以互相 Ping，便于排查")),
    me && h("label", { class: "check" }, mine, T("本机（{0}）可以访问所有设备", memberName(me))),
    names.length > 0 && h("label", { class: "check" }, same,
      T("同一个人的设备之间可以互相访问（{0}）", names.join(T("、")))),
    errorLine(),
    buttons(cancelButton(), submit(T("改为按需开放"), async () => {
      const rules = net.rules.map(specOf);
      const add = (spec) => {
        if (!rules.some((r) => JSON.stringify(r) === JSON.stringify(spec))) rules.push(spec);
      };
      if (ping.checked) add({ from: null, to: null, protocol: "icmp", ports: null });
      if (me && mine.checked) add({ from: me.id, to: null, protocol: null, ports: null });
      if (same.checked) for (const o of names) add({ from: `@${o}`, to: `@${o}`, protocol: null, ports: null });
      await saveAccess(net, { defaultDeny: true, rules });
    })),
  );
}

function switchToOpen(net) {
  confirmDialog(T("改为全部互通"),
    T("所有设备都能互相访问。现有规则会保留，改回按需开放时重新生效。"),
    () => saveAccess(net, { defaultDeny: false }), false);
}

// ── 网络操作 ──

function createNetwork() {
  const name = h("input", { type: "text", maxlength: "64", placeholder: T("例如：家里") });
  openDialog(
    h("h3", {}, T("创建网络")),
    h("label", {}, T("网络名称"), name),
    h("p", { class: "sub" }, T("本机会成为该网络的管理员。虚拟 IP 地址段随机选取。")),
    errorLine(),
    buttons(cancelButton(), submit(T("创建"), async () => {
      const r = await api({ cmd: "create", name: name.value.trim(), range: null });
      view = { page: "network", net: r.network, tab: "devices", device: null };
      showPhrase(r.network, r.phrase);
      return false;
    })),
  );
  name.focus();
}

function showPhrase(network, phrase) {
  const words = phrase.split(" ").map((w, i) => h("span", { "data-n": i + 1 }, w));
  openDialog(
    h("h3", {}, T("恢复短语")),
    h("p", {}, T("网络已创建。请把下面 24 个单词抄写在纸上并妥善保管，不要截图或存到网盘。")),
    h("div", { class: "phrase" }, words),
    h("p", { class: "warn" },
      T("丢失后无法找回，也无法再任命或撤销管理员；拿到它的人可以控制整个网络。")),
    buttons(
      h("button", { type: "button", class: "secondary", onclick: () => { backupLater.add(network); closeDialog(); } }, T("稍后再抄")),
      h("button", { type: "button", onclick: () => confirmBackup(network) }, T("我已抄写，去核对"))),
  );
}

// 输入抄写的恢复短语核对，一致后从本机删除
function confirmBackup(network, intro) {
  const net = status && status.networks.find((n) => n.id === network);
  const input = h("textarea", { rows: "3", spellcheck: "false", autocomplete: "off", placeholder: T("24 个英文单词，以空格分隔") });
  openDialog(
    h("h3", {}, T("核对恢复短语")),
    intro || null,
    h("label", {}, T("对照纸上抄写的内容输入"), input),
    h("p", { class: "sub" }, T("核对无误后，恢复短语将从本机删除，以后只能凭你抄写的这份任命或撤销管理员。")),
    errorLine(),
    buttons(cancelButton(T("稍后")), submit(T("确认备份"), async () => {
      const phrase = input.value.trim().toLowerCase().split(/\s+/).join(" ");
      await api({ cmd: "confirm-backup", network, phrase });
      backupLater.delete(network);
      openDialog(
        h("h3", {}, T("备份已确认")),
        h("p", {}, T("网络“{0}”的恢复短语已从本机删除。", net ? net.name : "")),
        h("p", { class: "sub" }, T("建议再任命一台设备为管理员，以防本机丢失。")),
        buttons(h("button", { type: "button", onclick: closeDialog }, T("好"))));
      return false;
    })),
  );
  input.focus();
}

// 恢复短语只能由管理员查看：Windows 上在请求管理员确认后的新窗口中显示
function backupDialog(net) {
  const show = async () => {
    try {
      if (!tauri) throw new Error(T("预览模式不能执行此操作"));
      await tauri.core.invoke("backup_phrase", { network: net.id });
    } catch (e) {
      if (String(e.message || e) !== "CANCELLED") showDialogError(e);
    }
  };
  confirmBackup(net.id, [
    h("p", {}, T("网络“{0}”的恢复短语还保存在本机，尚未确认备份。", net.name)),
    h("div", { class: "setting" },
      h("div", { class: "text" }, h("strong", {}, T("还没有抄写？")),
        h("p", { class: "sub" }, T("查看恢复短语需要管理员权限，将在新窗口中显示，并在其中完成核对。"))),
      h("button", { type: "button", class: "secondary", onclick: show }, T("查看恢复短语"))),
  ]);
}

// 与后台的判断一致：10 位数字，其间可有空格和连字符
function isPairCode(text) {
  const t = text.trim();
  return /^[\d -]+$/.test(t) && t.replace(/\D/g, "").length === 10;
}

// 对话框打开期间跟踪配对进度，直到完成、失败或对话框被关闭
function watchPairing(onUpdate) {
  const tick = async () => {
    if (!dialog.open) return;
    try {
      const s = await api({ cmd: "status" });
      status = s;
      if (onUpdate(s.pairing) === false) return;
    } catch (e) {
      showDialogError(e);
    }
    setTimeout(tick, 1000);
  };
  setTimeout(tick, 1000);
}

function pairResult(p, waiting, done) {
  if (!p) return [false, T("配对已取消")];
  if (p.state === "done") return [false, done(p.detail)];
  if (p.state === "failed") return [false, TB(p.detail)];
  return [true, waiting];
}

function joinNetwork() {
  const link = h("textarea", { placeholder: T("粘贴邀请链接，或输入管理员设备上显示的 10 位短码") });
  openDialog(
    h("h3", {}, T("加入网络")),
    h("label", {}, T("邀请链接或配对短码"), link),
    errorLine(),
    buttons(cancelButton(), submit(T("加入"), async () => {
      if (isPairCode(link.value)) {
        await api({ cmd: "pair-join", code: link.value.trim() });
        showPairJoin();
        return false;
      }
      const r = await api({ cmd: "join", link: link.value.trim() });
      view = { page: "network", net: r.network, tab: "devices", device: null };
      if (!r.waiting) return true;
      openDialog(
        h("h3", {}, T("等待批准")),
        h("p", {}, T("已提交申请。请把本机指纹告诉管理员，供其核对：")),
        h("p", { class: "mono" }, r.fingerprint),
        h("p", { class: "sub" }, T("批准后会自动加入，可以关闭此窗口。")),
        buttons(h("button", { type: "button", onclick: closeDialog }, T("好"))),
      );
      return false;
    })),
  );
  link.focus();
}

function showPairJoin() {
  const line = h("p", {}, T("正在寻找显示短码的设备……"));
  const done = h("button", { type: "button", onclick: closeDialog }, T("好"));
  openDialog(
    h("h3", {}, T("用短码加入")),
    line,
    h("p", { class: "sub" }, T("两台设备需在同一局域网中，或都能连接公共节点。")),
    errorLine(),
    buttons(h("button", {
      type: "button", class: "secondary",
      onclick: () => api({ cmd: "pair-cancel" }).catch(() => {}).finally(() => { closeDialog(); refresh(); }),
    }, T("取消")), done),
  );
  watchPairing((p) => {
    const [waiting, text] = pairResult(p, T("正在寻找显示短码的设备……"), (name) => T("已加入网络“{0}”", name));
    line.textContent = text;
    line.className = p && p.state === "failed" ? "bad" : "";
    if (!waiting) {
      const net = p && p.state === "done" ? (status.networks.find((n) => n.name === p.detail) || {}).id : null;
      if (net) view = { page: "network", net, tab: "devices", device: null };
      refresh();
    }
    return waiting;
  });
}

function showPairCode(net, r) {
  const line = h("p", {}, T("正在等待新设备输入……"));
  const minutes = Math.max(1, Math.ceil((r.expires - Date.now() / 1000) / 60));
  openDialog(
    h("h3", {}, T("配对短码")),
    h("p", { class: "pair-code" }, r.code),
    h("p", {}, T("{0} 分钟内有效。在新设备上打开 OpenFarLink，选择“加入网络”并输入这 10 位数字。", minutes)),
    h("p", { class: "warn" }, T("只用于手边的设备，请勿发给他人。输入正确的设备会直接加入，无需你批准。")),
    line,
    errorLine(),
    buttons(h("button", {
      type: "button", class: "secondary",
      onclick: () => api({ cmd: "pair-cancel" }).catch(() => {}).finally(() => { closeDialog(); refresh(); }),
    }, T("取消")), h("button", { type: "button", onclick: closeDialog }, T("好"))),
  );
  watchPairing((p) => {
    const [waiting, text] = pairResult(p, T("正在等待新设备输入……"), (name) => T("已添加设备“{0}”", name));
    line.textContent = text;
    line.className = p && p.state === "failed" ? "bad" : "";
    if (!waiting) refresh();
    return waiting;
  });
}

function invite(net) {
  const pre = h("input", { type: "checkbox" });
  openDialog(
    h("h3", {}, T("邀请设备加入“{0}”", net.name)),
    h("label", { class: "check" }, pre, T("预授权：对方无需批准即可加入")),
    h("p", { class: "sub" },
      T("默认需要你核对指纹后批准。预授权的链接只能使用一次，任何拿到它的人都能加入，请只通过可信的途径发送。")),
    h("p", { class: "sub" }, T("新设备在手边时，可改用配对短码：在新设备上输入 10 位数字即可加入，无需核对指纹。")),
    errorLine(),
    buttons(cancelButton(), submit(T("用短码添加"), async () => {
      showPairCode(net, await api({ cmd: "pair-start", network: net.id }));
      return false;
    }, "secondary"), submit(T("生成链接"), async () => {
      const r = await api({
        cmd: "invite", network: net.id, preauthorized: pre.checked,
        hours: null, name: "", owner: "", ipv4: null,
      });
      await showLink(r.link, pre.checked);
      return false;
    })),
  );
}

async function showLink(link, preauthorized) {
  const qr = h("div", { class: "qr" });
  try {
    // SVG 由本程序根据链接生成，不含外部内容
    qr.innerHTML = await invoke("qr", { text: link });
  } catch {
    qr.remove();
  }
  openDialog(
    h("h3", {}, T("邀请链接")),
    h("textarea", { readonly: true }, link),
    qr,
    h("p", { class: "sub" }, preauthorized
      ? T("对方打开 OpenFarLink，选择“加入网络”并粘贴链接，即可直接加入。")
      : T("对方加入后，这里会出现申请。核对对方告诉你的指纹后再批准。")),
    buttons(copyButton(link, T("复制链接")), h("button", { type: "button", onclick: closeDialog }, T("完成"))),
  );
}

function ownerInput(net, value = "") {
  const id = "owners-list";
  return [
    h("input", { type: "text", maxlength: "64", list: id, value, placeholder: T("例如：小王，可留空") }),
    h("datalist", { id }, owners(net).map((o) => h("option", { value: o }))),
  ];
}

function approve(net, req) {
  const name = h("input", { type: "text", maxlength: "64", value: req.name });
  const [owner, list] = ownerInput(net);
  openDialog(
    h("h3", {}, T("批准加入")),
    h("p", {}, T("请先与对方核对指纹，一致后再批准：")),
    h("p", { class: "mono" }, req.fingerprint),
    h("label", {}, T("设备名"), name),
    h("label", {}, T("这是谁的设备"), owner, list),
    h("p", { class: "sub" }, T("填写后，访问规则可以按人放行，例如“允许小王的所有设备访问 NAS”。")),
    errorLine(),
    buttons(cancelButton(), submit(T("指纹一致，批准"), async () => {
      const n = name.value.trim();
      await api({ cmd: "approve", device: req.device, name: n && n !== req.name ? n : null });
      const o = owner.value.trim();
      if (o) {
        await api({ cmd: "update", network: net.id, device: req.device, name: null, owner: o, ipv4: null, subnets: null });
      }
    })),
  );
}

function editMember(net, m) {
  const name = h("input", { type: "text", maxlength: "64", value: m.name });
  const [owner, list] = ownerInput(net, m.owner);
  openDialog(
    h("h3", {}, T("修改设备")),
    h("label", {}, T("设备名"), name),
    h("label", {}, T("这是谁的设备"), owner, list),
    errorLine(),
    buttons(cancelButton(), submit(T("保存"), async () => {
      const n = name.value.trim();
      if (!n) throw new Error(T("设备名不能为空"));
      const o = owner.value.trim();
      await api({
        cmd: "update", network: net.id, device: m.id,
        name: n === m.name ? null : n, owner: o === m.owner ? null : o, ipv4: null, subnets: null,
      });
    })),
  );
}

// ── 显示 ──

// 连接状态的简短说明和颜色，用于列表；完整原因见设备详情
function memberBrief(m) {
  if (m.me) return { kind: "self", text: T("本机") };
  if (m.standing === "expired") return { kind: "bad", text: T("证书已过期") };
  if (m.standing === "suspended") return { kind: "bad", text: T("已暂停") };
  if (m.path) {
    const direct = m.route ? m.route.kind === "direct" : m.path.startsWith("直连");
    const rtt = m.rtt_ms == null ? "" : ` · ${Math.round(m.rtt_ms)} ms`;
    return direct ? { kind: "ok", text: T("直连") + rtt } : { kind: "warn", text: T("转发") + rtt };
  }
  return { kind: "idle", text: T("未连接") };
}

function dot(kind) {
  return h("span", { class: "dot " + kind });
}

// 分区：标题、可选的一句说明和右侧的操作
function section(title, opts, ...body) {
  const { note, action } = opts || {};
  return h("section", { class: "section" },
    h("div", { class: "section-head" },
      h("div", {}, h("h2", {}, title), note && h("p", { class: "sub" }, note)),
      action || null),
    ...body);
}

// 开关：on 为当前状态，点击时调用 toggle
function switchButton(on, toggle, label, disabled = false) {
  return h("button", {
    class: "switch", type: "button", role: "switch", "aria-checked": on ? "true" : "false",
    "aria-label": label, title: on ? T("已开启") : T("已关闭"), disabled, onclick: toggle,
  });
}

// 设置行：左侧标题和说明，右侧开关或按钮
function settingRow(title, text, control, nested = false) {
  return h("div", { class: "setting" + (nested ? " nested" : "") },
    h("div", { class: "text" }, h("strong", {}, title), text && h("p", { class: "sub" }, text)),
    control);
}

function proxyText(p) {
  if (!p) return null;
  return p.bypassed ? T("检测到代理，已绕过，使用网卡 {0}", p.interface) : T("经代理 {0} 连接，延迟可能较高", p.interface);
}

// 本机页顶部的三项状态：节点、能否从公网访问、协助其他用户
function overview() {
  const a = status.assist;
  const nodes = status.nodes.filter((n) => n.connected).length;
  const reach = a.reachable === true ? ["ok", T("可以")]
    : a.class === "introducible" ? ["warn", T("经介绍后可以")]
      : a.reachable === false ? ["idle", T("不能")] : ["idle", T("检测中")];
  let assist;
  if (!a.strangers_enabled) assist = ["idle", T("已关闭")];
  else if (a.paused) assist = ["warn", T("暂停")];
  else if (a.reachable === true || (a.class === "introducible" && a.relay_strangers)) assist = ["ok", T("进行中")];
  else assist = ["idle", T("未进行")];
  const tile = (label, [kind, value], note) => h("div", {},
    h("div", { class: "label" }, label),
    h("div", { class: "value" }, dot(kind), value),
    note && h("p", { class: "sub" }, note));
  return h("div", { class: "panel overview" },
    tile(T("协助节点"), [nodes ? "ok" : "bad", nodes ? T("已连接 {0} 个", nodes) : T("未连接")],
      nodes ? proxyText(a.proxy) : T("请检查网络，确认没有封锁 UDP")),
    tile(T("从公网访问本机"), reach, a.ipv6 ? T("IPv6 可以连入") : null),
    tile(T("协助其他用户"), assist, a.paused ? TB(a.paused) : null));
}

function memberName(m) {
  return m.name || m.id.slice(0, 8);
}

function memberState(m) {
  if (m.me) return h("span", { class: "sub" }, T("本机"));
  if (m.standing === "expired") return h("span", { class: "bad" }, T("证书已过期"));
  if (m.standing === "suspended") return h("span", { class: "bad" }, T("已暂停"));
  if (m.path) {
    const rtt = m.rtt_ms == null ? "" : T("，{0} ms", m.rtt_ms.toFixed(1));
    const direct = m.route ? m.route.kind === "direct" : m.path.startsWith("直连");
    return h("span", { class: direct ? "ok" : "warn" }, routeText(m) + rtt);
  }
  return h("span", { class: "sub" }, reasonText(m) || T("未连接"));
}

// 后台的连接说明是中文，界面按代码翻译；旧版后台没有代码时显示原文
function routeText(m) {
  const r = m.route;
  if (!r) return m.path;
  const text = {
    direct: "直连 {0}", member: "经同网络设备 {0} 转发", node: "经节点 {0} 转发", tcp: "经 TCP 连接 {0}",
  }[r.kind];
  return text ? T(text, r.detail) : m.path;
}

const REASONS = {
  NO_NODE: "没有可达的节点。请检查网络，确认没有封锁 UDP，或添加节点",
  PEER_NOT_FOUND: "对方离线，或双方没有共同的节点",
  BOTH_NAT_HARD: "双方的 NAT 都难以打洞。可在任意一方开启 IPv6 或路由器 UPnP，或开启转发",
  PROBE_TIMEOUT: "探测没有回应，请检查双方的防火墙是否允许 UDP",
  NO_RELAY: "没有可用的转发者。可在自己的公网设备上开启转发",
  RELAY_DISABLED: "网络策略或本机设置禁止转发",
  CERT_EXPIRED: "成员证书已过期。请让管理员恢复该设备，并检查系统时间",
  NOT_MEMBER: "对方或本机已不是网络成员，请联系管理员",
  PEER_LEFT: "对方已自行退出网络，可由管理员移除",
  AUTH_FAILED: "对方的密钥与预期不符，可能有人冒充",
  VERSION_MISMATCH: "双方的协议版本不同，请升级",
};

function reasonText(m) {
  const text = m.reason_code && REASONS[m.reason_code];
  return text ? T(text) : TB(m.reason);
}

// 访问检查的结论
function checkText(r) {
  const text = {
    open: "网络设为全部互通，设备之间可以互相访问",
    denied: "网络设为按需开放，没有规则放行这项访问",
    inactive: "其中一台设备目前不是正式成员（可能已过期或被暂停）",
    rule: "第 {0} 条规则放行",
  }[r.verdict];
  return text ? T(text, r.rule) : TB(r.reason);
}

function go(change) {
  view = { ...view, ...change };
  render();
}

function facts(list) {
  return h("dl", { class: "facts" }, list.flatMap(([k, v]) => [h("dt", {}, k), h("dd", {}, v)]));
}

function renderSidebar() {
  $("me").replaceChildren(status ? h("button", {
    class: "nav" + (view.page === "local" ? " active" : ""),
    onclick: () => go({ page: "local", device: null }),
  }, dot(status.nodes.some((n) => n.connected) ? "ok" : "idle"),
  h("span", { class: "name" }, status.name || T("本机"), h("span", { class: "sub" }, T("本机")))) : "");
  const nets = status ? status.networks : [];
  const items = nets.map((n) => {
    const online = n.members.filter((m) => !m.me && m.path).length;
    const others = n.members.filter((m) => !m.me).length;
    return h("button", {
      class: "nav" + (view.page === "network" && n.id === view.net ? " active" : ""),
      title: T("{0} 台在线，共 {1} 台其他设备", online, others),
      onclick: () => go({ page: "network", net: n.id, tab: "devices", device: null }),
    }, dot(online ? "ok" : "idle"), h("span", { class: "name" }, n.name),
    others ? h("span", { class: "count" }, `${online}/${others}`) : null);
  });
  if (status && !nets.length) items.push(h("div", { class: "nav-empty" }, T("还没有网络")));
  $("networks").replaceChildren(...items);
  const joins = status ? status.joins : [];
  const pairing = status && status.pairing && status.pairing.state === "waiting" ? status.pairing : null;
  $("joins").replaceChildren(...joins.map((j) => h("div", { class: "notice" + (j.error ? " error" : "") },
    j.error ? T("加入“{0}”失败：{1}", j.name, TB(j.error)) : T("正在等待“{0}”的管理员批准", j.name),
    h("button", {
      class: "link",
      onclick: () => api({ cmd: "cancel-join", network: j.network }).then(refresh, alertError),
    }, T("取消")),
  )), ...(pairing ? [h("div", { class: "notice" },
    pairing.host ? T("配对短码 {0} 正在等待新设备输入", pairing.code) : T("正在用配对短码寻找管理员设备"),
    h("button", { class: "link", onclick: () => api({ cmd: "pair-cancel" }).then(refresh, alertError) }, T("取消")),
  )] : []));
}

function renderBanner() {
  const items = [];
  if (lastError) items.push(h("div", { class: "notice error" }, lastError));
  if (status) {
    for (const net of status.networks.filter((n) => n.backup_pending && !backupLater.has(n.id))) {
      items.push(h("div", { class: "notice" },
        h("span", {}, T("网络“{0}”的恢复短语还没有备份。丢失本机后，将无法再任命或撤销管理员。", net.name)),
        h("span", { class: "row" },
          h("button", { class: "link", onclick: () => backupDialog(net) }, T("备份")),
          h("button", { class: "link", onclick: () => { backupLater.add(net.id); renderBanner(); } }, T("稍后提醒")))));
    }
    for (const n of status.notices) items.push(h("div", { class: "notice" }, TB(n)));
    if (status.assist.notice_needed) {
      items.push(h("div", { class: "notice" },
        T("本机能从公网访问时，会帮助其他 OpenFarLink 用户的设备互相找到对方，并在对方无法直连时转发两台设备之间端到端加密的数据；本机在路由器后面、但经介绍后能被连入时，只做转发。本机无法查看这些数据，也不会成为他人上网的出口，但能看到两端的 IP 地址。转发默认不限流量，本机的公网地址会出现在公共节点名单中。可在“本机”页中调整。"),
        h("button", {
          class: "link",
          onclick: () => api({ cmd: "acknowledge" }).then(refresh, alertError),
        }, T("知道了"))));
    }
  }
  $("banner").replaceChildren(...items);
}

function tabs() {
  const list = [["devices", T("设备")], ["access", T("访问控制")], ["settings", T("网络设置")]];
  return h("div", { class: "tabs" }, list.map(([key, text]) => h("button", {
    class: view.tab === key ? "active" : "",
    onclick: () => go({ tab: key, device: null }),
  }, text)));
}

function renderNetwork(net) {
  const others = net.members.filter((m) => !m.me);
  const online = others.filter((m) => m.path).length;
  const summary = [
    h("span", {}, others.length
      ? [h("strong", {}, String(online)), T(" 台在线，共 {0} 台其他设备", others.length)]
      : T("还没有其他设备")),
    h("span", { class: "mono" }, net.range),
    h("span", {}, net.admin ? T("本机是管理员") : T("只有管理员能修改设置")),
  ];
  const parts = [
    h("div", { class: "page-head" },
      h("div", {}, h("h1", {}, net.name), h("div", { class: "summary" }, summary)),
      net.admin && h("div", { class: "row" }, h("button", { onclick: () => invite(net) }, T("邀请设备")))),
    tabs(),
  ];
  const m = view.device && member(net, view.device);
  if (m) parts.push(...renderDevice(net, m));
  else if (view.tab === "access") parts.push(...renderAccess(net));
  else if (view.tab === "settings") parts.push(...renderSettings(net));
  else parts.push(...renderDevices(net));
  return parts;
}

function renderDevices(net) {
  const parts = [];
  const pending = [];
  if (net.admin) {
    for (const r of net.requests) {
      pending.push(h("div", { class: "item" },
        h("div", {}, T("“{0}”申请加入", r.name || T("未命名设备")), h("span", { class: "small mono" }, T("指纹 {0}", r.fingerprint))),
        h("div", { class: "row" },
          h("button", {
            class: "secondary",
            onclick: () => confirmDialog(T("拒绝申请"), T("拒绝“{0}”加入？", r.name || r.fingerprint),
              () => api({ cmd: "deny", device: r.device })),
          }, T("拒绝")),
          h("button", { onclick: () => approve(net, r) }, T("核对并批准")))));
    }
    for (const m of net.members) {
      for (const s of m.offered_subnets.filter((s) => !m.subnets.includes(s))) {
        pending.push(h("div", { class: "item" },
          h("div", {}, T("“{0}”请求共享所在的局域网", memberName(m)), h("span", { class: "small mono" }, s)),
          h("div", { class: "row" }, h("button", { onclick: () => approveSubnet(net, m, s) }, T("批准")))));
      }
    }
  }
  if (pending.length) {
    parts.push(section(T("待处理"), null, h("div", { class: "panel list pending" }, pending)));
  }

  const rows = net.members.map((m) => {
    const b = memberBrief(m);
    // 设备名是按钮，点击范围经样式扩大到整行；复制图标在它上层
    return h("div", { class: "item open", title: m.me ? null : (m.path ? routeText(m) : reasonText(m)) },
      h("div", { class: "name" }, dot(b.kind), h("div", {},
        h("button", { class: "open", type: "button", onclick: () => go({ device: m.id }) }, memberName(m)),
        m.me && h("span", { class: "tag me" }, T("本机")),
        m.admin && h("span", { class: "tag" }, T("管理员")),
        m.owner && h("span", { class: "tag" }, m.owner),
        m.dns_name && h("div", { class: "copyable" },
          h("span", { class: "small" }, m.dns_name), copyIcon(m.dns_name, T("复制设备名"))))),
      h("div", { class: "ip copyable" },
        m.ipv4 && h("span", { class: "mono" }, m.ipv4), m.ipv4 && copyIcon(m.ipv4, T("复制虚拟 IP"))),
      h("span", { class: "conn " + (b.kind === "self" ? "sub" : b.kind) }, b.text));
  });
  parts.push(section(T("设备"), null, h("div", { class: "panel list" },
    h("div", { class: "item head" }, h("span", {}, T("名称")), h("span", { class: "ip" }, T("虚拟 IP")), h("span", {}, T("连接"))),
    rows)));

  const lans = net.members.flatMap((m) => m.subnets.map((s) => ({ m, s })));
  if (lans.length) {
    parts.push(section(T("可访问的局域网"), { note: T("其中没有安装 OpenFarLink 的设备（打印机、摄像头等）也能直接访问。") },
      h("div", { class: "panel list" }, lans.map(({ m, s }) => h("div", { class: "item" },
        h("span", { class: "mono" }, s),
        h("span", { class: "ip" }, T("经 {0}", memberName(m))),
        subnetState(m, s))))));
  }
  return parts;
}

// ── 子网路由 ──

function subnetState(m, s) {
  const approved = m.subnets.includes(s);
  const offered = m.offered_subnets.includes(s);
  if (approved && offered) {
    return m.inactive_subnets.includes(s)
      ? h("span", { class: "bad" }, T("未生效：与网络地址段或其他设备共享的网段重叠"))
      : h("span", { class: "ok" }, T("可以访问"));
  }
  if (approved) return h("span", { class: "warn" }, T("已批准，等待该设备开启共享"));
  return h("span", { class: "warn" }, T("等待管理员批准"));
}

function setSubnets(net, m, list) {
  return api({ cmd: "update", network: net.id, device: m.id, name: null, owner: null, ipv4: null, subnets: list });
}

function approveSubnet(net, m, s) {
  confirmDialog(T("批准共享局域网"),
    T("批准后，网络中的其他设备可以访问“{0}”所在的局域网 {1}。访问规则同样适用。", memberName(m), s),
    () => setSubnets(net, m, [...m.subnets, s]), false);
}

function renderSubnets(net, m) {
  const all = [...new Set([...m.subnets, ...m.offered_subnets])];
  if (!all.length) {
    return m.me ? [section(T("共享的局域网"), { note: T("本机没有共享所在的局域网，可在“本机”页中设置。") })] : [];
  }
  return [section(T("共享的局域网"), null, h("table", {}, h("tbody", {}, all.map((s) => h("tr", {},
    h("td", { class: "mono" }, s),
    h("td", {}, subnetState(m, s)),
    net.admin && h("td", { class: "row end" }, m.subnets.includes(s)
      ? h("button", {
        class: "link danger-text",
        onclick: () => confirmDialog(T("取消批准"), T("其他设备将不能再经“{0}”访问 {1}。", memberName(m), s),
          () => setSubnets(net, m, m.subnets.filter((x) => x !== s))),
      }, T("取消批准"))
      : h("button", { class: "link", onclick: () => approveSubnet(net, m, s) }, T("批准"))),
  )))))];
}

// 适用于某台设备的规则：直接指向它、指向它的归属或任何设备
function rulesFor(net, m) {
  return net.rules.map((r, i) => ({ spec: specOf(r), i }))
    .filter(({ spec }) => !spec.to || spec.to === m.id || (m.owner && spec.to === `@${m.owner}`));
}

function ruleActions(net, i) {
  if (!net.admin) return null;
  return h("td", { class: "row end" },
    h("button", { class: "link", onclick: () => editRule(net, i) }, T("修改")),
    h("button", { class: "link danger-text", onclick: () => removeRule(net, i) }, T("删除")));
}

function renderDevice(net, m) {
  const b = memberBrief(m);
  const parts = [
    h("div", { class: "section" },
      h("div", { class: "back" }, h("button", { class: "link", onclick: () => go({ device: null }) }, T("← 全部设备"))),
      h("div", { class: "page-head" },
        h("h2", { class: "row" }, dot(b.kind), memberName(m),
          m.me && h("span", { class: "tag me" }, T("本机")), m.admin && h("span", { class: "tag" }, T("管理员"))),
        net.admin && h("div", { class: "row" },
          h("button", { class: "secondary", onclick: () => editMember(net, m) }, T("修改名称和归属")),
          !m.me && h("button", {
            class: "danger",
            onclick: () => confirmDialog(T("移除设备"), T("把“{0}”移出网络“{1}”？它会立即断开。", memberName(m), net.name),
              async () => { await api({ cmd: "remove", network: net.id, device: m.id }); view.device = null; }),
          }, T("移出网络"))))),
    h("div", { class: "panel", style: "margin-top: 12px" }, facts([
      [T("连接"), memberState(m)],
      [T("虚拟 IP"), copyable(m.ipv4, T("复制虚拟 IP"))],
      [T("设备名"), copyable(m.dns_name, T("复制设备名"))],
      [T("归属"), m.owner || T("未设置")],
      [T("指纹"), h("span", { class: "mono" }, m.fingerprint)],
    ])),
  ];

  parts.push(...renderSubnets(net, m));

  const access = [];
  if (!net.default_deny) {
    access.push(h("p", {}, T("网络设为全部互通，所有设备都能访问它。")));
    if (net.admin) access.push(h("p", { class: "sub" }, T("想只允许部分设备访问，请在“访问控制”中改为按需开放。")));
  } else {
    const list = rulesFor(net, m);
    if (!list.length) access.push(h("p", {}, T("其他设备不能主动访问它。它主动发起的访问不受影响。")));
    else {
      access.push(h("table", {}, h("tbody", {}, list.map(({ spec, i }) => h("tr", {},
        h("td", {}, whoName(net, spec.from)),
        h("td", {}, serviceName(spec)),
        h("td", { class: "sub" }, spec.to === m.id ? "" : T("规则对象：{0}", whoName(net, spec.to))),
        ruleActions(net, i),
      )))));
    }
  }
  const allow = net.admin && net.default_deny
    && h("button", { class: "secondary", onclick: () => editRule(net, null, { to: m.id }) }, T("允许访问"));
  parts.push(section(T("谁能访问这台设备"), { action: allow }, access));
  return parts;
}

function syncNote(net) {
  const others = net.members.filter((m) => !m.me && m.standing === "member");
  const offline = others.filter((m) => !m.path).length;
  return h("p", { class: "sub" }, offline
    ? T("修改会立即送达在线的设备，{0} 台离线设备在下次连接时生效。", offline)
    : T("修改会立即送达所有设备。"));
}

function renderAccess(net) {
  const parts = [];
  const mode = (deny, title, text) => h("div", { class: "choice" + (net.default_deny === deny ? " active" : "") },
    h("div", {}, h("strong", {}, title), h("p", { class: "sub" }, text)),
    net.default_deny === deny ? h("span", { class: "ok" }, T("当前"))
      : net.admin && h("button", {
        class: "secondary",
        onclick: () => (deny ? switchToDeny(net) : switchToOpen(net)),
      }, T("改用")));
  parts.push(section(T("访问模式"), null,
    mode(false, T("全部互通"), T("网络中的设备可以互相访问，适合只有自己设备的网络。")),
    mode(true, T("按需开放"), T("只有规则放行的访问才能进行，适合与家人、同事共用的网络。"))));

  if (net.default_deny) {
    const body = [];
    if (!net.rules.length) body.push(h("p", {}, T("还没有规则，设备之间不能主动互访。")));
    else {
      body.push(h("table", {},
        h("thead", {}, h("tr", {}, h("th", {}, T("谁")), h("th", {}, T("可以访问")), h("th", {}, T("使用")), net.admin && h("th", {}))),
        h("tbody", {}, net.rules.map((r, i) => {
          const spec = specOf(r);
          return h("tr", {},
            h("td", {}, whoName(net, spec.from)),
            h("td", {}, whoName(net, spec.to)),
            h("td", {}, serviceName(spec)),
            ruleActions(net, i));
        }))));
    }
    if (net.admin) body.push(h("div", { style: "margin-top: 8px" }, syncNote(net)));
    parts.push(section(T("放行的访问"), {
      action: net.admin && h("button", { class: "secondary", onclick: () => editRule(net, null) }, T("允许访问")),
    }, body));
  } else if (net.rules.length) {
    parts.push(h("p", { class: "sub" }, T("已保存 {0} 条规则，改为按需开放后生效。", net.rules.length)));
  }

  // 定时刷新时保留已填写的内容和检查结果，设备或规则变化时才重建
  const key = [net.id, net.policy_version, ...net.members.map((m) => m.id + m.name)].join();
  if (!checkerCache || checkerCache.key !== key) checkerCache = { key, el: checker(net) };
  parts.push(section(T("为什么连不上"), { note: T("检查一台设备能否访问另一台设备上的服务。") }, checkerCache.el));
  return parts;
}

// 检查一台设备能否访问另一台设备的某项服务，结论由后台按实际规则给出
function checker(net) {
  const devices = net.members.filter((m) => m.name).map((m) => [m.id, memberName(m)]);
  const me = net.members.find((m) => m.me);
  const from = select(devices, me && me.id);
  const to = select(devices, (net.members.find((m) => !m.me) || {}).id);
  const service = servicePicker({ protocol: "tcp", ports: "3389" }, { allowAll: false });
  const result = h("div", { class: "result" });
  const run = async () => {
    result.replaceChildren();
    try {
      const s = service.read();
      const first = (s.ports || "").split(/[,-]/)[0];
      const port = first ? Number(first) : 0;
      if (s.protocol !== "icmp" && !(port >= 1 && port <= 65535)) throw new Error(T("端口无效"));
      const r = await api({ cmd: "check", network: net.id, from: from.value, to: to.value, protocol: s.protocol, port });
      result.append(h("p", { class: r.allowed ? "ok" : "bad" }, r.allowed ? T("能访问") : T("不能访问"), T("："), checkText(r)));
      const target = member(net, to.value);
      if (r.allowed && target && !target.me && !target.path) {
        result.append(h("p", { class: "sub" }, T("规则允许，但“{0}”目前未连接：{1}", memberName(target), reasonText(target) || T("可能已离线"))));
      }
      if (!r.allowed && net.admin && net.default_deny) {
        result.append(h("button", {
          class: "secondary",
          onclick: () => editRule(net, null, { from: from.value, to: to.value, protocol: s.protocol, ports: s.ports }),
        }, T("添加规则放行")));
      }
      if (r.allowed && s.protocol !== "icmp") {
        result.append(h("p", { class: "sub" }, T("如果仍然连不上，请检查对方的系统防火墙是否允许该端口，以及服务是否在运行。")));
      }
    } catch (e) {
      result.append(h("p", { class: "bad" }, e.message || String(e)));
    }
  };
  return h("div", { class: "card" },
    h("div", { class: "grid" },
      h("label", {}, T("从"), from),
      h("label", {}, T("访问"), to),
      h("label", {}, T("使用"), service.el)),
    h("div", { class: "row" }, h("button", { type: "button", onclick: run }, T("检查"))),
    result);
}

function setPolicy(net, change) {
  return api({
    cmd: "policy", network: net.id, relay: null, own_nodes_only: null, cert_days: null,
    default_deny: null, broadcast: null, broadcast_ports: null, ...change,
  });
}

function renderSettings(net) {
  const parts = [];
  const discovery = [settingRow(T("让局域网发现跨地点工作"),
    T("转发 mDNS 和 SSDP 报文，让投屏、打印机、共享文件夹等在不同地点之间也能互相发现。会增加少量流量。"),
    net.admin
      ? switchButton(net.broadcast, () => setPolicy(net, { broadcast: !net.broadcast }).then(refresh, alertError), T("让局域网发现跨地点工作"))
      : h("span", { class: net.broadcast ? "ok" : "sub" }, net.broadcast ? T("已开启") : T("未开启")))];
  if (net.broadcast) {
    const ports = net.broadcast_ports.join(", ");
    discovery.push(settingRow(T("其他广播端口"),
      ports ? T("另外转发这些 UDP 端口的广播：{0}。", ports) : T("局域网游戏等使用其他端口广播的软件，可在这里添加。"),
      net.admin && h("button", { class: "secondary", onclick: () => editBroadcastPorts(net) }, T("设置")), true));
  }
  parts.push(section(T("局域网发现"), null, h("div", { class: "panel" }, discovery)));

  if (net.admin) {
    const now = Date.now() / 1000;
    const invites = net.invites.filter((i) => i.expires > now);
    parts.push(section(T("尚未使用的邀请"), { note: invites.length ? null : T("没有尚未使用的邀请链接。") },
      invites.length > 0 && h("table", {}, h("tbody", {}, invites.map((i) => h("tr", {},
        h("td", {}, i.preauthorized ? T("预授权邀请") : T("需批准的邀请"),
          i.contested && h("span", { class: "small bad" }, T("被多台设备使用"))),
        h("td", { class: "sub" }, T("{0} 过期", new Date(i.expires * 1000).toLocaleString(lang === "en" ? "en" : "zh-CN"))),
        h("td", { class: "row end" }, h("button", {
          class: "link danger-text",
          onclick: () => confirmDialog(T("作废邀请"), T("作废后，这个链接不能再用于加入。"),
            () => api({ cmd: "revoke-invite", network: net.id, invite: i.id })),
        }, T("作废")))))))));
  }

  parts.push(section(T("退出网络"), null, h("div", { class: "panel" }, settingRow(T("退出“{0}”", net.name),
    T("本机将断开与该网络所有设备的连接，之后需要重新邀请才能加入。"),
    h("button", {
      class: "danger",
      onclick: () => confirmDialog(T("退出网络"), T("退出“{0}”？之后需要重新邀请才能加入。", net.name),
        () => api({ cmd: "leave", network: net.id })),
    }, T("退出网络"))))));
  return parts;
}

function editBroadcastPorts(net) {
  const ports = h("input", { type: "text", value: net.broadcast_ports.join(", "), placeholder: T("例如 4445, 27015") });
  openDialog(
    h("h3", {}, T("转发其他广播")),
    h("p", {}, T("一些局域网游戏和软件用 UDP 广播发现彼此。填写它们使用的端口，多个端口用逗号分隔。")),
    h("label", {}, T("UDP 端口"), ports),
    errorLine(),
    buttons(cancelButton(), submit(T("保存"), async () => {
      const list = ports.value.split(/[,，\s]+/).filter(Boolean).map((p) => {
        const n = Number(p);
        if (!Number.isInteger(n) || n < 1 || n > 65535) throw new Error(T("端口 {0} 无效", p));
        return n;
      });
      await setPolicy(net, { broadcast_ports: list });
    })),
  );
}

// ── 本机 ──

function addForward() {
  const nets = status.networks.filter((n) => n.members.some((m) => !m.me && m.name));
  if (!nets.length) {
    openDialog(h("h3", {}, T("端口转发")), h("p", {}, T("需要先加入网络，并且网络中有其他设备。")),
      buttons(h("button", { type: "button", onclick: closeDialog }, T("好"))));
    return;
  }
  const network = select(nets.map((n) => [n.id, n.name]), nets[0].id);
  const device = h("select");
  const fillDevices = () => {
    const net = nets.find((n) => n.id === network.value);
    device.replaceChildren(...net.members.filter((m) => !m.me && m.name)
      .map((m) => h("option", { value: m.id }, memberName(m))));
  };
  network.addEventListener("change", fillDevices);
  fillDevices();
  const service = servicePicker({ protocol: "tcp", ports: "3389" }, { allowAll: false, allowPing: false });
  const local = h("input", { type: "text", inputmode: "numeric" });
  const suggest = () => {
    try {
      const s = service.read();
      const port = Number((s.ports || "").split(/[,-]/)[0]);
      local.value = s.service?.local || (port && port < 1024 ? port + 10000 : port) || "";
    } catch {
      local.value = "";
    }
  };
  service.kind.addEventListener("change", suggest);
  service.ports.addEventListener("input", suggest);
  suggest();
  openDialog(
    h("h3", {}, T("添加端口转发")),
    h("p", { class: "sub" }, T("把另一台设备上的服务映射到本机端口。不需要虚拟网卡，也不改动系统设置。")),
    nets.length > 1 && h("label", {}, T("网络"), network),
    h("label", {}, T("设备"), device),
    h("label", {}, T("服务"), service.el),
    h("label", {}, T("本机端口"), local),
    errorLine(),
    buttons(cancelButton(), submit(T("添加"), async () => {
      const s = service.read();
      const port = Number((s.ports || "").split(",")[0]);
      if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error(T("请填写单个端口"));
      const l = Number(local.value);
      if (!Number.isInteger(l) || l < 1 || l > 65535) throw new Error(T("本机端口无效"));
      await api({ cmd: "forward-add", network: network.value, device: device.value, port, local: l, bind: null });
      const address = `127.0.0.1:${l}`;
      const key = s.service?.key;
      const how = key === "rdp" ? T("在“远程桌面连接”中输入 {0}", address)
        : key === "web" ? T("在浏览器中打开 {0}", `http://${address}`)
          : key === "ssh" ? T("运行 {0}", `ssh -p ${l} user@127.0.0.1`)
            : T("连接 {0}", address);
      openDialog(
        h("h3", {}, T("已添加")),
        h("p", {}, T("{0}，即可访问“{1}”的{2}。", how, device.selectedOptions[0].textContent, s.service ? T(s.service.name) : T("端口 {0}", port))),
        h("p", { class: "mono" }, address),
        buttons(copyButton(address, T("复制地址")), h("button", { type: "button", onclick: closeDialog }, T("完成"))),
      );
      return false;
    })),
  );
}

function forwardService(port) {
  const s = SERVICES.find((x) => x.protocol === "tcp" && x.ports === String(port));
  return s ? T(s.name) : T("端口 {0}", port);
}

function renderLocal() {
  const parts = [
    h("div", { class: "page-head" }, h("div", {},
      h("h1", {}, status.name || T("本机")),
      h("div", { class: "summary" },
        h("span", {}, T("指纹"), " ", h("span", { class: "mono" }, status.fingerprint)),
        h("span", {}, T("版本 {0}", status.version))))),
    overview(),
  ];

  const forwards = status.forwards.length
    ? h("table", {},
      h("thead", {}, h("tr", {}, h("th", {}, T("本机地址")), h("th", {}, T("转发到")), h("th", {}, T("状态")), h("th", {}))),
      h("tbody", {}, status.forwards.map((f) => h("tr", {},
        h("td", { class: "mono" }, f.listen),
        h("td", {}, T("{0} 的{1}", f.device, forwardService(f.port)), h("span", { class: "small" }, T("网络“{0}”", f.network))),
        h("td", {}, f.error
          ? h("span", { class: "bad" }, TB(f.error),
            f.error.includes("访问规则") && h("span", { class: "small" }, T("请管理员在“访问控制”中放行")))
          : h("span", { class: "ok" }, T("正常"))),
        h("td", { class: "row end" }, h("button", {
          class: "link danger-text",
          onclick: () => confirmDialog(T("删除端口转发"), T("不再在 {0} 上转发？", f.listen),
            () => api({ cmd: "forward-remove", listen: f.listen })),
        }, T("删除"))),
      ))))
    : null;
  parts.push(section(T("端口转发"), {
    note: forwards ? null : T("把其他设备上的远程桌面、网页等服务映射到本机端口。"),
    action: h("button", { class: "secondary", onclick: addForward }, T("添加端口转发")),
  }, forwards));

  parts.push(...renderShare());
  parts.push(...renderAssist());
  return parts;
}

function renderShare() {
  const title = T("共享本机所在的局域网");
  if (!status.local.can_share) {
    return [section(title, { note: T("目前只有 Linux 设备能共享所在的局域网。本机仍可访问其他设备共享的局域网。") })];
  }
  const note = T("让网络中的其他设备访问本机所在局域网中的打印机、摄像头等。需要管理员批准。");
  const nets = status.networks.filter((n) => n.standing === "member");
  if (!nets.length) return [section(title, { note: T("需要先加入网络。") })];
  return [section(title, { note }, h("div", { class: "panel" }, nets.map((n) => {
    const me = n.members.find((m) => m.me);
    return settingRow(n.name,
      n.shared_subnets.length
        ? n.shared_subnets.map((s) => h("span", { class: "row" }, h("span", { class: "mono" }, s), me ? subnetState(me, s) : ""))
        : T("未共享"),
      h("button", { class: "secondary", onclick: () => shareDialog(n) }, T("设置")));
  })))];
}

function shareDialog(net) {
  const candidates = [...new Set([...status.local.subnets, ...net.shared_subnets])];
  const boxes = candidates.map((s) => {
    const box = h("input", { type: "checkbox", checked: net.shared_subnets.includes(s) });
    return { s, box, el: h("label", { class: "check" }, box, h("span", { class: "mono" }, s)) };
  });
  const extra = h("input", { type: "text", placeholder: T("其他网段，例如 192.168.2.0/24，可留空") });
  openDialog(
    h("h3", {}, T("在“{0}”中共享局域网", net.name)),
    candidates.length
      ? h("p", {}, T("本机所在的网段："))
      : h("p", { class: "sub" }, T("没有检测到本机所在的局域网网段，可以手动填写。")),
    boxes.map((b) => b.el),
    h("label", {}, T("其他网段"), extra),
    h("p", { class: "sub" }, T("本机会为其他设备转发到这些网段的连接，并做地址转换，不需要改动路由器。全部取消勾选即停止共享。")),
    errorLine(),
    buttons(cancelButton(), submit(T("保存"), async () => {
      const list = boxes.filter((b) => b.box.checked).map((b) => b.s);
      list.push(...extra.value.split(/[,，\s]+/).filter(Boolean));
      await api({ cmd: "share", network: net.id, subnets: list });
    })),
  );
}

function bytes(n) {
  return n >= 1e9 ? `${(n / 1e9).toFixed(1)} GB` : `${(n / 1e6).toFixed(1)} MB`;
}

function renderAssist() {
  const a = status.assist;
  const rows = [settingRow(T("帮助其他用户建立连接"),
    T("帮助其他 OpenFarLink 用户的设备互相找到对方。本机看不到内容，但能看到两端的 IP 地址。"),
    switchButton(a.strangers_enabled, () => setSetting("assist_strangers", a.strangers_enabled ? "off" : "on"), T("帮助其他用户建立连接")))];
  if (a.strangers_enabled) {
    const limit = a.relay_monthly_mb ? T("每月最多 {0}", bytes(a.relay_monthly_mb * 1e6)) : T("不限流量");
    rows.push(settingRow(T("为其他用户转发"),
      [T("对方无法直连时，经本机转发加密的数据，会占用上传带宽。"), a.relay_strangers && " ",
        a.relay_strangers && h("span", {}, T("流量：{0}", limit), h("button", { class: "link", onclick: editRelayLimit }, T("修改")))],
      switchButton(a.relay_strangers, () => setSetting("relay_strangers", a.relay_strangers ? "off" : "on"), T("为其他用户转发")), true));
  }
  rows.push(settingRow(T("为自己网络中的设备转发"), T("同一网络中的其他设备无法直连时，可经本机中转。"),
    switchButton(a.relay_members, () => setSetting("relay_members", a.relay_members ? "off" : "on"), T("为自己网络中的设备转发"))));

  let note = null;
  if (a.strangers_enabled && (a.reachable || a.class === "introducible")) {
    const list = [T("本月协调 {0} 台设备，{1}", a.strangers, bytes(a.month_bytes))];
    if (a.relay_strangers) list.push(T("转发 {0} 条通道，{1}", a.stranger_relays, bytes(a.relay_month_bytes)));
    if (a.dht) list.push(T("DHT 路由表 {0} 个节点", a.dht[0]));
    note = list.join(T("；"));
  } else if (a.strangers_enabled && a.reachable === false && a.class !== "introducible") {
    note = T("其他设备无法连入本机，目前无法协助他人。");
  }
  const admin = tauri && navigator.userAgent.includes("Windows") ? T("修改这些设置时，Windows 会请求管理员确认。") : null;
  return [section(T("协助其他用户"), { note }, h("div", { class: "panel" }, rows), admin && h("p", { class: "sub", style: "margin-top: 8px" }, admin))];
}

// 修改本机设置。Windows 上由界面请求管理员确认
async function setSetting(key, value) {
  try {
    if (tauri) await tauri.core.invoke("set_setting", { key, value });
    else await api({ cmd: "set", key, value });
    await refresh();
  } catch (e) {
    if (String(e.message || e) !== "CANCELLED") alertError(e);
  }
}

function editRelayLimit() {
  const a = status.assist;
  const gb = h("input", { type: "text", inputmode: "numeric", value: a.relay_monthly_mb ? String(a.relay_monthly_mb / 1000) : "" });
  openDialog(
    h("h3", {}, T("转发流量上限")),
    h("label", {}, T("每月最多转发（GB），留空表示不限"), gb),
    errorLine(),
    buttons(cancelButton(), submit(T("保存"), async () => {
      const v = gb.value.trim();
      const n = v ? Number(v) : 0;
      if (!(n >= 0) || !Number.isFinite(n)) throw new Error(T("请填写数字"));
      const mb = String(Math.round(n * 1000));
      if (tauri) await tauri.core.invoke("set_setting", { key: "relay_monthly_mb", value: mb });
      else await api({ cmd: "set", key: "relay_monthly_mb", value: mb });
    })),
  );
}

function render() {
  renderSidebar();
  renderBanner();
  const content = $("content");
  if (!status) {
    content.replaceChildren(h("div", { class: "empty" }, T("正在连接后台服务……")));
    return;
  }
  if (view.page === "local") {
    content.replaceChildren(...renderLocal());
    return;
  }
  const net = status.networks.find((n) => n.id === view.net) || status.networks[0];
  if (!net) {
    content.replaceChildren(h("div", { class: "empty" },
      h("h1", {}, T("本机尚未加入任何网络")),
      h("p", {}, T("在第一台设备上创建网络，再从它邀请其他设备；或者加入已有的网络。")),
      h("div", { class: "row" },
        h("button", { onclick: createNetwork }, T("创建网络")),
        h("button", { class: "secondary", onclick: joinNetwork }, T("加入网络")))));
    return;
  }
  if (net.id !== view.net) view = { page: "network", net: net.id, tab: "devices", device: null };
  content.replaceChildren(...renderNetwork(net));
}

function alertError(e) {
  lastError = e.message || String(e);
  render();
}

// 定时刷新时，若正在页面中填写内容（例如访问检查），只更新侧栏，以免打断输入
async function refresh() {
  try {
    status = await api({ cmd: "status" });
    lastError = null;
  } catch (e) {
    status = null;
    lastError = e.message || String(e);
  }
  const active = document.activeElement;
  const busy = active && $("content").contains(active) && /^(INPUT|SELECT|TEXTAREA)$/.test(active.tagName);
  if (busy) {
    renderSidebar();
    renderBanner();
  } else {
    render();
  }
}

// 页面中固定的文字和语言切换
function applyLang() {
  document.documentElement.lang = lang === "en" ? "en" : "zh-CN";
  $("create").textContent = T("创建网络");
  $("join").textContent = T("加入网络");
  $("nets-title").textContent = T("我的网络");
  $("lang").textContent = lang === "en" ? "中文" : "English";
  if (tauri) tauri.core.invoke("set_lang", { lang }).catch(() => {});
}

function switchLang() {
  lang = lang === "en" ? "zh" : "en";
  try {
    localStorage.setItem("ofl-lang", lang);
  } catch {
    // 无法保存时只在本次生效
  }
  checkerCache = null;
  applyLang();
  render();
}

$("create").addEventListener("click", createNetwork);
$("join").addEventListener("click", joinNetwork);
$("lang").addEventListener("click", switchLang);
applyLang();
refresh();
setInterval(() => { if (!dialog.open) refresh(); }, REFRESH_MS);

// ── 示例数据，仅在浏览器中预览时使用 ──

function demo(request) {
  if (!sample) sample = demoStatus();
  const net = sample.networks[0];
  const find = (key) => net.members.find((m) => m.id === key || m.name === key);
  const keyOf = (k) => (!k ? "" : k.startsWith("@") ? k : find(k).id);
  const nameOf = (k) => (!k ? "*" : k.startsWith("@") ? k : find(k).name);
  switch (request.cmd) {
    case "status":
      return { result: "status", ...structuredClone(sample) };
    case "access":
      if (request.base !== net.policy_version) {
        return { result: "error", message: "访问规则刚被其他管理员修改过，请查看最新的规则后重试" };
      }
      if (request.default_deny != null) net.default_deny = request.default_deny;
      if (request.rules) {
        net.rules = request.rules.map((r) => ({
          from: nameOf(r.from), to: nameOf(r.to), protocol: r.protocol || "any", ports: r.ports || "全部",
          from_key: keyOf(r.from), to_key: keyOf(r.to),
        }));
      }
      net.policy_version += 1;
      return { result: "done" };
    case "check": {
      if (!net.default_deny) return { result: "check", allowed: true, verdict: "open", reason: "" };
      const [f, t] = [find(request.from), find(request.to)];
      const sel = (k, m) => !k || k === m.id || k === `@${m.owner}`;
      const i = net.rules.findIndex((r) => sel(r.from_key, f) && sel(r.to_key, t)
        && (r.protocol === "any" || r.protocol === request.protocol)
        && (request.protocol === "icmp" || r.ports === "全部" || r.ports.split(",").includes(String(request.port))));
      return i < 0
        ? { result: "check", allowed: false, verdict: "denied", reason: "" }
        : { result: "check", allowed: true, verdict: "rule", rule: i + 1, reason: "" };
    }
    case "update": {
      const m = find(request.device);
      if (request.name) m.name = request.name;
      if (request.owner != null) m.owner = request.owner;
      if (request.subnets) m.subnets = request.subnets;
      return { result: "done" };
    }
    case "policy":
      if (request.broadcast != null) net.broadcast = request.broadcast;
      if (request.broadcast_ports) net.broadcast_ports = request.broadcast_ports;
      return { result: "done" };
    case "share":
      net.shared_subnets = request.subnets;
      net.members[0].subnets = request.subnets;
      net.members[0].offered_subnets = request.subnets;
      return { result: "done" };
    case "set": {
      const a = sample.assist;
      const on = request.value === "on";
      if (request.key === "assist_strangers") a.strangers_enabled = on;
      if (request.key === "relay_strangers") a.relay_strangers = on;
      if (request.key === "relay_members") a.relay_members = on;
      if (request.key === "relay_monthly_mb") a.relay_monthly_mb = Number(request.value);
      return { result: "done" };
    }
    case "forward-add":
      sample.forwards.push({
        listen: `127.0.0.1:${request.local}`, network: net.name, device: find(request.device).name,
        port: request.port, error: null,
      });
      return { result: "done" };
    case "forward-remove":
      sample.forwards = sample.forwards.filter((f) => f.listen !== request.listen);
      return { result: "done" };
    default:
      return { result: "error", message: "预览模式不能执行此操作" };
  }
}

function demoStatus() {
  const member = (name, ip, extra) => ({
    id: Math.random().toString(16).slice(2).padEnd(64, "0"), name, owner: "", fingerprint: "1a2b-3c4d-5e6f-7a8b",
    ipv4: ip, ipv6: "", dns_name: `${name}.home.ofl.internal`, subnets: [], inactive_subnets: [], offered_subnets: [],
    admin: false, me: false, standing: "member", expires: 0, path: null, rtt_ms: null, reason: null, ...extra,
  });
  const members = [
    member("办公室电脑", "10.60.56.2", { me: true, admin: true, owner: "我" }),
    member("nas", "10.60.56.3", {
      path: "直连 203.0.113.7:41641", route: { kind: "direct", detail: "203.0.113.7:41641" }, rtt_ms: 8.4, subnets: ["192.168.1.0/24"], offered_subnets: ["192.168.1.0/24", "192.168.5.0/24"],
    }),
    member("笔记本", "10.60.56.4", { owner: "小王", path: "经节点 3f2a 转发", route: { kind: "node", detail: "3f2a91c0" }, rtt_ms: 46.2 }),
    member("旧电脑", "10.60.56.5", { owner: "小王", reason: "对方离线", reason_code: "PEER_NOT_FOUND" }),
  ];
  return {
    version: "0.1.0", device: "", name: "办公室电脑", fingerprint: "9f3e-21aa-07c4-b6d0",
    joins: [], notices: [],
    nodes: [{ id: "8faf2f2a", addrs: [], member: false, relay: true, connected: true, error: null },
      { id: "533725d7", addrs: [], member: false, relay: true, connected: true, error: null }],
    local: { subnets: ["192.168.31.0/24"], can_share: true, subnet_routing: false },
    forwards: [{ listen: "127.0.0.1:13389", network: "家里", device: "nas", port: 3389, error: null }],
    assist: {
      notice_needed: false, strangers_enabled: true, reachable: true, paused: null, strangers: 3, month_bytes: 2.1e6,
      relay_strangers: true, stranger_relays: 1, relay_month_bytes: 3.4e8, dht: [12, 40], relay_members: true,
      relay_monthly_mb: 0,
    },
    networks: [{
      id: "demo", name: "家里", range: "10.60.56.0/24", admin: true, standing: "member", interface: "ofl-demo",
      domain: "home.ofl.internal", invites: [], nodes: [], relay: "any", own_nodes_only: false,
      default_deny: true, broadcast: false, broadcast_ports: [], policy_version: 3, shared_subnets: [], backup_pending: true,
      rules: [
        { from: "@小王", to: "nas", protocol: "tcp", ports: "445", from_key: "@小王", to_key: members[1].id },
        { from: "*", to: "*", protocol: "icmp", ports: "全部", from_key: "", to_key: "" },
      ],
      requests: [{ device: "x", name: "新笔记本", fingerprint: "77aa-1234-beef-0001" }],
      members,
    }],
  };
}
