// 主页脚本：连接过程的分步演示、识别访客的系统。
// 只做增强：没有脚本时内容完整可读，分步演示显示最终状态，章节全部列出。
(function () {
  "use strict";
  var root = document.documentElement;
  var calm = matchMedia("(prefers-reduced-motion: reduce)").matches;
  var top = 64;

  // 连接过程：整段固定在屏幕上，按滚过的比例分成五步；点步骤条跳到对应一步
  var stage = document.getElementById("stage");
  var track = document.querySelector(".story-track");
  var chapters = document.querySelectorAll(".chapters li");
  var steps = document.querySelectorAll(".dots button");
  var current = 0;

  function setStep(n) {
    if (n === current) return;
    current = n;
    stage.dataset.step = n;
    chapters.forEach(function (li) { li.classList.toggle("active", li.dataset.step === String(n)); });
    steps.forEach(function (b) {
      if (b.dataset.go === String(n)) b.setAttribute("aria-current", "step");
      else b.removeAttribute("aria-current");
    });
  }

  function span() {
    return track.offsetHeight - (innerHeight - top);
  }

  function follow() {
    var passed = top - track.getBoundingClientRect().top;
    var share = Math.min(Math.max(passed / span(), 0), 0.999);
    setStep(Math.floor(share * 5) + 1);
  }

  if (stage && track) {
    steps.forEach(function (b) {
      b.addEventListener("click", function () {
        var n = Number(b.dataset.go);
        var y = track.getBoundingClientRect().top + scrollY - top + span() * (n - 0.5) / 5;
        scrollTo({ top: y, behavior: calm ? "auto" : "smooth" });
      });
    });
    var queued = false;
    var tick = function () {
      if (queued) return;
      queued = true;
      requestAnimationFrame(function () {
        queued = false;
        follow();
      });
    };
    addEventListener("scroll", tick, { passive: true });
    addEventListener("resize", tick);
    follow();
  }

  // 代码块的复制按钮：只复制当前语言显示的那一段
  document.querySelectorAll("pre").forEach(function (pre) {
    var button = document.createElement("button");
    button.type = "button";
    button.className = "copy";
    var idle = '<span lang="zh">复制</span><span lang="en">Copy</span>';
    button.innerHTML = idle;
    button.addEventListener("click", function () {
      var shown = Array.prototype.filter.call(pre.querySelectorAll("code"), function (c) {
        return c.getClientRects().length > 0;
      })[0];
      var text = (shown || pre).textContent.replace(/\s+$/, "");
      var copied = function () {
        button.classList.add("done");
        button.innerHTML = '<span lang="zh">已复制</span><span lang="en">Copied</span>';
        setTimeout(function () {
          button.classList.remove("done");
          button.innerHTML = idle;
        }, 1600);
      };
      // 浏览器不支持或拒绝剪贴板接口时，退回到选中文本再复制
      var fallback = function () {
        var area = document.createElement("textarea");
        area.value = text;
        area.style.position = "fixed";
        area.style.opacity = "0";
        document.body.appendChild(area);
        area.select();
        try { if (document.execCommand("copy")) copied(); } catch (e) {}
        area.remove();
      };
      if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(text).then(copied, fallback);
      } else {
        fallback();
      }
    });
    // 按钮放在外层，代码横向滚动时按钮不跟着移动
    var box = document.createElement("div");
    box.className = "code";
    pre.parentNode.insertBefore(box, pre);
    box.appendChild(pre);
    box.appendChild(button);
  });

  // 识别访客的系统：首屏按钮写明系统，对应的下载排在最前
  var ua = navigator.userAgent;
  var os = /Android/i.test(ua) ? "android"
    : /iPhone|iPad|iPod/i.test(ua) || (/Mac/i.test(ua) && navigator.maxTouchPoints > 1) ? null
    : /Mac/i.test(ua) ? "macos"
    : /Windows/i.test(ua) ? "windows"
    : /Linux|X11/i.test(ua) ? "linux"
    : null;
  var card = os && document.querySelector('.downloads [data-os="' + os + '"]');
  if (card) {
    var title = card.querySelector("h3");
    var name = title.textContent.trim();
    card.classList.add("mine");
    title.insertAdjacentHTML("beforeend", '<span class="mine-tag"><span lang="zh">你的系统</span><span lang="en">Your system</span></span>');
    var get = document.getElementById("get");
    if (get) {
      get.innerHTML = '<span lang="zh">下载 ' + name + ' 版</span><span lang="en">Download for ' + name + "</span>";
    }
  }
})();
