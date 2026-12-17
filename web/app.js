(() => {
  let latestReport = null;
  let currentFilter = "all";
  let currentScanToken = 0;

  const $ = (id) => document.getElementById(id);

  async function fetchJsonWithTimeout(url, options = {}, timeoutMs = 8000) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      const res = await fetch(url, { ...options, signal: ctrl.signal });
      const data = await res.json();
      return { res, data };
    } finally {
      clearTimeout(timer);
    }
  }

  function showBanner(msg, type = "") {
    const el = $("banner");
    el.textContent = msg;
    el.className = `banner ${type}`;
    el.classList.remove("hidden");
  }

  function hideBanner() {
    $("banner").classList.add("hidden");
  }

  function setProgress(pct, msg) {
    $("scanProgressWrap").classList.remove("hidden");
    $("scanProgressBar").style.width = `${Math.max(0, Math.min(100, pct))}%`;
    $("scanProgressText").textContent = `${pct}% · ${msg}`;
  }

  function hideProgress() {
    setTimeout(() => $("scanProgressWrap").classList.add("hidden"), 450);
  }

  function scoreColor(score) {
    if (score >= 85) return "#10b981";
    if (score >= 70) return "#38bdf8";
    if (score >= 55) return "#f59e0b";
    return "#ef4444";
  }

  function pillClass(level) {
    if (level === "good" || level === "推荐" || level === "可以") return "pill-good";
    if (level === "warn" || level === "看情况") return "pill-warn";
    if (level === "bad" || level === "不建议") return "pill-bad";
    return "pill-info";
  }

  function isNativeFn(fn) {
    if (typeof fn !== "function") return false;
    try {
      return Function.prototype.toString.call(fn).includes("[native code]");
    } catch (_e) {
      return false;
    }
  }

  /**
   * 采集浏览器防篡改真实度探针（检测是否有伪装插件导致矛盾被判“高度篡改”）
   */
  function collectAntiTamperProbes(tz) {
    const hooked = [];
    try {
      if (window.HTMLCanvasElement && !isNativeFn(HTMLCanvasElement.prototype.toDataURL)) hooked.push("Canvas.toDataURL");
      if (window.CanvasRenderingContext2D && !isNativeFn(CanvasRenderingContext2D.prototype.getImageData)) hooked.push("Canvas.getImageData");
      if (window.WebGLRenderingContext && !isNativeFn(WebGLRenderingContext.prototype.getParameter)) hooked.push("WebGL.getParameter");
      if (window.AudioBuffer && !isNativeFn(AudioBuffer.prototype.getChannelData)) hooked.push("Audio.getChannelData");
    } catch (_e) {}

    const RTCPC = window.RTCPeerConnection || window.webkitRTCPeerConnection || window.mozRTCPeerConnection;
    const webrtcNative = RTCPC ? isNativeFn(RTCPC) : false;

    // 校验 Date.getTimezoneOffset() 与 Intl 时区是否自洽
    let tzOffsetConsistent = true;
    try {
      if (tz) {
        const now = new Date();
        const localOffsetMin = -now.getTimezoneOffset(); // 东正西负
        const parts = new Intl.DateTimeFormat("en-US", {
          timeZone: tz,
          timeZoneName: "shortOffset",
        }).formatToParts(now);
        const tzPart = (parts.find((p) => p.type === "timeZoneName") || {}).value || "";
        const m = tzPart.match(/GMT([+-])(\d{1,2})(?::?(\d{2}))?/);
        if (m) {
          const sign = m[1] === "+" ? 1 : -1;
          const intlOffsetMin = sign * (parseInt(m[2], 10) * 60 + parseInt(m[3] || "0", 10));
          tzOffsetConsistent = Math.abs(localOffsetMin - intlOffsetMin) <= 1;
        }
      }
    } catch (_e) {}

    const geomOk =
      window.outerWidth >= window.innerWidth &&
      window.screen.width >= window.innerWidth &&
      window.devicePixelRatio > 0;

    return {
      webdriver: Boolean(navigator.webdriver),
      tz_offset_consistent: tzOffsetConsistent,
      webrtc_native: webrtcNative,
      hooked_apis: hooked,
      geometry_ok: geomOk,
      screen: `${window.screen.width}x${window.screen.height}`,
      dpr: window.devicePixelRatio || 1,
      cores: navigator.hardwareConcurrency || "—",
    };
  }

  /**
   * 真实浏览器端 WebRTC STUN 泄漏探测
   */
  async function probeBrowserWebRTC() {
    const result = { supported: true, public_ips: [], local_ips: [], mdns: [] };
    const RTCPC = window.RTCPeerConnection || window.webkitRTCPeerConnection || window.mozRTCPeerConnection;
    if (!RTCPC) {
      result.supported = false;
      return result;
    }

    return new Promise((resolve) => {
      let settled = false;
      const pubSet = new Set();
      const locSet = new Set();
      const mdnsSet = new Set();

      let pc;
      try {
        pc = new RTCPC({
          iceServers: [
            { urls: "stun:stun.l.google.com:19302" },
            { urls: "stun:stun.cloudflare.com:3478" },
            { urls: "stun:global.stun.twilio.com:3478" },
          ],
        });
      } catch (_e) {
        result.supported = false;
        resolve(result);
        return;
      }

      const finish = () => {
        if (settled) return;
        settled = true;
        try { pc.close(); } catch (_e) {}
        result.public_ips = Array.from(pubSet);
        result.local_ips = Array.from(locSet);
        result.mdns = Array.from(mdnsSet);
        resolve(result);
      };

      const timer = setTimeout(finish, 2000);

      pc.onicecandidate = (evt) => {
        if (!evt || !evt.candidate || !evt.candidate.candidate) {
          clearTimeout(timer);
          finish();
          return;
        }
        const cand = evt.candidate.candidate;
        const mdnsMatches = cand.match(/[a-f0-9-]{36}\.local/gi);
        if (mdnsMatches) mdnsMatches.forEach((m) => mdnsSet.add(m));

        const ipv4Matches = cand.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || [];
        for (const ip of ipv4Matches) {
          if (
            ip.startsWith("10.") ||
            ip.startsWith("192.168.") ||
            ip.startsWith("127.") ||
            ip.startsWith("0.") ||
            /^172\.(1[6-9]|2\d|3[0-1])\./.test(ip)
          ) {
            locSet.add(ip);
          } else {
            pubSet.add(ip);
          }
        }
      };

      try {
        pc.createDataChannel("netpure-probe");
        pc.createOffer()
          .then((offer) => pc.setLocalDescription(offer))
          .catch(() => { clearTimeout(timer); finish(); });
      } catch (_e) {
        clearTimeout(timer);
        finish();
      }
    });
  }

  async function collectClientProbes() {
    let tz = "";
    try {
      tz = Intl.DateTimeFormat().resolvedOptions().timeZone || "";
    } catch (_e) {}

    const [webrtc, antiTamper] = await Promise.all([
      probeBrowserWebRTC(),
      Promise.resolve(collectAntiTamperProbes(tz)),
    ]);

    return {
      webrtc,
      anti_tamper: antiTamper,
      timezone: tz,
      language: navigator.language || "",
      languages: navigator.languages || [],
      platform: navigator.platform || "Linux",
      user_agent: navigator.userAgent || "",
    };
  }

  function renderReport(report) {
    latestReport = report;
    $("btnExport").disabled = false;

    const s = report.summary;
    const col = scoreColor(s.score);

    // 1. Hero Gauge & Summary
    const circumference = 2 * Math.PI * 52;
    const offset = circumference * (1 - Math.max(0, Math.min(100, s.score)) / 100);
    const ring = $("gaugeRing");
    ring.style.strokeDashoffset = offset.toFixed(1);
    ring.style.stroke = col;

    $("scoreVal").textContent = s.score;
    $("scoreVal").style.color = col;
    $("gradeVal").textContent = s.grade;
    $("gradeVal").style.color = col;

    $("exitIp").textContent = s.ip;
    $("netTypeBadge").textContent = `${s.network_type} · 机房倾向 ${s.dc_confidence}%`;
    $("netTypeBadge").className = `pill ${s.network_type === "机房" ? "pill-warn" : "pill-good"}`;
    $("scanMeta").textContent = `检测耗时 ${report.duration_s}s · ${report.timestamp}`;
    $("ipSubline").textContent = `${s.location} · ${s.isp} ${s.asn ? `(${s.asn})` : ""}`;
    $("verdictTitle").textContent = s.verdict_title;
    $("verdictDesc").textContent = s.verdict_desc;

    $("breakdownStats").textContent = `评分依据：${s.deductions.length} 项扣分 · ${s.bonuses.length} 项加分`;
    const chipsHtml = [
      ...s.deductions.map((d) => `<span class="chip chip-neg" title="${escapeHtml(d.reason)}">${escapeHtml(d.label)} ${d.delta} 分</span>`),
      ...s.bonuses.map((b) => `<span class="chip chip-pos" title="${escapeHtml(b.reason)}">${escapeHtml(b.label)} +${b.delta} 分</span>`),
    ].join("");
    $("breakdownChips").innerHTML = chipsHtml || '<span class="pill pill-neutral">暂无评分项</span>';

    const proxy = report.remediation.proxy;
    $("proxyBadge").textContent = proxy ? `代理保护中: ${proxy}` : "当前直连模式";
    $("proxyBadge").className = `pill ${proxy ? "pill-good" : "pill-info"}`;

    // 2. Remediation Panel
    renderRemediation(report.remediation);

    // 2.5 Anti-Tamper Authenticity Audit
    const at = report.anti_tamper || { score: 100, level: "good", label: "自然真实", checks: [] };
    $("antiTamperBadge").textContent = `${at.score} 分 · ${at.label}`;
    $("antiTamperBadge").className = `pill ${pillClass(at.level)}`;
    $("antiTamperGrid").innerHTML = (at.checks || []).map((c) => `
      <div class="test-item">
        <div class="test-head">
          <span class="test-name">${escapeHtml(c.name)}</span>
          <span class="pill ${pillClass(c.status)}">${escapeHtml(c.value)}</span>
        </div>
        <div class="test-detail">${escapeHtml(c.detail)}</div>
      </div>
    `).join("");

    // 3. Scenarios
    $("scenariosGrid").innerHTML = report.scenarios.map((sc) => {
      const c = scoreColor(sc.score);
      return `
        <div class="scenario-card">
          <div class="scenario-top">
            <span class="scenario-name">${escapeHtml(sc.name)}</span>
            <span class="pill ${pillClass(sc.badge)}">${escapeHtml(sc.badge)}</span>
          </div>
          <div class="scenario-score-row">
            <span class="scenario-score" style="color:${c}">${sc.score}</span>
            <span style="font-size:12px;color:var(--muted)">/ 100</span>
          </div>
          <div class="bar-track"><div class="bar-fill" style="width:${sc.score}%;background:${c}"></div></div>
          <div class="scenario-reason">${escapeHtml(sc.reason)}</div>
        </div>
      `;
    }).join("");

    // 4. Local Tests
    $("localTestMeta").textContent = `已完成 ${report.local_tests.length} 项实测`;
    $("localTestsGrid").innerHTML = report.local_tests.map((t) => `
      <div class="test-item">
        <div class="test-head">
          <span class="test-name">${escapeHtml(t.name)}</span>
          <div class="test-right">
            ${t.delta ? `<span class="delta-tag ${t.delta.startsWith("+") ? "delta-pos" : "delta-neg"}">${escapeHtml(t.delta)}</span>` : ""}
            <span class="pill ${pillClass(t.level)}">${escapeHtml(t.status)}</span>
          </div>
        </div>
        <div class="test-detail">${escapeHtml(t.detail)}</div>
      </div>
    `).join("");

    // 5. Basic Info & ASN
    const bi = report.basic_info;
    const kvPairs = [
      ["国外出口 IP", bi.ip || "—"],
      ["国内直连 IP", bi.domestic_ip || "未探测到"],
      ["地理位置", bi.location || "—"],
      ["地理坐标", bi.coords || "—"],
      ["IP 归属时区", bi.timezone || "—"],
      ["运营商 / ASN", bi.isp_asn || "—"],
      ["AS 名称", bi.as_name || "—"],
      ["BGP 路由前缀", bi.prefix || "—"],
      ["RPKI 路由签名", bi.rpki || "unknown"],
      ["PTR 反向解析", bi.ptr || "无"],
      ["RDAP 归属 / 原生判定", `${bi.asn_country || "—"} · ${bi.is_native_ip === true ? "原生 IP" : bi.is_native_ip === false ? "广播 IP" : "待确认"}`],
      ["ASN 宣告规模 / 注册", `${bi.announced_v4_prefixes ?? "—"} 个 IPv4 前缀 · ${bi.asn_registered || "—"}`],
    ];
    $("basicInfoGrid").innerHTML = kvPairs.map(([k, v]) => `
      <div class="kv-item">
        <div class="kv-key">${escapeHtml(k)}</div>
        <div class="kv-val">${escapeHtml(String(v))}</div>
      </div>
    `).join("");

    // 6. Detailed Indicators
    renderIndicators();

    // 7. Speed & Services
    const sp = report.speed_detail;
    const allSpeed = [
      ...(sp.cn || []).map((x) => ({ ...x, tag: "国内直连" })),
      ...(sp.global || []).map((x) => ({ ...x, tag: "国外代理" })),
      ...(sp.services || []).map((x) => ({ ...x, tag: x.category || "服务" })),
    ];
    $("speedDetailGrid").innerHTML = allSpeed.map((item) => `
      <div class="speed-item">
        <div>
          <div class="speed-name">${escapeHtml(item.name)}</div>
          <div class="speed-cat">${escapeHtml(item.tag)}</div>
        </div>
        <span class="speed-ms ${item.reachable ? "delta-pos" : "delta-neg"}">
          ${item.reachable ? `${item.latency_ms} ms` : "不可达"}
        </span>
      </div>
    `).join("");
  }

  function renderRemediation(rem) {
    $("fixItemsGrid").innerHTML = rem.items.map((item) => {
      const badgeCls = item.severity === "high" ? "pill-bad" : (item.needed ? "pill-warn" : "pill-good");
      return `
        <label class="fix-item">
          <input type="checkbox" class="fix-chk" value="${escapeHtml(item.id)}" ${item.needed ? "checked" : ""} />
          <div>
            <div class="fix-item-title">
              <span>${escapeHtml(item.title)}</span>
              <span class="pill ${badgeCls}">${escapeHtml(item.status_text)}</span>
            </div>
            <div class="fix-item-desc">${escapeHtml(item.action_desc)}</div>
          </div>
        </label>
      `;
    }).join("");

    const sel = $("usTzSelect");
    sel.innerHTML = (rem.us_timezones || []).map((tz) =>
      `<option value="${escapeHtml(tz.id)}" ${tz.id === rem.recommended_tz ? "selected" : ""}>${escapeHtml(tz.label)}</option>`
    ).join("");
  }

  function renderIndicators() {
    if (!latestReport) return;
    const all = latestReport.indicators || [];
    const issues = all.filter((i) => i.status !== "good");
    const goods = all.filter((i) => i.status === "good");

    $("cntAll").textContent = all.length;
    $("cntIssue").textContent = issues.length;
    $("cntGood").textContent = goods.length;

    const list = currentFilter === "issue" ? issues : currentFilter === "good" ? goods : all;
    $("indicatorsList").innerHTML = list.map((ind) => `
      <div class="ind-row">
        <div>
          <div class="ind-name">${escapeHtml(ind.name)}</div>
          <div class="ind-detail">${escapeHtml(ind.detail)}</div>
        </div>
        <div class="ind-right">
          ${ind.delta ? `<span class="delta-tag ${ind.delta.startsWith("+") ? "delta-pos" : "delta-neg"}">${escapeHtml(ind.delta)}</span>` : ""}
          <span class="pill ${pillClass(ind.status)}">${escapeHtml(ind.value)}</span>
        </div>
      </div>
    `).join("");
  }

  async function loadSnapshots() {
    try {
      const res = await fetch("/api/snapshots");
      const data = await res.json();
      const snaps = data.snapshots || [];
      $("snapCount").textContent = snaps.length;
      if (!snaps.length) {
        $("snapshotsList").innerHTML = '<div style="padding:6px 0">尚未执行修复，暂无历史快照。首次修复时会自动保存原始网络基线。</div>';
        return;
      }
      $("snapshotsList").innerHTML = snaps.map((s) => `
        <div class="snap-row">
          <div>
            <strong>${escapeHtml(s.id)}</strong> · ${escapeHtml(s.label)}
            <span style="color:var(--muted);margin-left:8px">${escapeHtml(s.created_at)} · 时区 ${escapeHtml(s.timezone)}</span>
          </div>
          <button class="btn btn-ghost btn-restore-one" data-snap="${escapeHtml(s.id)}" style="padding:4px 10px;font-size:12px">回滚至此快照</button>
        </div>
      `).join("");

      document.querySelectorAll(".btn-restore-one").forEach((btn) => {
        btn.addEventListener("click", () => handleRestore(btn.dataset.snap));
      });
    } catch (_e) {}
  }

  function finishScanUI() {
    $("btnScan").disabled = false;
    $("scanSpinner").classList.add("hidden");
    $("btnScanText").textContent = "重新全面检测";
    hideProgress();
  }

  async function runScan(forceRefresh = false) {
    hideBanner();
    const myToken = ++currentScanToken;

    $("btnScan").disabled = true;
    $("scanSpinner").classList.remove("hidden");
    $("btnScanText").textContent = "实时探测中...";
    setProgress(8, "正在采集浏览器 WebRTC 与防篡改原生探针...");

    try {
      const client = await collectClientProbes();
      if (myToken !== currentScanToken) return;
      setProgress(16, "正在启动后端有界并发探测...");

      const { data: startData } = await fetchJsonWithTimeout(
        "/api/scan/start",
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ client, force_refresh: forceRefresh }),
        },
        6000
      );
      if (!startData.ok || !startData.job_id) {
        throw new Error(startData.error || "启动检测任务失败");
      }

      const deadline = Date.now() + 20000;
      while (Date.now() < deadline) {
        if (myToken !== currentScanToken) return;
        const { data: st } = await fetchJsonWithTimeout(
          `/api/scan/status?job_id=${encodeURIComponent(startData.job_id)}`,
          {},
          4000
        );
        if (!st.ok) {
          throw new Error(st.error || "查询检测状态失败");
        }
        setProgress(st.percent || 30, st.message || "并发探测中...");
        if (st.status === "done" && st.report) {
          setProgress(100, "检测完成");
          renderReport(st.report);
          loadSnapshots();
          return;
        }
        if (st.status === "error") {
          throw new Error(st.error || "后端探测出错");
        }
        await new Promise((r) => setTimeout(r, 280));
      }
      throw new Error("检测超过 20 秒未完成，请检查网络或代理状态后重试");
    } catch (err) {
      if (myToken === currentScanToken) {
        const msg = err.name === "AbortError" ? "请求超时，请检查本地服务状态" : err.message;
        showBanner(`检测异常：${msg}`, "bad");
      }
    } finally {
      if (myToken === currentScanToken) {
        finishScanUI();
      }
    }
  }

  async function handleWatchdog() {
    $("btnWatchdog").disabled = true;
    $("btnWatchdog").textContent = "体检中...";
    try {
      const res = await fetch("/api/watchdog");
      const data = await res.json();
      const h = data.health || {};
      const msg =
        `网络看门狗实时体检：默认路由 [${h.has_default_route ? "正常" : "异常"}] · ` +
        `本地代理 [${h.proxy ? (h.proxy_alive ? `正常 ${h.proxy} (${h.proxy_latency_ms}ms)` : `离线 ${h.proxy}`) : "直连模式"}] · ` +
        `DNS 解析 [${h.dns_ok ? `正常 (${h.dns_latency_ms}ms)` : "异常"}]`;
      showBanner(msg, h.healthy ? "good" : "bad");
    } catch (err) {
      showBanner(`网络体检异常：${err.message}`, "bad");
    } finally {
      $("btnWatchdog").disabled = false;
      $("btnWatchdog").textContent = "网络体检";
    }
  }

  async function handleFix() {
    const actions = Array.from(document.querySelectorAll(".fix-chk:checked")).map((el) => el.value);
    if (!actions.length) {
      showBanner("请至少勾选一项需要修复的项目。", "bad");
      return;
    }
    const password = $("sudoPass").value.trim();
    if (!password) {
      showBanner("请输入本机 sudo 密码以执行系统级安全修复。", "bad");
      $("sudoPass").focus();
      return;
    }

    $("btnFix").disabled = true;
    $("btnFix").textContent = "正在备份并事务型安全修复...";
    const box = $("fixResultBox");
    box.classList.add("hidden");

    try {
      const res = await fetch("/api/remediate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          password,
          actions,
          us_timezone: $("usTzSelect").value,
        }),
      });
      const data = await res.json();
      box.classList.remove("hidden");

      if (!res.ok && data.error) {
        box.innerHTML = `<div style="color:#f87171;font-weight:700">${data.auto_rolled_back ? "看门狗已自动回滚保护：" : "修复未执行："}${escapeHtml(data.error)}</div>`;
        return;
      }

      const itemsHtml = (data.results || []).map((r) =>
        `<li style="color:${r.ok ? "#6ee7b7" : "#fca5a5"}"><strong>[${escapeHtml(r.action)}]</strong> ${escapeHtml(r.message)}</li>`
      ).join("");
      const ph = data.post_health || {};
      box.innerHTML = `
        <div style="font-weight:700;color:${data.ok ? "#34d399" : "#fbbf24"}">
          ${data.ok ? "安全修复已完成！" : "部分修复项需要注意"}（已自动创建快照: ${escapeHtml(data.snapshot_id || "—")}）
        </div>
        <div style="font-size:12px;color:var(--muted);margin-top:4px">
          修复后网络看门狗自检：默认路由 ${ph.has_default_route ? "正常" : "异常"} ·
          DNS 解析 ${ph.dns_ok ? `正常 (${ph.dns_latency_ms}ms)` : "异常"} ·
          代理 ${ph.proxy ? (ph.proxy_alive ? `正常 (${escapeHtml(ph.proxy)}, ${ph.proxy_latency_ms}ms)` : "离线") : "直连"}
        </div>
        <ul>${itemsHtml}</ul>
      `;

      if (data.ok) {
        $("sudoPass").value = "";
      }
      await loadSnapshots();
      await runScan(true);
    } catch (err) {
      showBanner(`修复请求异常：${err.message}`, "bad");
    } finally {
      $("btnFix").disabled = false;
      $("btnFix").textContent = "一键安全修复所选项";
    }
  }

  async function handleRestore(snapshotId = "baseline") {
    const password = $("sudoPass").value.trim();
    if (!password) {
      showBanner("请先输入本机 sudo 密码再执行一键回滚。", "bad");
      $("sudoPass").focus();
      return;
    }
    if (!confirm(`确定要将网络配置安全回滚到快照 [${snapshotId}] 吗？`)) return;

    $("btnRestore").disabled = true;
    try {
      const res = await fetch("/api/restore", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ password, snapshot_id: snapshotId }),
      });
      const data = await res.json();
      const box = $("fixResultBox");
      box.classList.remove("hidden");
      if (!data.ok) {
        box.innerHTML = `<div style="color:#f87171;font-weight:700">回滚失败：${escapeHtml(data.error || "未知错误")}</div>`;
        return;
      }
      box.innerHTML = `
        <div style="color:#34d399;font-weight:700">已成功回滚至快照 [${escapeHtml(snapshotId)}]！</div>
        <ul>${(data.steps || []).map((s) => `<li>${escapeHtml(s)}</li>`).join("")}</ul>
      `;
      $("sudoPass").value = "";
      await runScan(true);
    } catch (err) {
      showBanner(`回滚异常：${err.message}`, "bad");
    } finally {
      $("btnRestore").disabled = false;
    }
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  $("btnScan").addEventListener("click", () => runScan(true));
  $("btnWatchdog").addEventListener("click", handleWatchdog);
  $("btnFix").addEventListener("click", handleFix);
  $("btnRestore").addEventListener("click", () => handleRestore("baseline"));
  $("btnExport").addEventListener("click", () => {
    if (!latestReport) return;
    const blob = new Blob([JSON.stringify(latestReport, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `netpure-report-${(latestReport.summary.ip || "local").replace(/[^a-zA-Z0-9.-]/g, "_")}.json`;
    a.click();
    URL.revokeObjectURL(url);
  });

  $("indicatorTabs").addEventListener("click", (e) => {
    const btn = e.target.closest(".tab");
    if (!btn) return;
    document.querySelectorAll("#indicatorTabs .tab").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    currentFilter = btn.dataset.filter;
    renderIndicators();
  });

  loadSnapshots();
  runScan(false);
})();
