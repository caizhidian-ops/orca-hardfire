/**
 * orca-hardfire — Orca >=1.4.320 Panel Controller (`panel.js`, 0.1.2-rc.5+hardfire).
 *
 * Engineering, Orca 1.4.321 Contract & Fast-Start Guarantees:
 * 1. Strictly follows Orca 1.4.321 HTML panel public contract: read-only frozen `window.orca` &
 *    `window.orca.plugin`, synchronous `plugin.on("snapshot", fn)` returning `{ dispose() }`,
 *    `plugin.request(name, input, { timeoutMs, signal })`, safe whether executed before or after
 *    `DOMContentLoaded` and independent of async host `ready -> hello` arrival order.
 * 2. Respects `document.visibilityState` on mount and `visibilitychange`: hidden mounts still pull
 *    cached snapshots (rendering original values & original timestamp immediately) without falsely
 *    marking the worker visible; visible transitions send `panel.visibility({ visible: true })`.
 * 3. Bounded retry & self-heal pull on transient startup rejection (`unknown_method`/`unavailable`/
 *    `timeout`/`rate_limited`/`action_failed`) with zero resident polling once hydrated.
 * 4. Preserves expanded categories, loaded pagination depth (20+ items), overlong item chunks,
 *    and DOM scroll positions across live refreshes; enforces 256 KiB wire safety & out-of-order rejection.
 */
(function () {
  "use strict";

  const GIB = 1024 * 1024 * 1024;
  const MIB = 1024 * 1024;
  const SVG_NS = "http://www.w3.org/2000/svg";
  const CLIENT_MAX_REQ_BYTES = 16384;

  const GROUP_COLORS = {
    codex: "#0a84ff",
    dsh: "#32ade6",
    orca_runtime: "#14b8a6",
    wechat_devtools: "#30d158",
    browser: "#ff9f0a",
    standalone_runtime: "#bf5af2",
    ade: "#5e5ce6",
    claude_code: "#64d2ff",
    agy: "#ff375f",
    other_agent: "#ac8e68",
    electron_terminal: "#00c7be",
    build_sim: "#ffd60a",
    system: "#636366",
    other_unknown: "#8e8e93",
    unknown: "#8e8e93",
  };

  const state = {
    panelEpoch: `pe-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    lastSnapshotSeq: 0,
    reqSeq: 0,
    activeHistReqSeq: 0,
    activeMemDetailReqSeq: 0,
    activeCpuDetailReqSeq: 0,
    staleResponsesIgnored: 0,
    liveDetailRefreshCount: 0,
    retryCount: 0,
    lastRpcError: null,
    snapshot: null,
    chartType: "line", // "line" | "bar"
    hoverTs: null,
    lockedTs: null,
    expandedMemId: null,
    expandedCpuId: null,
    remoteRssCache: new Map(), // timestamp -> rssSnapshot | null
    detailCache: new Map(), // `${kind}:${ts||live}:${catId}` -> { items, totalCount, nextCursor, hasMore, loading, error, snapTs }
    memGeom: null,
    cpuGeom: null,
    lastRenderedAttrKey: null,
    snapshotSub: null,
    lastReportedVisible: null,
    selfHealTimers: [],
    visibilitySeq: 0,
    lastAckedLeaseEpoch: -1,
    isUnloading: false,
  };

  function isDocumentVisible() {
    return typeof document.visibilityState === "string"
      ? document.visibilityState !== "hidden"
      : true;
  }

  function clearSelfHealTimers() {
    if (!Array.isArray(state.selfHealTimers) || state.selfHealTimers.length === 0) return;
    for (const id of state.selfHealTimers) {
      try {
        clearTimeout(id);
      } catch {
        // Ignore
      }
    }
    state.selfHealTimers = [];
  }

  function measureUtf8Bytes(str) {
    try {
      return new TextEncoder().encode(String(str)).length;
    } catch {
      return String(str).length * 3;
    }
  }

  function delayMs(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
  }

  async function requestWithRetry(method, params = {}, options = {}) {
    const api = window.orca && window.orca.plugin ? window.orca.plugin : null;
    if (!api || typeof api.request !== "function") {
      return null;
    }
    const maxRetries = Math.max(0, Math.min(5, options.maxRetries ?? 3));
    const baseDelay = options.baseDelayMs ?? 60;
    const timeoutMs = options.timeoutMs ?? 4000;
    const signal = options.signal || undefined;
    const payload = {
      ...(params || {}),
      panelEpoch: state.panelEpoch,
    };
    const reqBytes = measureUtf8Bytes(JSON.stringify({ method, params: payload }));
    if (reqBytes > CLIENT_MAX_REQ_BYTES) {
      throw new Error(`client_request_over_budget:${reqBytes}`);
    }

    const reqOpts = signal ? { timeoutMs, signal } : { timeoutMs };
    let lastErr = null;
    for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
      if (signal?.aborted) {
        throw new Error("aborted");
      }
      try {
        const res = await api.request(method, payload, reqOpts);
        if (res && res.ok === false && res.transientDropped) {
          throw new Error(res.error || "transient_dropped");
        }
        state.lastRpcError = null;
        return res;
      } catch (err) {
        lastErr = err;
        const msg = err?.message || String(err);
        state.lastRpcError = msg;
        if (signal?.aborted || err?.name === "AbortError" || msg === "aborted") {
          throw err;
        }
        if (attempt < maxRetries) {
          state.retryCount += 1;
          const wait = Math.min(600, Math.round(baseDelay * Math.pow(1.8, attempt)));
          await delayMs(wait);
        }
      }
    }
    throw lastErr || new Error("rpc_failed");
  }

  function byId(id) {
    return document.getElementById(id);
  }

  function escapeHtml(str) {
    return String(str || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function svgEl(tag, attrs = {}, text = null) {
    const el = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) {
      el.setAttribute(k, String(v));
    }
    if (text !== null) el.textContent = text;
    return el;
  }

  function fmtPhysRatioGiB(usedBytes, totalBytes) {
    if (
      usedBytes === null ||
      usedBytes === undefined ||
      totalBytes === null ||
      totalBytes === undefined ||
      !Number.isFinite(usedBytes) ||
      !Number.isFinite(totalBytes) ||
      totalBytes <= 0
    ) {
      return "物理内存未知";
    }
    const u = (usedBytes / GIB).toFixed(1);
    const tNum = totalBytes / GIB;
    const t = Math.abs(tNum - Math.round(tNum)) < 0.05 ? String(Math.round(tNum)) : tNum.toFixed(1);
    return `${u} / ${t} GiB`;
  }

  function fmtSignedDeltaBinary(bytes) {
    if (bytes === null || bytes === undefined || !Number.isFinite(bytes)) {
      return { text: "—", cls: "flat" };
    }
    const abs = Math.abs(bytes);
    if (abs < 2 * MIB) return { text: "0 MiB", cls: "flat" };
    const sign = bytes > 0 ? "+" : "-";
    const cls = bytes > 0 ? "up" : "down";
    if (abs >= GIB) {
      return { text: `${sign}${(abs / GIB).toFixed(2)} GiB`, cls };
    }
    return { text: `${sign}${Math.round(abs / MIB)} MiB`, cls };
  }

  function fmtSignedDeltaPct(pct) {
    if (pct === null || pct === undefined || !Number.isFinite(pct)) {
      return { text: "—", cls: "flat" };
    }
    if (Math.abs(pct) < 0.15) return { text: "0.0%", cls: "flat" };
    const sign = pct > 0 ? "+" : "";
    const cls = pct > 0 ? "up" : "down";
    return { text: `${sign}${pct.toFixed(1)}%`, cls };
  }

  function colorForMemPct(pct) {
    if (pct >= 90) return "var(--sys-red)";
    if (pct >= 80) return "var(--sys-amber)";
    return "var(--sys-blue)";
  }

  function colorForCpuPct(pct) {
    if (pct >= 90) return "var(--sys-red)";
    if (pct >= 70) return "var(--sys-amber)";
    return "var(--sys-blue)";
  }

  function toneClassFromSeverity(sev) {
    if (sev === "danger") return "danger";
    if (sev === "warning") return "warning";
    if (sev === "normal") return "normal";
    return "neutral";
  }

  function formatTimeSec(ts) {
    if (typeof ts !== "number" || !Number.isFinite(ts)) return "--:--:--";
    const d = new Date(ts);
    const hh = String(d.getHours()).padStart(2, "0");
    const mm = String(d.getMinutes()).padStart(2, "0");
    const ss = String(d.getSeconds()).padStart(2, "0");
    return `${hh}:${mm}:${ss}`;
  }

  function buildSmoothPath(coords) {
    if (coords.length === 0) return "";
    if (coords.length === 1) {
      return `M${coords[0][0].toFixed(1)},${coords[0][1].toFixed(1)}`;
    }
    let d = `M${coords[0][0].toFixed(1)},${coords[0][1].toFixed(1)}`;
    for (let i = 0; i < coords.length - 1; i += 1) {
      const p0 = coords[Math.max(0, i - 1)];
      const p1 = coords[i];
      const p2 = coords[i + 1];
      const p3 = coords[Math.min(coords.length - 1, i + 2)];
      const c1x = p1[0] + (p2[0] - p0[0]) / 6;
      const c1y = p1[1] + (p2[1] - p0[1]) / 6;
      const c2x = p2[0] - (p3[0] - p1[0]) / 6;
      const c2y = p2[1] - (p3[1] - p1[1]) / 6;
      d += ` C${c1x.toFixed(1)},${c1y.toFixed(1)} ${c2x.toFixed(1)},${c2y.toFixed(1)} ${p2[0].toFixed(1)},${p2[1].toFixed(1)}`;
    }
    return d;
  }

  function extract5mMemModel(snap) {
    const intraday = snap?.intraday;
    const w5 = intraday?.recent5mWindow;
    if (w5 && (Array.isArray(w5.points) || Array.isArray(w5.segments))) {
      const pts = Array.isArray(w5.points) ? w5.points : (w5.segments || []).flat();
      return { ...w5, points: pts };
    }
    const rw = intraday?.recentWindow;
    const pts = rw && Array.isArray(rw.segments) ? rw.segments.flat().slice(-30) : [];
    return {
      mode: pts.length === 0 ? "empty" : pts.length === 1 ? "single_point" : "recent_5m",
      isSinglePoint: pts.length === 1,
      startMinute: rw?.startMinute ?? 0,
      endMinute: rw?.endMinute ?? 5,
      nowMinute: intraday?.nowExactMinute ?? 5,
      nowTime: intraday?.nowTime || "--:--",
      points: pts,
      segments: rw?.segments || [],
      stats: rw?.stats || { avgUsedPct: null, peakUsedPct: null, netDeltaPct: null },
    };
  }

  function extract5mCpuModel(snap, w5Mem) {
    const intraday = snap?.intraday;
    const w5c = intraday?.recent5mCpuWindow;
    if (w5c && (Array.isArray(w5c.points) || Array.isArray(w5c.segments))) {
      const pts = Array.isArray(w5c.points) ? w5c.points : (w5c.segments || []).flat();
      return { ...w5c, points: pts };
    }
    return {
      mode: "empty",
      isSinglePoint: false,
      startMinute: w5Mem?.startMinute ?? 0,
      endMinute: w5Mem?.endMinute ?? 5,
      nowMinute: w5Mem?.nowMinute ?? 5,
      nowTime: w5Mem?.nowTime || "--:--",
      points: [],
      segments: [],
      stats: { avgUsedPct: null, peakUsedPct: null, netDeltaPct: null },
    };
  }

  function findClosestIndexByTs(points, targetTs) {
    if (targetTs === null || targetTs === undefined || !Array.isArray(points) || points.length === 0) {
      return null;
    }
    let bestIdx = null;
    let bestDist = Infinity;
    for (let i = 0; i < points.length; i += 1) {
      const ts = points[i].ts;
      if (typeof ts !== "number") continue;
      const d = Math.abs(ts - targetTs);
      if (d < bestDist) {
        bestDist = d;
        bestIdx = i;
      }
    }
    return bestDist <= 45000 ? bestIdx : null;
  }

  function getActiveTs() {
    if (state.hoverTs !== null) return state.hoverTs;
    return state.lockedTs;
  }

  function renderTopMeta(snap) {
    const hostEl = byId("host-name");
    const hostPop = byId("host-full-popover");
    const ageEl = byId("sample-age");

    const hostName = snap?.hostName || snap?.latest?.hostName || snap?.humanSummary?.hostName || "本机未知";
    if (hostEl) {
      hostEl.textContent = hostName;
      hostEl.title = `本机电脑名：${hostName}`;
      hostEl.setAttribute("aria-label", `本机电脑名 ${hostName}，点击查看完整名称`);
    }
    if (hostPop) {
      hostPop.textContent = `本机电脑名：${hostName}`;
    }

    if (ageEl) {
      const lastValidTs =
        typeof snap?.lastValidSampleAt === "number" && Number.isFinite(snap.lastValidSampleAt)
          ? snap.lastValidSampleAt
          : typeof snap?.latest?.timestamp === "number" && Number.isFinite(snap.latest.timestamp)
            ? snap.latest.timestamp
            : null;
      ageEl.dataset.lastValidTs = lastValidTs !== null ? String(lastValidTs) : "";

      let ageSec =
        typeof snap?.lastValidSampleAgeSec === "number" && Number.isFinite(snap.lastValidSampleAgeSec)
          ? snap.lastValidSampleAgeSec
          : lastValidTs !== null && typeof snap?.generatedAt === "number"
            ? Math.max(0, Math.floor((snap.generatedAt - lastValidTs) / 1000))
            : null;

      ageEl.className = "sample-age";
      if (snap?.paused) {
        ageEl.classList.add("paused");
        ageEl.textContent = ageSec !== null ? `已停采 · ${ageSec} 秒前更新` : "已停采";
        ageEl.title =
          lastValidTs !== null
            ? `已停止采样，最后有效采样时间戳已冻结（${formatTimeSec(lastValidTs)}）`
            : "已停止采样";
      } else if (snap?.stale) {
        ageEl.classList.add("stale");
        ageEl.textContent = ageSec !== null ? `过时 · ${ageSec} 秒前更新` : "采样过时";
        ageEl.title =
          lastValidTs !== null ? `最后有效采样：${formatTimeSec(lastValidTs)}` : "等待唤醒刷新";
      } else if (ageSec !== null) {
        ageEl.textContent = `${ageSec} 秒前更新`;
        ageEl.title = `最后有效采样：${formatTimeSec(lastValidTs)}（距今 ${ageSec} 秒）`;
      } else {
        ageEl.textContent = "等待采样";
        ageEl.title = "尚未收到有效采样";
      }
    }
  }

  function renderMemHero(snap, w5) {
    const hs = snap?.humanSummary || {};
    const latest = snap?.latest;
    const toneCls = toneClassFromSeverity(hs.severity);

    const physUsed = latest?.physical?.physicalUsedEstimateBytes ?? null;
    const physTot = latest?.physical?.totalBytes ?? null;
    const exactUsedPct =
      physUsed !== null && physTot !== null && physTot > 0
        ? Math.min(100, Math.max(0, (physUsed / physTot) * 100))
        : (w5?.stats?.currentUsedPct ?? null);

    const pctEl = byId("hero-pct");
    if (pctEl) {
      pctEl.textContent = exactUsedPct !== null ? `${Math.round(exactUsedPct)}%` : "未知";
    }

    const ratioEl = byId("hero-phys-ratio");
    if (ratioEl) {
      if (latest && latest.supported === false) {
        ratioEl.textContent = "仅支持 macOS";
      } else {
        ratioEl.textContent = fmtPhysRatioGiB(physUsed, physTot);
      }
    }

    const pill = byId("status-pill");
    const dot = byId("status-dot");
    const lbl = byId("status-label");
    if (pill) pill.className = `status-pill ${toneCls}`;
    if (dot) dot.className = `dot ${toneCls}`;
    if (lbl) lbl.textContent = hs.level || latest?.severityLabel || "未知";

    const swapHint = byId("swap-hint");
    if (swapHint) {
      const swapBytes = latest?.swap?.usedBytes ?? null;
      const warnSwapGiB = snap?.config?.thresholds?.warningSwapGiB ?? 4;
      const swapGiB = swapBytes !== null ? swapBytes / GIB : null;
      if (snap?.paused) {
        swapHint.hidden = false;
        swapHint.textContent = "采样已暂停";
      } else if (snap?.stale) {
        swapHint.hidden = false;
        swapHint.textContent = "等待唤醒刷新";
      } else if (swapGiB !== null && swapGiB >= warnSwapGiB) {
        swapHint.hidden = false;
        swapHint.textContent = `额外交换 ${swapGiB.toFixed(1)} GiB`;
      } else {
        swapHint.hidden = true;
      }
    }

    const barFill = byId("hero-bar-fill");
    if (barFill) {
      barFill.className = `bar-fill ${toneCls}`;
      barFill.style.width = `${exactUsedPct !== null ? exactUsedPct.toFixed(1) : 0}%`;
    }
  }

  function renderCpuHero(snap) {
    const latest = snap?.latest;
    const cpu = latest?.cpu || {};
    // STRICT os.cpus().times HONESTY: NEVER fall back to stale trend point or fake 0 when missing/paused!
    const hasValidCpu =
      !snap?.paused &&
      cpu.valid !== false &&
      typeof cpu.normalizedPercent === "number" &&
      Number.isFinite(cpu.normalizedPercent);
    const normPct = hasValidCpu ? Math.min(100, Math.max(0, cpu.normalizedPercent)) : null;

    const cpuSev =
      snap?.paused || !hasValidCpu
        ? "unknown"
        : cpu.severity && cpu.severity !== "unknown"
          ? cpu.severity
          : normPct >= 90
            ? "danger"
            : normPct >= 70
              ? "warning"
              : "normal";
    const toneCls = toneClassFromSeverity(cpuSev);
    const labelText = snap?.paused
      ? "已暂停"
      : !hasValidCpu
        ? latest && latest.supported === false
          ? "未知"
          : "缺数"
        : cpuSev === "danger"
          ? "严重"
          : cpuSev === "warning"
            ? "偏高"
            : "正常";

    const pctEl = byId("cpu-hero-pct");
    if (pctEl) {
      pctEl.textContent = normPct !== null ? `${normPct.toFixed(1)}%` : "--%";
    }

    const coreEl = byId("cpu-core-meta");
    if (coreEl) {
      if (latest && latest.supported === false) {
        coreEl.textContent = "仅支持 macOS";
      } else if (snap?.paused) {
        coreEl.textContent = "已停采 · 暂停更新";
      } else if (!hasValidCpu) {
        coreEl.textContent = cpu.reasonLabel || "等待相邻有效快照";
      } else if (typeof cpu.logicalCpuCount === "number" && cpu.logicalCpuCount > 0) {
        coreEl.textContent = `${cpu.logicalCpuCount} 核 · 核时差`;
      } else {
        coreEl.textContent = "核时累计差";
      }
    }

    const rawHint = byId("cpu-raw-hint");
    if (rawHint) {
      if (snap?.paused) {
        rawHint.hidden = false;
        rawHint.textContent = "复采后重建基线";
      } else if (!hasValidCpu) {
        rawHint.hidden = false;
        rawHint.textContent =
          typeof cpu.logicalCpuCount === "number" && cpu.logicalCpuCount > 0
            ? `${cpu.logicalCpuCount} 核 · 缺数`
            : "os.cpus() 缺数";
      } else {
        rawHint.hidden = false;
        rawHint.textContent = "os.cpus() 累计差";
      }
    }

    const pill = byId("cpu-status-pill");
    const dot = byId("cpu-status-dot");
    const lbl = byId("cpu-status-label");
    if (pill) pill.className = `status-pill ${toneCls}`;
    if (dot) dot.className = `dot ${toneCls}`;
    if (lbl) lbl.textContent = labelText;

    const barFill = byId("cpu-bar-fill");
    if (barFill) {
      barFill.className = `bar-fill ${toneCls}`;
      barFill.style.width = `${normPct !== null ? normPct.toFixed(1) : 0}%`;
    }
  }

  function renderChartHeader(w5, deltaId, peakId) {
    const stats = w5?.stats || {};
    const deltaEl = byId(deltaId);
    if (deltaEl) {
      const nd = stats.netDeltaPct;
      if (nd !== null && nd !== undefined && Number.isFinite(nd) && (w5.points?.length || 0) >= 2) {
        const rounded = Number(nd.toFixed(1));
        deltaEl.hidden = false;
        deltaEl.textContent = `${rounded > 0 ? "+" : ""}${rounded.toFixed(1)}%`;
        deltaEl.className =
          "trend-meta-pill " + (rounded > 0.4 ? "up" : rounded < -0.4 ? "down" : "flat");
      } else {
        deltaEl.hidden = true;
      }
    }

    const peakEl = byId(peakId);
    if (peakEl) {
      peakEl.textContent =
        stats.peakUsedPct !== null && stats.peakUsedPct !== undefined
          ? `峰 ${stats.peakUsedPct.toFixed(1)}%`
          : "峰 --%";
    }
  }

  function renderSingleChart({
    kind, // "mem" | "cpu"
    svgId,
    boxId,
    w5,
    snap,
    colorFn,
    busyLinePct,
    toneCls,
  }) {
    const svg = byId(svgId);
    const box = byId(boxId);
    if (!svg || !box) return null;

    const rect = box.getBoundingClientRect();
    const W = Math.max(220, Math.floor(rect.width || 340));
    const H = Math.max(92, Math.floor(rect.height || 132));
    svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
    svg.innerHTML = "";

    const padL = 8;
    const padR = 36;
    const padT = 16;
    const padB = 18;
    const plotW = Math.max(110, W - padL - padR);
    const plotH = Math.max(46, H - padT - padB);
    const baseY = padT + plotH;

    const pts = (w5?.points || []).filter((p) => p && p.pct !== null && Number.isFinite(p.pct));
    if (pts.length === 0) {
      const cpuReason = snap?.latest?.cpu?.reasonLabel;
      svg.appendChild(
        svgEl(
          "text",
          {
            x: (W / 2).toFixed(1),
            y: (H / 2 + 3).toFixed(1),
            "text-anchor": "middle",
            fill: "var(--text-tertiary)",
            "font-size": 11,
          },
          snap?.latest?.supported === false
            ? "当前非 macOS 环境 · 指标保持未知"
            : kind === "cpu"
              ? cpuReason
                ? `整机 CPU 缺数（${cpuReason}）· 等待相邻有效快照`
                : "等待相邻有效 os.cpus() 快照…"
              : "等待首次物理内存采样…",
        ),
      );
      return null;
    }

    const vals = pts.map((p) => p.pct);
    const minV = Math.min(...vals);
    const maxV = Math.max(...vals);
    const yMin = kind === "cpu" ? 0 : Math.max(0, Math.floor((minV - 4) / 5) * 5);
    const yMax = Math.min(100, Math.max(yMin + 15, Math.ceil((maxV + 4) / 5) * 5));
    const yMid = Math.round((yMin + yMax) / 2);

    const startM = w5.startMinute;
    const endM = Math.max(startM + 0.5, w5.endMinute);
    const spanM = endM - startM;

    const xOfPt = (pt, idx) => {
      if (pts.length === 1) return padL + plotW * 0.85;
      if (typeof pt.m === "number" && spanM > 0.05) {
        return padL + Math.min(1, Math.max(0, (pt.m - startM) / spanM)) * plotW;
      }
      return padL + (idx / Math.max(1, pts.length - 1)) * plotW;
    };
    const yOf = (v) =>
      padT + plotH - ((Math.min(yMax, Math.max(yMin, v)) - yMin) / Math.max(1, yMax - yMin)) * plotH;

    const accent =
      toneCls === "danger"
        ? "var(--sys-red)"
        : toneCls === "warning"
          ? "var(--sys-amber)"
          : "var(--sys-blue)";

    const areaGradId = `mpAreaGrad-${kind}`;
    const strokeGradId = `mpStrokeGrad-${kind}`;

    const defs = svgEl("defs");
    const areaGrad = svgEl("linearGradient", { id: areaGradId, x1: "0", y1: "0", x2: "0", y2: "1" });
    areaGrad.appendChild(svgEl("stop", { offset: "0%", "stop-color": accent, "stop-opacity": "0.28" }));
    areaGrad.appendChild(svgEl("stop", { offset: "68%", "stop-color": accent, "stop-opacity": "0.07" }));
    areaGrad.appendChild(svgEl("stop", { offset: "100%", "stop-color": accent, "stop-opacity": "0.0" }));
    defs.appendChild(areaGrad);

    const strokeGrad = svgEl("linearGradient", {
      id: strokeGradId,
      gradientUnits: "userSpaceOnUse",
      x1: "0",
      y1: yOf(100).toFixed(1),
      x2: "0",
      y2: yOf(kind === "cpu" ? 40 : 55).toFixed(1),
    });
    strokeGrad.appendChild(svgEl("stop", { offset: "0%", "stop-color": "var(--sys-red)" }));
    strokeGrad.appendChild(svgEl("stop", { offset: "24%", "stop-color": "var(--sys-red)" }));
    strokeGrad.appendChild(svgEl("stop", { offset: "48%", "stop-color": "var(--sys-amber)" }));
    strokeGrad.appendChild(svgEl("stop", { offset: "74%", "stop-color": "var(--sys-blue)" }));
    strokeGrad.appendChild(svgEl("stop", { offset: "100%", "stop-color": "var(--sys-blue)" }));
    defs.appendChild(strokeGrad);
    svg.appendChild(defs);

    for (const tv of [yMin, yMid, yMax]) {
      const y = yOf(tv);
      svg.appendChild(
        svgEl("line", {
          x1: padL,
          y1: y.toFixed(1),
          x2: padL + plotW,
          y2: y.toFixed(1),
          stroke: "var(--grid-line)",
          "stroke-width": 1,
          "stroke-dasharray": tv === yMin ? "none" : "2,3",
        }),
      );
      svg.appendChild(
        svgEl(
          "text",
          {
            x: W - 2,
            y: (y + 3).toFixed(1),
            "text-anchor": "end",
            fill: "var(--text-tertiary)",
            "font-size": 9,
          },
          `${tv}%`,
        ),
      );
    }

    if (busyLinePct > yMin + 2 && busyLinePct < yMax - 1) {
      const yBusy = yOf(busyLinePct);
      svg.appendChild(
        svgEl("line", {
          x1: padL,
          y1: yBusy.toFixed(1),
          x2: padL + plotW,
          y2: yBusy.toFixed(1),
          stroke: "var(--sys-red)",
          "stroke-width": 1,
          "stroke-dasharray": "3,3",
          opacity: "0.38",
        }),
      );
    }

    if (w5.stats?.avgUsedPct !== null && pts.length >= 2) {
      const yAvg = yOf(w5.stats.avgUsedPct);
      svg.appendChild(
        svgEl("line", {
          x1: padL,
          y1: yAvg.toFixed(1),
          x2: padL + plotW,
          y2: yAvg.toFixed(1),
          stroke: "var(--text-tertiary)",
          "stroke-width": 1,
          "stroke-dasharray": "1,4",
          opacity: "0.48",
        }),
      );
    }

    const coords = pts.map((pt, i) => [xOfPt(pt, i), yOf(pt.pct)]);
    let peakIdx = 0;
    for (let i = 1; i < pts.length; i += 1) {
      if (pts[i].pct > pts[peakIdx].pct) peakIdx = i;
    }

    const barEls = [];

    if (state.chartType === "line") {
      const rawSegs = Array.isArray(w5.segments) && w5.segments.length > 0 ? w5.segments : [pts];
      for (const seg of rawSegs) {
        const validSeg = seg.filter((p) => p && p.pct !== null && Number.isFinite(p.pct));
        if (validSeg.length === 0) continue;
        const segCoords = validSeg.map((p) => {
          const idx = pts.indexOf(p);
          return idx >= 0 ? coords[idx] : [xOfPt(p, 0), yOf(p.pct)];
        });
        if (segCoords.length >= 2) {
          const lineD = buildSmoothPath(segCoords);
          const areaD = `${lineD} L${segCoords[segCoords.length - 1][0].toFixed(1)},${baseY.toFixed(1)} L${segCoords[0][0].toFixed(1)},${baseY.toFixed(1)} Z`;
          svg.appendChild(svgEl("path", { d: areaD, fill: `url(#${areaGradId})` }));
          svg.appendChild(
            svgEl("path", {
              d: lineD,
              fill: "none",
              stroke: `url(#${strokeGradId})`,
              "stroke-width": 2.3,
              "stroke-linecap": "round",
              "stroke-linejoin": "round",
            }),
          );
        } else {
          const [sx, sy] = segCoords[0];
          svg.appendChild(
            svgEl("circle", {
              cx: sx.toFixed(1),
              cy: sy.toFixed(1),
              r: 3.5,
              fill: colorFn(validSeg[0].pct),
            }),
          );
        }
      }

      if (pts.length >= 2) {
        const [px, py] = coords[peakIdx];
        const peakVal = pts[peakIdx].pct;
        const peakColor = colorFn(peakVal);
        svg.appendChild(
          svgEl("circle", {
            cx: px.toFixed(1),
            cy: py.toFixed(1),
            r: 2.9,
            fill: peakColor,
            stroke: "var(--card-bg)",
            "stroke-width": 1.4,
          }),
        );
        const pAnchor = px > padL + plotW * 0.78 ? "end" : px < padL + plotW * 0.2 ? "start" : "middle";
        svg.appendChild(
          svgEl(
            "text",
            {
              x: px.toFixed(1),
              y: Math.max(10, py - 5.5).toFixed(1),
              "text-anchor": pAnchor,
              fill: peakColor,
              "font-size": 9,
              "font-weight": 600,
            },
            `${peakVal.toFixed(1)}%`,
          ),
        );
      }

      const [lx, ly] = coords[coords.length - 1];
      const liveColor = colorFn(pts[pts.length - 1].pct);
      svg.appendChild(svgEl("circle", { class: "live-halo", cx: lx.toFixed(1), cy: ly.toFixed(1), r: 6.2, fill: liveColor }));
      svg.appendChild(
        svgEl("circle", {
          cx: lx.toFixed(1),
          cy: ly.toFixed(1),
          r: 3.5,
          fill: liveColor,
          stroke: "#ffffff",
          "stroke-width": 1.5,
        }),
      );
    } else {
      const slotCount = Math.max(12, pts.length);
      const slotW = plotW / slotCount;
      const barW = Math.max(3.8, Math.min(8.2, slotW * 0.64));
      coords.forEach(([cx, cy], i) => {
        const pt = pts[i];
        const barColor = colorFn(pt.pct);
        const h = Math.max(4, baseY - cy);

        svg.appendChild(
          svgEl("rect", {
            x: (cx - barW / 2).toFixed(1),
            y: padT,
            width: barW.toFixed(1),
            height: plotH.toFixed(1),
            rx: (barW / 2).toFixed(1),
            fill: "var(--slot-bg)",
          }),
        );

        const fg = svgEl("rect", {
          x: (cx - barW / 2).toFixed(1),
          y: cy.toFixed(1),
          width: barW.toFixed(1),
          height: h.toFixed(1),
          rx: (barW / 2).toFixed(1),
          fill: barColor,
          opacity: i === pts.length - 1 || i === peakIdx ? "1.00" : "0.82",
        });
        svg.appendChild(fg);
        barEls.push(fg);
      });
    }

    const xTicks = [
      { x: padL, label: "5 分钟前", anchor: "start" },
      { x: padL + plotW * 0.5, label: "2.5 分钟前", anchor: "middle" },
      { x: padL + plotW, label: "现在", anchor: "end" },
    ];
    for (const tk of xTicks) {
      svg.appendChild(
        svgEl(
          "text",
          {
            x: tk.x.toFixed(1),
            y: H - 3.5,
            "text-anchor": tk.anchor,
            fill: "var(--text-tertiary)",
            "font-size": 9,
          },
          tk.label,
        ),
      );
    }

    const overlay = svgEl("g", { visibility: "hidden" });
    const scrubLine = svgEl("line", {
      x1: "0",
      y1: String(padT),
      x2: "0",
      y2: String(baseY),
      stroke: "var(--text-secondary)",
      "stroke-width": 1,
      opacity: "0.62",
    });
    const scrubHalo = svgEl("circle", { cx: "0", cy: "0", r: "7.2", opacity: "0.24" });
    const scrubDot = svgEl("circle", {
      cx: "0",
      cy: "0",
      r: "4.1",
      stroke: "#ffffff",
      "stroke-width": "1.7",
    });
    overlay.appendChild(scrubLine);
    overlay.appendChild(scrubHalo);
    overlay.appendChild(scrubDot);
    svg.appendChild(overlay);

    return {
      W,
      H,
      padL,
      padT,
      plotW,
      plotH,
      baseY,
      points: pts,
      coords,
      peakIdx,
      barEls,
      overlay,
      scrubLine,
      scrubHalo,
      scrubDot,
      colorFn,
    };
  }

  function updateOneChartOverlay(geom, { tipId, pctId, diffId, timeId, lockId }, activeTs, isLocked) {
    const tip = byId(tipId);
    if (!geom || geom.points.length === 0) {
      if (tip) tip.hidden = true;
      return null;
    }

    const activeIdx = findClosestIndexByTs(geom.points, activeTs);

    if (state.chartType === "bar" && geom.barEls.length === geom.points.length) {
      for (let i = 0; i < geom.barEls.length; i += 1) {
        const op =
          activeIdx === null
            ? (i === geom.points.length - 1 || i === geom.peakIdx ? "1.00" : "0.82")
            : (activeIdx === i ? "1.00" : "0.28");
        geom.barEls[i].setAttribute("opacity", op);
      }
    }

    if (activeIdx === null) {
      geom.overlay.setAttribute("visibility", "hidden");
      if (tip) tip.hidden = true;
      return null;
    }

    const pt = geom.points[activeIdx];
    const [cx, cy] = geom.coords[activeIdx];
    const ptColor = geom.colorFn(pt.pct);
    const showingLock = isLocked && state.hoverTs === null;

    if (state.chartType === "line") {
      geom.overlay.setAttribute("visibility", "visible");
      geom.scrubLine.setAttribute("x1", cx.toFixed(1));
      geom.scrubLine.setAttribute("x2", cx.toFixed(1));
      geom.scrubLine.setAttribute("stroke-dasharray", showingLock ? "none" : "2,3");
      geom.scrubHalo.setAttribute("cx", cx.toFixed(1));
      geom.scrubHalo.setAttribute("cy", cy.toFixed(1));
      geom.scrubHalo.setAttribute("fill", ptColor);
      geom.scrubDot.setAttribute("cx", cx.toFixed(1));
      geom.scrubDot.setAttribute("cy", cy.toFixed(1));
      geom.scrubDot.setAttribute("fill", ptColor);
    } else {
      geom.overlay.setAttribute("visibility", "hidden");
    }

    if (tip) {
      const clampedX = Math.max(72, Math.min(geom.W - 72, cx));
      const tipY = Math.max(26, cy - 10);
      tip.hidden = false;
      tip.style.left = `${clampedX.toFixed(1)}px`;
      tip.style.top = `${tipY.toFixed(1)}px`;

      const pctEl = byId(pctId);
      if (pctEl) {
        pctEl.textContent = `${pt.pct.toFixed(1)}%`;
        pctEl.style.color = ptColor;
      }
      const diffEl = byId(diffId);
      if (diffEl) {
        const dp = typeof pt.deltaPct === "number" ? Number(pt.deltaPct.toFixed(1)) : 0;
        diffEl.textContent = dp === 0 ? "0%" : `${dp > 0 ? "+" : ""}${dp.toFixed(1)}%`;
        diffEl.style.color =
          dp > 0 ? "var(--sys-red)" : dp < 0 ? "var(--sys-green)" : "var(--text-tertiary)";
      }
      const timeEl = byId(timeId);
      if (timeEl) {
        timeEl.textContent = pt.hhmmss || pt.hhmm || "--:--";
      }
      const lockEl = byId(lockId);
      if (lockEl) {
        lockEl.hidden = !showingLock;
      }
    }

    return pt;
  }

  function updateScrubOverlaysOnly() {
    const backMem = byId("btn-back-now");
    const backCpu = byId("cpu-btn-back-now");
    const app = byId("app");

    const isLocked =
      state.lockedTs !== null &&
      ((state.memGeom && findClosestIndexByTs(state.memGeom.points, state.lockedTs) !== null) ||
        (state.cpuGeom && findClosestIndexByTs(state.cpuGeom.points, state.lockedTs) !== null));

    if (backMem) backMem.hidden = !isLocked;
    if (backCpu) backCpu.hidden = !isLocked;
    if (app) app.dataset.locked = String(Boolean(isLocked));

    const activeTs = getActiveTs();
    const activeMemPt = updateOneChartOverlay(
      state.memGeom,
      { tipId: "cursor-tip", pctId: "tip-pct", diffId: "tip-diff", timeId: "tip-time", lockId: "tip-lock" },
      activeTs,
      isLocked,
    );
    const activeCpuPt = updateOneChartOverlay(
      state.cpuGeom,
      {
        tipId: "cpu-cursor-tip",
        pctId: "cpu-tip-pct",
        diffId: "cpu-tip-diff",
        timeId: "cpu-tip-time",
        lockId: "cpu-tip-lock",
      },
      activeTs,
      isLocked,
    );

    const inspectedPt = activeMemPt || activeCpuPt || null;
    syncAttributionsIfNeeded(inspectedPt);
  }

  function normalizeMemDisplayGroups(srcObj) {
    if (!srcObj) return [];
    if (Array.isArray(srcObj.displayGroups) && srcObj.displayGroups.length > 0) {
      return srcObj.displayGroups;
    }
    const cats = Array.isArray(srcObj.categories) ? srcObj.categories : [];
    const active = cats
      .filter((c) => c && c.rssBytes !== null && c.rssBytes > 0)
      .sort((a, b) => (b.rssBytes - a.rssBytes) || String(a.id).localeCompare(String(b.id)));
    const denom =
      srcObj.totalEstimatedRssBytes && srcObj.totalEstimatedRssBytes > 0
        ? srcObj.totalEstimatedRssBytes
        : active.reduce((s, c) => s + (c.rssBytes || 0), 0);
    return active.map((c) => ({
      id: c.id,
      label: c.displayLabel || c.shortLabel || c.label || c.id,
      rssBytes: c.rssBytes,
      rssPercent: denom > 0 ? Number(((c.rssBytes / denom) * 100).toFixed(2)) : null,
      deltaRssBytes: c.deltaRssBytes ?? null,
      instances: Array.isArray(c.instances) ? c.instances : [],
    }));
  }

  function detailCacheKey(kind, ts, catId) {
    return `${kind}:${ts !== null && ts !== undefined ? ts : "live"}:${catId}`;
  }

  function requestCategoryDetailPage(kind, catId, ts, cursor = 0, append = false) {
    const api = window.orca && window.orca.plugin ? window.orca.plugin : null;
    if (!api || typeof api.request !== "function" || !catId) return;

    const key = detailCacheKey(kind, ts, catId);
    const snapTs = state.snapshot?.latest?.timestamp ?? null;
    const prev = state.detailCache.get(key) || {
      items: [],
      totalCount: 0,
      nextCursor: null,
      hasMore: false,
      loading: false,
      error: null,
      snapTs,
    };
    state.detailCache.set(key, { ...prev, loading: true, error: null, snapTs });

    const mySeq = ++state.reqSeq;
    if (kind === "cpu") state.activeCpuDetailReqSeq = mySeq;
    else state.activeMemDetailReqSeq = mySeq;

    requestWithRetry(
      "details.getCategoryPage",
      { kind, categoryId: catId, ts: ts ?? null, cursor, limit: 10, requestSeq: mySeq },
      { maxRetries: 2, baseDelayMs: 60 },
    )
      .then((res) => {
        const activeSeq = kind === "cpu" ? state.activeCpuDetailReqSeq : state.activeMemDetailReqSeq;
        const activeCat = kind === "cpu" ? state.expandedCpuId : state.expandedMemId;
        const activeTs = getActiveTs();
        if (mySeq !== activeSeq || activeCat !== catId || (ts ?? null) !== (activeTs ?? null)) {
          state.staleResponsesIgnored += 1;
          return;
        }
        if (!res || !res.ok) {
          state.detailCache.set(key, {
            ...prev,
            loading: false,
            error: res?.error || "detail_load_failed",
            snapTs,
          });
        } else {
          const nextItems = append ? [...prev.items, ...(res.items || [])] : [...(res.items || [])];
          state.detailCache.set(key, {
            items: nextItems,
            totalCount: res.totalCount ?? nextItems.length,
            totalRssBytes: res.totalRssBytes ?? null,
            nextCursor: res.nextCursor ?? null,
            hasMore: Boolean(res.hasMore),
            loading: false,
            error: null,
            snapTs,
          });
        }
        state.lastRenderedAttrKey = null;
        updateScrubOverlaysOnly();
      })
      .catch((err) => {
        const activeSeq = kind === "cpu" ? state.activeCpuDetailReqSeq : state.activeMemDetailReqSeq;
        if (mySeq !== activeSeq) {
          state.staleResponsesIgnored += 1;
          return;
        }
        state.detailCache.set(key, {
          ...prev,
          loading: false,
          error: err?.message || "detail_load_failed",
          snapTs,
        });
        state.lastRenderedAttrKey = null;
        updateScrubOverlaysOnly();
      });
  }

  function requestItemNameChunk(kind, catId, ts, itemId, offset) {
    const key = detailCacheKey(kind, ts, catId);
    const entry = state.detailCache.get(key);
    if (!entry) return;
    const mySeq = ++state.reqSeq;
    requestWithRetry(
      "details.getItemChunk",
      { kind, categoryId: catId, ts: ts ?? null, itemId, offset, requestSeq: mySeq },
      { maxRetries: 2, baseDelayMs: 60 },
    )
      .then((res) => {
        if (!res || !res.ok) return;
        const cur = state.detailCache.get(key);
        if (!cur) return;
        const hit = cur.items.find((it) => it.itemId === itemId);
        if (!hit) return;
        hit.name = `${hit.name || ""}${res.chunk || ""}`;
        hit.hasMoreNameChunks = Boolean(res.hasMore);
        hit.nextNameOffset = res.nextOffset ?? null;
        state.lastRenderedAttrKey = null;
        updateScrubOverlaysOnly();
      })
      .catch(() => {});
  }

  /**
   * Silently refreshes an already-expanded live category while strictly preserving loaded
   * pagination depth (e.g. 20+ items), overlong item chunk continuations, and scroll position.
   * Never clears currently visible items during background paging and never drops 20 items back to 10!
   */
  async function refreshLiveExpandedDetailPreservingDepth(kind, catId, liveSnapTs) {
    const api = window.orca && window.orca.plugin ? window.orca.plugin : null;
    if (!api || typeof api.request !== "function" || !catId) return;

    const key = detailCacheKey(kind, null, catId);
    const prev = state.detailCache.get(key);
    if (!prev || prev.items.length === 0) {
      requestCategoryDetailPage(kind, catId, null, 0, false);
      return;
    }
    if (prev.refreshingForTs === liveSnapTs) return;

    const targetDepth = Math.max(10, prev.items.length);
    const prevChunkLenById = new Map();
    for (const it of prev.items) {
      if (it && it.itemId && typeof it.name === "string" && it.name.length > 512) {
        prevChunkLenById.set(it.itemId, it.name.length);
      }
    }

    state.detailCache.set(key, { ...prev, refreshingForTs: liveSnapTs, error: null });

    const mySeq = ++state.reqSeq;
    if (kind === "cpu") state.activeCpuDetailReqSeq = mySeq;
    else state.activeMemDetailReqSeq = mySeq;

    try {
      const accumulated = [];
      let cursor = 0;
      let totalCount = prev.totalCount;
      let totalRssBytes = prev.totalRssBytes ?? null;
      let nextCursor = null;
      let hasMore = true;
      const maxPages = Math.min(16, Math.ceil(targetDepth / 10) + 4);

      for (let p = 0; p < maxPages && accumulated.length < targetDepth && hasMore; p += 1) {
        const pageLimit = Math.min(20, Math.max(10, targetDepth - accumulated.length));
        const res = await requestWithRetry(
          "details.getCategoryPage",
          { kind, categoryId: catId, ts: null, cursor, limit: pageLimit, requestSeq: mySeq },
          { maxRetries: 2, baseDelayMs: 60 },
        );

        const activeSeq = kind === "cpu" ? state.activeCpuDetailReqSeq : state.activeMemDetailReqSeq;
        const activeCat = kind === "cpu" ? state.expandedCpuId : state.expandedMemId;
        if (mySeq !== activeSeq || activeCat !== catId || getActiveTs() !== null) {
          state.staleResponsesIgnored += 1;
          return;
        }
        if (!res || !res.ok) {
          // Keep previously displayed items intact on transient failure
          const cur = state.detailCache.get(key);
          if (cur) state.detailCache.set(key, { ...cur, refreshingForTs: null });
          return;
        }

        const pageItems = Array.isArray(res.items) ? res.items : [];
        for (const item of pageItems) {
          accumulated.push({ ...item });
        }
        totalCount = res.totalCount ?? accumulated.length;
        totalRssBytes = res.totalRssBytes ?? totalRssBytes;
        hasMore = Boolean(res.hasMore);
        nextCursor = res.nextCursor ?? null;
        if (!hasMore || nextCursor === null || pageItems.length === 0) break;
        cursor = nextCursor;
      }

      // Restore any previously continued overlong item name chunks transparently
      for (const item of accumulated) {
        const wantLen = prevChunkLenById.get(item.itemId);
        let guard = 0;
        while (
          wantLen &&
          item.hasMoreNameChunks &&
          item.nextNameOffset !== null &&
          item.nextNameOffset !== undefined &&
          item.name.length < wantLen &&
          guard < 8
        ) {
          guard += 1;
          const chunkRes = await requestWithRetry(
            "details.getItemChunk",
            { kind, categoryId: catId, ts: null, itemId: item.itemId, offset: item.nextNameOffset, requestSeq: mySeq },
            { maxRetries: 1, baseDelayMs: 50 },
          );
          if (!chunkRes || !chunkRes.ok || !chunkRes.chunk) break;
          item.name = `${item.name}${chunkRes.chunk}`;
          item.hasMoreNameChunks = Boolean(chunkRes.hasMore);
          item.nextNameOffset = chunkRes.nextOffset ?? null;
        }
      }

      const activeSeq = kind === "cpu" ? state.activeCpuDetailReqSeq : state.activeMemDetailReqSeq;
      const activeCat = kind === "cpu" ? state.expandedCpuId : state.expandedMemId;
      if (mySeq !== activeSeq || activeCat !== catId || getActiveTs() !== null) {
        state.staleResponsesIgnored += 1;
        return;
      }

      state.detailCache.set(key, {
        items: accumulated,
        totalCount,
        totalRssBytes,
        nextCursor,
        hasMore,
        loading: false,
        refreshingForTs: null,
        error: null,
        snapTs: liveSnapTs,
      });
      state.liveDetailRefreshCount += 1;
      state.lastRenderedAttrKey = null;
      updateScrubOverlaysOnly();
    } catch {
      const cur = state.detailCache.get(key);
      if (cur && cur.refreshingForTs === liveSnapTs) {
        state.detailCache.set(key, { ...cur, refreshingForTs: null });
      }
    }
  }

  function syncAttributionsIfNeeded(inspectedPt, force = false) {
    const snap = state.snapshot;
    if (!snap) return;

    const activeTs = inspectedPt && inspectedPt.ts ? inspectedPt.ts : null;
    const liveSnapTs = snap.latest?.timestamp ?? 0;
    const attrKey = inspectedPt
      ? `hist:${inspectedPt.ts}:${state.expandedMemId || ""}:${state.expandedCpuId || ""}`
      : `live:${snap.generatedAt || 0}:${state.expandedMemId || ""}:${state.expandedCpuId || ""}`;

    if (!force && state.lastRenderedAttrKey === attrKey) {
      return;
    }
    state.lastRenderedAttrKey = attrKey;

    // 1. Historical timestamp scrubbing -> on-demand `history.getRssAt` with strict out-of-order rejection!
    if (inspectedPt && inspectedPt.ts && inspectedPt.r !== false) {
      const ts = inspectedPt.ts;
      const byTs = snap?.rssSnapshotsByTs || {};
      const localEntry = byTs[ts] ?? byTs[String(ts)] ?? null;
      const needsRpc = !state.remoteRssCache.has(ts) && !localEntry;

      if (needsRpc && window.orca?.plugin?.request) {
        const mySeq = ++state.activeHistReqSeq;
        requestWithRetry("history.getRssAt", { timestamp: ts, requestSeq: mySeq }, { maxRetries: 2, baseDelayMs: 60 })
          .then((res) => {
            if (mySeq !== state.activeHistReqSeq || getActiveTs() !== ts) {
              state.staleResponsesIgnored += 1;
              return;
            }
            state.remoteRssCache.set(ts, res?.rssSnapshot ?? null);
            state.lastRenderedAttrKey = null;
            updateScrubOverlaysOnly();
          })
          .catch(() => {});
      }
    }

    // 2. On-demand detail paging for expanded Memory or CPU category (preserves depth on live refresh!)
    const ensureExpandedLoaded = (kind, catId) => {
      if (!catId || !window.orca?.plugin?.request) return;
      const key = detailCacheKey(kind, activeTs, catId);
      const cached = state.detailCache.get(key);
      if (!cached) {
        // Check if inline instances are already present (legacy/offline preview fallback)
        const groups =
          activeTs === null
            ? kind === "cpu"
              ? snap?.latest?.processCpu?.displayGroups
              : snap?.latest?.processRss?.displayGroups
            : null;
        const row = Array.isArray(groups) ? groups.find((g) => g.id === catId) : null;
        if (row && Array.isArray(row.instances) && row.instances.length > 0 && !snap.summaryOnly) {
          return;
        }
        requestCategoryDetailPage(kind, catId, activeTs, 0, false);
        return;
      }
      const staleLive =
        activeTs === null &&
        liveSnapTs > 0 &&
        cached.snapTs !== liveSnapTs &&
        !cached.loading &&
        cached.refreshingForTs !== liveSnapTs;
      if (staleLive) {
        refreshLiveExpandedDetailPreservingDepth(kind, catId, liveSnapTs);
      }
    };
    ensureExpandedLoaded("mem", state.expandedMemId);
    ensureExpandedLoaded("cpu", state.expandedCpuId);

    const savedWinScrollX = window.scrollX || 0;
    const savedWinScrollY = window.scrollY || document.documentElement.scrollTop || 0;
    renderMemoryAttribution(snap, inspectedPt);
    renderCpuAttribution(snap, inspectedPt);
    if (savedWinScrollY > 0 && Math.abs((window.scrollY || 0) - savedWinScrollY) > 1) {
      window.scrollTo(savedWinScrollX, savedWinScrollY);
    }
  }

  function renderExpandedSubList({ kind, row, inspectedTs, totalRss, rowPctStr, rowDiff }) {
    const key = detailCacheKey(kind, inspectedTs, row.id);
    const cached = state.detailCache.get(key);
    const inlineInsts = Array.isArray(row.instances) && row.instances.length > 0 ? row.instances : null;

    if (cached && cached.loading && cached.items.length === 0) {
      return `<div class="sub-list"><div class="sub-status">正在按需分页加载明细…</div></div>`;
    }
    if (cached && cached.error && cached.items.length === 0) {
      return `<div class="sub-list"><div class="sub-actions"><span class="sub-status">明细加载失败（可重试）</span><button class="sub-retry-btn" type="button" data-kind="${kind}" data-cat="${escapeHtml(row.id)}">重试</button></div></div>`;
    }

    const insts = cached ? cached.items : inlineInsts || [];
    if (insts.length === 0) {
      if (window.orca?.plugin?.request && row.hasDetails !== false) {
        return `<div class="sub-list"><div class="sub-status">正在按需加载明细…</div></div>`;
      }
      return `<div class="sub-list"><div class="sub-item"><span class="sub-name">该时刻无逐进程明细</span><span class="sub-pct">${rowPctStr}</span><span class="sub-diff ${rowDiff.cls}">${rowDiff.text}</span></div></div>`;
    }

    const subItems = [];
    for (const inst of insts) {
      const iPct =
        kind === "cpu"
          ? typeof inst.cpuNormPct === "number"
            ? `${inst.cpuNormPct.toFixed(1)}%`
            : "—"
          : totalRss > 0 && inst.rssBytes !== null && inst.rssBytes !== undefined
            ? `${((inst.rssBytes / totalRss) * 100).toFixed(1)}%`
            : inst.rssPercent !== null && inst.rssPercent !== undefined
              ? `${Number(inst.rssPercent).toFixed(1)}%`
              : "—";
      const idiff =
        kind === "cpu"
          ? fmtSignedDeltaPct(inst.deltaCpuNormPct)
          : fmtSignedDeltaBinary(inst.deltaRssBytes);
      const rCls = inst.role === "host" ? "host" : "executor";
      const rLbl = inst.roleLabel || (rCls === "host" ? "宿主" : "执行器");
      const chunkBtn =
        inst.hasMoreNameChunks && inst.itemId && inst.nextNameOffset !== null && inst.nextNameOffset !== undefined
          ? `<button class="sub-chunk-btn" type="button" data-kind="${kind}" data-cat="${escapeHtml(row.id)}" data-item-id="${escapeHtml(inst.itemId)}" data-offset="${inst.nextNameOffset}">续读</button>`
          : "";
      subItems.push(`
        <div class="sub-item">
          <span class="sub-name-wrap">
            <span class="role-tag ${rCls}">${escapeHtml(rLbl)}</span>
            <span class="sub-name" title="${escapeHtml(inst.name)}">${escapeHtml(inst.name)}</span>
            ${chunkBtn}
          </span>
          <span class="sub-pct">${iPct}</span>
          <span class="sub-diff ${idiff.cls}">${idiff.text}</span>
        </div>
      `);
      for (const ch of (inst.children || []).slice(0, 4)) {
        const cPct =
          kind === "cpu"
            ? typeof ch.cpuNormPct === "number"
              ? `${ch.cpuNormPct.toFixed(1)}%`
              : "—"
            : totalRss > 0 && ch.rssBytes !== null && ch.rssBytes !== undefined
              ? `${((ch.rssBytes / totalRss) * 100).toFixed(1)}%`
              : "—";
        const cdiff =
          kind === "cpu"
            ? fmtSignedDeltaPct(ch.deltaCpuNormPct)
            : fmtSignedDeltaBinary(ch.deltaRssBytes);
        subItems.push(`
          <div class="sub-item is-child">
            <span class="sub-name-wrap">
              <span class="role-tag">${escapeHtml(ch.roleLabel || "执行器")}</span>
              <span class="sub-name">${escapeHtml(ch.name)}</span>
            </span>
            <span class="sub-pct">${cPct}</span>
            <span class="sub-diff ${cdiff.cls}">${cdiff.text}</span>
          </div>
        `);
      }
    }

    let footer = "";
    if (cached && cached.hasMore && cached.nextCursor !== null) {
      footer = `<div class="sub-actions"><span class="sub-status">已显示 ${insts.length} / ${cached.totalCount} 项</span><button class="sub-load-more" type="button" data-kind="${kind}" data-cat="${escapeHtml(row.id)}" data-cursor="${cached.nextCursor}">加载更多</button></div>`;
    } else if (cached && cached.totalCount > 0 && cached.totalCount > 10) {
      footer = `<div class="sub-actions"><span class="sub-status">已全部加载（共 ${cached.totalCount} 项）</span></div>`;
    }
    return `<div class="sub-list">${subItems.join("")}${footer}</div>`;
  }

  function renderMemoryAttribution(snap, inspectedPt) {
    const subEl = byId("attr-sub");
    const shareBar = byId("share-bar");
    const missEl = byId("rss-missing-state");
    const listEl = byId("rss-bars");
    const app = byId("app");
    if (!listEl || !shareBar) return;

    let isHistorical = false;
    let timeLabel = null;
    let srcData = null;
    let missingReason = null;
    const inspectedTs = inspectedPt && inspectedPt.ts ? inspectedPt.ts : null;

    if (!inspectedPt) {
      const pr = snap?.latest?.processRss;
      const psPending = Boolean(snap?.latest?.meta?.psPending);
      const psFailed = Boolean(snap?.latest?.meta?.psFailed || snap?.latest?.processCpu?.psMissing);
      if (!pr || pr.totalEstimatedRssBytes === null || (psFailed && (pr.processCount || 0) === 0)) {
        missingReason =
          snap?.latest?.supported === false
            ? "非 macOS 环境，未采集本机进程"
            : psPending
              ? "主机名与物理内存已就绪，正在后台补充进程归因…"
              : psFailed
                ? "进程采样缺失（物理内存与整机 CPU 仍独立统计）"
                : "等待完整进程采样…";
      } else {
        srcData = pr;
      }
    } else {
      isHistorical = true;
      timeLabel = inspectedPt.hhmmss || inspectedPt.hhmm || "--:--";
      const ts = inspectedPt.ts;
      const byTs = snap?.rssSnapshotsByTs || {};
      if (state.remoteRssCache.has(ts)) {
        srcData = state.remoteRssCache.get(ts);
      } else {
        srcData = byTs[ts] || byTs[String(ts)] || null;
      }
      if (!srcData) {
        missingReason =
          !state.remoteRssCache.has(ts) && window.orca?.plugin?.request && inspectedPt.r !== false
            ? `正在按需获取 ${timeLabel} 历史快照…`
            : `该时刻（${timeLabel}）无进程快照（绝不以实时值冒充）`;
      }
    }

    if (subEl) {
      subEl.textContent = !isHistorical
        ? "比例 · 较前变化"
        : missingReason
          ? `@ ${timeLabel} ${missingReason.includes("获取") ? "加载中" : "归因缺采"}`
          : `@ ${timeLabel} 历史快照`;
    }

    if (missingReason || !srcData) {
      shareBar.innerHTML = "";
      listEl.hidden = true;
      listEl.innerHTML = "";
      if (missEl) {
        missEl.hidden = false;
        missEl.textContent = missingReason || "暂无进程归因数据";
      }
      if (app) app.dataset.expandedCat = "";
      return;
    }

    if (missEl) missEl.hidden = true;
    listEl.hidden = false;

    const groups = normalizeMemDisplayGroups(srcData);
    const totalRss =
      srcData.totalEstimatedRssBytes && srcData.totalEstimatedRssBytes > 0
        ? srcData.totalEstimatedRssBytes
        : groups.reduce((s, g) => s + (g.rssBytes || 0), 0);

    const rows = groups.slice();

    shareBar.innerHTML = rows
      .map((r) => {
        const pct = totalRss > 0 ? (r.rssBytes / totalRss) * 100 : (r.rssPercent || 0);
        const color = GROUP_COLORS[r.id] || "#8e8e93";
        return `<div class="share-seg" data-id="${escapeHtml(r.id)}" style="width:${pct.toFixed(2)}%;background:${color};" title="${escapeHtml(r.label)} ${pct.toFixed(1)}%"></div>`;
      })
      .join("");

    const maxRowBytes = Math.max(1, ...rows.map((r) => r.rssBytes || 0));
    if (app) {
      app.dataset.expandedCat = rows.some((r) => r.id === state.expandedMemId)
        ? state.expandedMemId
        : "";
    }

    const prevMemSubScroll = listEl.querySelector(".sub-list")?.scrollTop ?? null;
    listEl.innerHTML = rows
      .map((r) => {
        const pct = totalRss > 0 ? (r.rssBytes / totalRss) * 100 : (r.rssPercent || 0);
        const barW = Math.max(4, (r.rssBytes / maxRowBytes) * 100).toFixed(1);
        const color = GROUP_COLORS[r.id] || "#8e8e93";
        const d = fmtSignedDeltaBinary(r.deltaRssBytes);
        const isExp = state.expandedMemId === r.id;

        const subHtml = isExp
          ? renderExpandedSubList({
              kind: "mem",
              row: r,
              inspectedTs,
              totalRss,
              rowPctStr: `${pct.toFixed(1)}%`,
              rowDiff: d,
            })
          : "";

        return `
          <li data-cat-id="${escapeHtml(r.id)}" data-rss-bytes="${r.rssBytes}" data-rss-pct="${pct.toFixed(2)}">
            <div class="attr-row${isExp ? " expanded" : ""}" data-id="${escapeHtml(r.id)}" tabindex="0" role="button" aria-expanded="${isExp}">
              <div class="attr-name">
                <span class="attr-dot" style="background:${color}"></span>
                <span class="attr-label">${escapeHtml(r.label)}</span>
              </div>
              <div class="attr-track"><div class="attr-fill" style="width:${barW}%;background:${color}"></div></div>
              <span class="attr-pct">${pct.toFixed(1)}%</span>
              <span class="diff-badge ${d.cls}">${d.text}</span>
            </div>
            ${subHtml}
          </li>
        `;
      })
      .join("");
    if (prevMemSubScroll !== null && prevMemSubScroll > 0) {
      const nextSub = listEl.querySelector(".sub-list");
      if (nextSub) nextSub.scrollTop = prevMemSubScroll;
    }
  }

  function renderCpuAttribution(snap, inspectedPt) {
    const subEl = byId("cpu-attr-sub");
    const noteEl = byId("cpu-method-note");
    const shareBar = byId("cpu-share-bar");
    const missEl = byId("cpu-missing-state");
    const listEl = byId("cpu-bars");
    const app = byId("app");
    if (!listEl || !shareBar) return;

    let isHistorical = false;
    let timeLabel = null;
    let srcCpu = null;
    let missingReason = null;
    const inspectedTs = inspectedPt && inspectedPt.ts ? inspectedPt.ts : null;

    if (!inspectedPt) {
      const pc = snap?.latest?.processCpu;
      const psPending = Boolean(snap?.latest?.meta?.psPending);
      if (noteEl && pc?.note) {
        noteEl.textContent = pc.note;
      }
      if (!pc || pc.psMissing || pc.totalNormalizedCpuPercent === null || !Array.isArray(pc.displayGroups)) {
        missingReason =
          snap?.latest?.supported === false
            ? "非 macOS 环境，未采集本机 CPU"
            : psPending
              ? "正在后台补充进程 CPU 估算排行…"
              : pc?.psMissing || snap?.latest?.meta?.psFailed
                ? "进程采样缺失（不影响整机 os.cpus() 统计）"
                : "等待进程 CPU 估算采样…";
      } else {
        srcCpu = pc;
      }
    } else {
      isHistorical = true;
      timeLabel = inspectedPt.hhmmss || inspectedPt.hhmm || "--:--";
      const ts = inspectedPt.ts;
      const byTs = snap?.rssSnapshotsByTs || {};
      const entry = state.remoteRssCache.has(ts)
        ? state.remoteRssCache.get(ts)
        : byTs[ts] || byTs[String(ts)] || null;
      srcCpu = entry?.cpu || null;
      if (!srcCpu || !Array.isArray(srcCpu.displayGroups) || srcCpu.totalNormalizedCpuPercent === null) {
        missingReason =
          !state.remoteRssCache.has(ts) && window.orca?.plugin?.request && inspectedPt.r !== false
            ? `正在按需获取 ${timeLabel} CPU 历史快照…`
            : `该时刻（${timeLabel}）无 CPU 进程快照（绝不以实时值冒充）`;
      }
    }

    if (subEl) {
      subEl.textContent = !isHistorical
        ? "按核归一估算 · 较前变化"
        : missingReason
          ? `@ ${timeLabel} ${missingReason.includes("获取") ? "加载中" : "缺采"}`
          : `@ ${timeLabel} 历史快照`;
    }

    if (missingReason || !srcCpu) {
      shareBar.innerHTML = "";
      listEl.hidden = true;
      listEl.innerHTML = "";
      if (missEl) {
        missEl.hidden = false;
        missEl.textContent = missingReason || "暂无 CPU 进程排行数据";
      }
      if (app) app.dataset.expandedCpuCat = "";
      return;
    }

    const rows = (srcCpu.displayGroups || []).filter(
      (r) => r && typeof r.cpuNormPct === "number" && r.cpuNormPct > 0,
    );
    if (rows.length === 0) {
      shareBar.innerHTML = "";
      listEl.hidden = true;
      listEl.innerHTML = "";
      if (missEl) {
        missEl.hidden = false;
        missEl.textContent = "当前进程 ps 估算活跃占用接近 0%（独立于整机 os.cpus() 口径）";
      }
      if (app) app.dataset.expandedCpuCat = "";
      return;
    }

    if (missEl) missEl.hidden = true;
    listEl.hidden = false;

    const totalCpu =
      srcCpu.totalNormalizedCpuPercent && srcCpu.totalNormalizedCpuPercent > 0
        ? srcCpu.totalNormalizedCpuPercent
        : rows.reduce((s, g) => s + (g.cpuNormPct || 0), 0);

    shareBar.innerHTML = rows
      .map((r) => {
        const shareW = totalCpu > 0 ? (r.cpuNormPct / totalCpu) * 100 : 0;
        const color = GROUP_COLORS[r.id] || "#8e8e93";
        return `<div class="share-seg" data-id="${escapeHtml(r.id)}" style="width:${shareW.toFixed(2)}%;background:${color};" title="${escapeHtml(r.label)} ${r.cpuNormPct.toFixed(1)}%"></div>`;
      })
      .join("");

    const maxCpu = Math.max(0.1, ...rows.map((r) => r.cpuNormPct || 0));
    if (app) {
      app.dataset.expandedCpuCat = rows.some((r) => r.id === state.expandedCpuId)
        ? state.expandedCpuId
        : "";
    }

    const prevCpuSubScroll = listEl.querySelector(".sub-list")?.scrollTop ?? null;
    listEl.innerHTML = rows
      .map((r) => {
        const barW = Math.min(100, Math.max(4, (r.cpuNormPct / maxCpu) * 100)).toFixed(1);
        const color = GROUP_COLORS[r.id] || "#8e8e93";
        const d = fmtSignedDeltaPct(r.deltaCpuNormPct);
        const isExp = state.expandedCpuId === r.id;

        const subHtml = isExp
          ? renderExpandedSubList({
              kind: "cpu",
              row: r,
              inspectedTs,
              totalRss: 0,
              rowPctStr: `${r.cpuNormPct.toFixed(1)}%`,
              rowDiff: d,
            })
          : "";

        return `
          <li data-cpu-cat-id="${escapeHtml(r.id)}" data-cpu-norm-pct="${r.cpuNormPct.toFixed(2)}">
            <div class="attr-row cpu-attr-row${isExp ? " expanded" : ""}" data-id="${escapeHtml(r.id)}" tabindex="0" role="button" aria-expanded="${isExp}">
              <div class="attr-name">
                <span class="attr-dot" style="background:${color}"></span>
                <span class="attr-label">${escapeHtml(r.label)}</span>
              </div>
              <div class="attr-track"><div class="attr-fill" style="width:${barW}%;background:${color}"></div></div>
              <span class="attr-pct">${r.cpuNormPct.toFixed(1)}%</span>
              <span class="diff-badge ${d.cls}">${d.text}</span>
            </div>
            ${subHtml}
          </li>
        `;
      })
      .join("");
    if (prevCpuSubScroll !== null && prevCpuSubScroll > 0) {
      const nextSub = listEl.querySelector(".sub-list");
      if (nextSub) nextSub.scrollTop = prevCpuSubScroll;
    }
  }

  function syncThemeAndButtons(snap) {
    const cfgTheme = snap?.config?.ui?.theme;
    if ((cfgTheme === "light" || cfgTheme === "dark") && !document.documentElement.hasAttribute("data-theme-override")) {
      document.documentElement.setAttribute("data-theme", cfgTheme);
    }

    const currentTheme = document.documentElement.getAttribute("data-theme") || "light";
    const themeBtn = byId("btn-theme-toggle");
    if (themeBtn) {
      themeBtn.textContent = currentTheme === "dark" ? "浅色" : "深色";
      themeBtn.setAttribute("aria-pressed", String(currentTheme === "dark"));
    }

    const app = byId("app");
    if (app) app.dataset.chartType = state.chartType;

    const btnLine = byId("btn-chart-line");
    const btnBar = byId("btn-chart-bar");
    if (btnLine) {
      const on = state.chartType === "line";
      btnLine.classList.toggle("active", on);
      btnLine.setAttribute("aria-pressed", String(on));
    }
    if (btnBar) {
      const on = state.chartType === "bar";
      btnBar.classList.toggle("active", on);
      btnBar.setAttribute("aria-pressed", String(on));
    }
  }

  function renderCharts(snap, w5Mem, w5Cpu) {
    state.memGeom = renderSingleChart({
      kind: "mem",
      svgId: "intraday-svg",
      boxId: "chart-box",
      w5: w5Mem,
      snap,
      colorFn: colorForMemPct,
      busyLinePct: snap?.config?.thresholds?.ramBusyPct ?? 90,
      toneCls: toneClassFromSeverity(snap?.humanSummary?.severity),
    });

    const cpuSev =
      !snap?.paused && snap?.latest?.cpu?.valid !== false && snap?.latest?.cpu?.severity
        ? snap.latest.cpu.severity
        : "unknown";
    state.cpuGeom = renderSingleChart({
      kind: "cpu",
      svgId: "cpu-intraday-svg",
      boxId: "cpu-chart-box",
      w5: w5Cpu,
      snap,
      colorFn: colorForCpuPct,
      busyLinePct: 90,
      toneCls: toneClassFromSeverity(cpuSev),
    });

    updateScrubOverlaysOnly();
  }

  function onIncomingSnapshot(snap, forceRender = false) {
    if (!snap || typeof snap !== "object") return;
    if (!forceRender) {
      if (typeof snap.snapshotSeq === "number" && snap.snapshotSeq > 0) {
        if (snap.snapshotSeq < state.lastSnapshotSeq) {
          state.staleResponsesIgnored += 1;
          return;
        }
      }
      const prevTs = state.snapshot?.latest?.timestamp ?? null;
      const nextTs = snap.latest?.timestamp ?? null;
      if (typeof prevTs === "number" && typeof nextTs === "number" && nextTs < prevTs) {
        state.staleResponsesIgnored += 1;
        return;
      }
      if (
        state.snapshot?.latest &&
        !snap.latest &&
        !snap.paused &&
        (typeof snap.snapshotSeq !== "number" || snap.snapshotSeq <= state.lastSnapshotSeq)
      ) {
        state.staleResponsesIgnored += 1;
        return;
      }
      if (typeof snap.snapshotSeq === "number" && snap.snapshotSeq > 0) {
        state.lastSnapshotSeq = Math.max(state.lastSnapshotSeq, snap.snapshotSeq);
      }
    }
    if (snap.latest) {
      clearSelfHealTimers();
    }
    // Zero-timer lease renewal: piggyback 1 lightweight ack on the worker's existing tick push
    // ONLY when the panel is still alive & visible and the worker signals a new renew epoch!
    if (
      !forceRender &&
      !state.isUnloading &&
      isDocumentVisible() &&
      typeof snap.panelLeaseRenewEpoch === "number" &&
      snap.panelLeaseRenewEpoch > state.lastAckedLeaseEpoch &&
      typeof window.orca?.plugin?.request === "function"
    ) {
      state.lastAckedLeaseEpoch = snap.panelLeaseRenewEpoch;
      try {
        const p = window.orca.plugin.request(
          "panel.visibility",
          {
            visible: true,
            leaseAck: true,
            visibilitySeq: ++state.visibilitySeq,
            panelEpoch: state.panelEpoch,
          },
          { timeoutMs: 2500 },
        );
        if (p && typeof p.catch === "function") p.catch(() => {});
      } catch {
        // Ignore transient ack failure; next existing tick retries naturally
      }
    }
    // Never delete `:live:` entries from `state.detailCache` on live refresh!
    // `syncAttributionsIfNeeded` detects `cached.snapTs !== liveSnapTs` and runs
    // `refreshLiveExpandedDetailPreservingDepth` so 20+ loaded items & scroll stay intact.
    renderAll(snap);
  }

  function renderAll(snap) {
    if (!snap || typeof snap !== "object") return;
    const isFirstSnap = !state.snapshot;
    state.snapshot = snap;
    if (typeof snap.snapshotSeq === "number" && snap.snapshotSeq > state.lastSnapshotSeq) {
      state.lastSnapshotSeq = snap.snapshotSeq;
    }

    if (isFirstSnap && (snap.config?.ui?.chartType === "line" || snap.config?.ui?.chartType === "bar")) {
      state.chartType = snap.config.ui.chartType;
    }

    const app = byId("app");
    if (app) {
      app.dataset.agentSeverity = snap.humanSummary?.severity || "unknown";
      app.dataset.agentStale = String(Boolean(snap.stale));
      app.dataset.agentPaused = String(Boolean(snap.paused));
    }

    syncThemeAndButtons(snap);
    renderTopMeta(snap);

    const w5Mem = extract5mMemModel(snap);
    const w5Cpu = extract5mCpuModel(snap, w5Mem);

    renderMemHero(snap, w5Mem);
    renderCpuHero(snap);
    renderChartHeader(w5Mem, "trend-delta", "trend-peak");
    renderChartHeader(w5Cpu, "cpu-trend-delta", "cpu-trend-peak");

    state.lastRenderedAttrKey = null;
    renderCharts(snap, w5Mem, w5Cpu);

    const jsonEl = byId("agent-readable-state");
    if (jsonEl) {
      jsonEl.textContent = JSON.stringify(snap.agentReadableSummary || {});
    }
  }

  function setChartType(mode) {
    const next = mode === "bar" ? "bar" : "line";
    if (state.chartType === next) return;
    state.chartType = next;
    if (state.snapshot) {
      syncThemeAndButtons(state.snapshot);
      const w5Mem = extract5mMemModel(state.snapshot);
      const w5Cpu = extract5mCpuModel(state.snapshot, w5Mem);
      renderCharts(state.snapshot, w5Mem, w5Cpu);
    }
    requestWithRetry("config.update", { patch: { ui: { chartType: next } } }, { maxRetries: 1 }).catch(() => {});
  }

  function setTheme(theme) {
    const next = theme === "dark" ? "dark" : "light";
    document.documentElement.setAttribute("data-theme-override", "true");
    document.documentElement.setAttribute("data-theme", next);
    if (state.snapshot) {
      renderAll(state.snapshot);
    } else {
      syncThemeAndButtons(null);
    }
    requestWithRetry("config.update", { patch: { ui: { theme: next } } }, { maxRetries: 1 }).catch(() => {});
  }

  function toggleMemCategory(id) {
    if (!id) return;
    state.expandedMemId = state.expandedMemId === id ? null : id;
    state.lastRenderedAttrKey = null;
    updateScrubOverlaysOnly();
  }

  function toggleCpuCategory(id) {
    if (!id) return;
    state.expandedCpuId = state.expandedCpuId === id ? null : id;
    state.lastRenderedAttrKey = null;
    updateScrubOverlaysOnly();
  }

  function bindChartPointerAndKeyboard(svgId, getGeom) {
    const svg = byId(svgId);
    if (!svg) return;

    const indexFromClientX = (clientX) => {
      const g = getGeom();
      if (!g || g.points.length === 0) return null;
      const rect = svg.getBoundingClientRect();
      if (!rect.width) return null;
      const relX = ((clientX - rect.left) / rect.width) * g.W;
      let bestIdx = 0;
      let bestDist = Infinity;
      for (let i = 0; i < g.coords.length; i += 1) {
        const d = Math.abs(g.coords[i][0] - relX);
        if (d < bestDist) {
          bestDist = d;
          bestIdx = i;
        }
      }
      return bestIdx;
    };

    let dragging = false;
    svg.addEventListener("pointerdown", (ev) => {
      dragging = true;
      const g = getGeom();
      const idx = indexFromClientX(ev.clientX);
      const ts = g && idx !== null ? g.points[idx]?.ts ?? null : null;
      if (ts !== null && ts !== state.hoverTs) {
        state.hoverTs = ts;
        updateScrubOverlaysOnly();
      }
    });
    svg.addEventListener("pointermove", (ev) => {
      const g = getGeom();
      const idx = indexFromClientX(ev.clientX);
      const ts = g && idx !== null ? g.points[idx]?.ts ?? null : null;
      if (ts !== null && ts !== state.hoverTs) {
        state.hoverTs = ts;
        updateScrubOverlaysOnly();
      }
    });
    svg.addEventListener("pointerup", () => {
      dragging = false;
    });
    svg.addEventListener("pointerleave", () => {
      if (dragging) return;
      if (state.hoverTs !== null) {
        state.hoverTs = null;
        updateScrubOverlaysOnly();
      }
    });
    svg.addEventListener("click", (ev) => {
      const g = getGeom();
      const idx = indexFromClientX(ev.clientX);
      if (!g || idx === null) return;
      const clickedTs = g.points[idx]?.ts ?? null;
      if (clickedTs === null) return;
      state.lockedTs = state.lockedTs === clickedTs ? null : clickedTs;
      state.hoverTs = null;
      updateScrubOverlaysOnly();
    });

    svg.addEventListener("keydown", (ev) => {
      const g = getGeom();
      if (!g || g.points.length === 0) return;
      if (ev.key === "ArrowLeft" || ev.key === "ArrowRight") {
        ev.preventDefault();
        const curIdx = findClosestIndexByTs(g.points, getActiveTs());
        const base = curIdx !== null ? curIdx : g.points.length - 1;
        const nextIdx =
          ev.key === "ArrowLeft"
            ? Math.max(0, base - 1)
            : Math.min(g.points.length - 1, base + 1);
        state.hoverTs = g.points[nextIdx]?.ts ?? null;
        updateScrubOverlaysOnly();
      } else if (ev.key === "Enter" || ev.key === " ") {
        ev.preventDefault();
        const ts = state.hoverTs ?? g.points[g.points.length - 1]?.ts ?? null;
        if (ts !== null) {
          state.lockedTs = state.lockedTs === ts ? null : ts;
          state.hoverTs = null;
          updateScrubOverlaysOnly();
        }
      }
    });
  }

  function handleSubActionClick(ev) {
    const loadMoreBtn = ev.target?.closest?.(".sub-load-more");
    if (loadMoreBtn) {
      ev.stopPropagation();
      const kind = loadMoreBtn.getAttribute("data-kind") || "mem";
      const cat = loadMoreBtn.getAttribute("data-cat") || "";
      const cursor = Number(loadMoreBtn.getAttribute("data-cursor") || 0);
      requestCategoryDetailPage(kind, cat, getActiveTs(), cursor, true);
      return true;
    }
    const chunkBtn = ev.target?.closest?.(".sub-chunk-btn");
    if (chunkBtn) {
      ev.stopPropagation();
      const kind = chunkBtn.getAttribute("data-kind") || "mem";
      const cat = chunkBtn.getAttribute("data-cat") || "";
      const itemId = chunkBtn.getAttribute("data-item-id") || "";
      const offset = Number(chunkBtn.getAttribute("data-offset") || 0);
      requestItemNameChunk(kind, cat, getActiveTs(), itemId, offset);
      return true;
    }
    const retryBtn = ev.target?.closest?.(".sub-retry-btn");
    if (retryBtn) {
      ev.stopPropagation();
      const kind = retryBtn.getAttribute("data-kind") || "mem";
      const cat = retryBtn.getAttribute("data-cat") || "";
      requestCategoryDetailPage(kind, cat, getActiveTs(), 0, false);
      return true;
    }
    return false;
  }

  function bindInteractions() {
    const btnLine = byId("btn-chart-line");
    const btnBar = byId("btn-chart-bar");
    const btnBackMem = byId("btn-back-now");
    const btnBackCpu = byId("cpu-btn-back-now");
    const btnTheme = byId("btn-theme-toggle");
    const hostBtn = byId("host-name");
    const hostPop = byId("host-full-popover");
    const rssBars = byId("rss-bars");
    const shareBar = byId("share-bar");
    const cpuBars = byId("cpu-bars");
    const cpuShareBar = byId("cpu-share-bar");

    if (hostBtn && hostPop) {
      hostBtn.addEventListener("click", () => {
        const nextOpen = hostPop.hidden;
        hostPop.hidden = !nextOpen;
        hostBtn.setAttribute("aria-expanded", String(nextOpen));
      });
    }

    if (btnLine) btnLine.addEventListener("click", () => setChartType("line"));
    if (btnBar) btnBar.addEventListener("click", () => setChartType("bar"));

    const clearLock = () => {
      state.activeHistReqSeq += 1;
      state.lockedTs = null;
      state.hoverTs = null;
      updateScrubOverlaysOnly();
    };
    if (btnBackMem) btnBackMem.addEventListener("click", clearLock);
    if (btnBackCpu) btnBackCpu.addEventListener("click", clearLock);

    if (btnTheme) {
      btnTheme.addEventListener("click", () => {
        const cur = document.documentElement.getAttribute("data-theme") || "light";
        setTheme(cur === "dark" ? "light" : "dark");
      });
    }

    if (rssBars) {
      rssBars.addEventListener("click", (ev) => {
        if (handleSubActionClick(ev)) return;
        const row = ev.target?.closest?.(".attr-row");
        if (row) toggleMemCategory(row.getAttribute("data-id"));
      });
      rssBars.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter" || ev.key === " ") {
          const row = ev.target?.closest?.(".attr-row");
          if (row) {
            ev.preventDefault();
            toggleMemCategory(row.getAttribute("data-id"));
          }
        }
      });
    }
    if (shareBar) {
      shareBar.addEventListener("click", (ev) => {
        const seg = ev.target?.closest?.(".share-seg");
        if (seg) toggleMemCategory(seg.getAttribute("data-id"));
      });
    }

    if (cpuBars) {
      cpuBars.addEventListener("click", (ev) => {
        if (handleSubActionClick(ev)) return;
        const row = ev.target?.closest?.(".cpu-attr-row");
        if (row) toggleCpuCategory(row.getAttribute("data-id"));
      });
      cpuBars.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter" || ev.key === " ") {
          const row = ev.target?.closest?.(".cpu-attr-row");
          if (row) {
            ev.preventDefault();
            toggleCpuCategory(row.getAttribute("data-id"));
          }
        }
      });
    }
    if (cpuShareBar) {
      cpuShareBar.addEventListener("click", (ev) => {
        const seg = ev.target?.closest?.(".share-seg");
        if (seg) toggleCpuCategory(seg.getAttribute("data-id"));
      });
    }

    document.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape") {
        if (hostPop && !hostPop.hidden) {
          hostPop.hidden = true;
          if (hostBtn) hostBtn.setAttribute("aria-expanded", "false");
        }
        state.activeHistReqSeq += 1;
        state.lockedTs = null;
        state.hoverTs = null;
        state.expandedMemId = null;
        state.expandedCpuId = null;
        state.lastRenderedAttrKey = null;
        updateScrubOverlaysOnly();
      }
    });

    bindChartPointerAndKeyboard("intraday-svg", () => state.memGeom);
    bindChartPointerAndKeyboard("cpu-intraday-svg", () => state.cpuGeom);
  }

  async function init() {
    bindInteractions();
    let resizeTimer = null;
    window.addEventListener("resize", () => {
      if (resizeTimer) clearTimeout(resizeTimer);
      resizeTimer = setTimeout(() => {
        if (state.snapshot) renderAll(state.snapshot);
      }, 32);
    });

    const api = window.orca && window.orca.plugin ? window.orca.plugin : null;

    let unloadSent = false;
    const notifyHidden = () => {
      if (unloadSent) return;
      unloadSent = true;
      state.isUnloading = true;
      clearSelfHealTimers();
      if (state.snapshotSub && typeof state.snapshotSub.dispose === "function") {
        try {
          state.snapshotSub.dispose();
        } catch {
          // Ignore dispose error
        }
        state.snapshotSub = null;
      }
      if (state.lastReportedVisible !== false) {
        state.lastReportedVisible = false;
        try {
          const p = window.orca?.plugin?.request?.("panel.visibility", {
            visible: false,
            unloading: true,
            visibilitySeq: ++state.visibilitySeq,
            panelEpoch: state.panelEpoch,
          });
          if (p && typeof p.catch === "function") p.catch(() => {});
        } catch {
          // Ignore
        }
      }
    };
    window.addEventListener("pagehide", notifyHidden);
    window.addEventListener("beforeunload", notifyHidden);

    const handleVisibilityChange = () => {
      if (unloadSent || !api || typeof api.request !== "function") return;
      const visibleNow = isDocumentVisible();
      if (visibleNow === state.lastReportedVisible) return;
      state.lastReportedVisible = visibleNow;
      const seq = ++state.visibilitySeq;
      if (visibleNow) {
        requestWithRetry(
          "panel.visibility",
          { visible: true, visibilitySeq: seq },
          { maxRetries: 3, baseDelayMs: 60, timeoutMs: 4000 },
        )
          .then((visRes) => {
            if (!unloadSent && visRes?.snapshot) {
              onIncomingSnapshot(visRes.snapshot, false);
            }
          })
          .catch(() => {});
      } else {
        try {
          const p = api.request(
            "panel.visibility",
            { visible: false, visibilitySeq: seq, panelEpoch: state.panelEpoch },
            { timeoutMs: 2500 },
          );
          if (p && typeof p.catch === "function") p.catch(() => {});
        } catch {
          // Ignore
        }
      }
    };
    document.addEventListener("visibilitychange", handleVisibilityChange);

    // Subscribe BEFORE any RPC request to eliminate first-frame subscription races!
    if (api && typeof api.on === "function") {
      state.snapshotSub = api.on("snapshot", (snap) => {
        if (!unloadSent) onIncomingSnapshot(snap, false);
      });
    }

    if (api && typeof api.request === "function") {
      const visibleAtMount = isDocumentVisible();
      state.lastReportedVisible = visibleAtMount;
      const snapSeq = ++state.visibilitySeq;

      // Pull cached lightweight snapshot immediately (even when mounted hidden so original
      // cached values & original timestamp render right away without marking worker visible).
      const snapPromise = requestWithRetry(
        "state.getSnapshot",
        { visible: visibleAtMount, visibilitySeq: snapSeq },
        { maxRetries: 4, baseDelayMs: 50, timeoutMs: 4000 },
      )
        .then((snapRes) => {
          if (!unloadSent && snapRes?.snapshot) {
            onIncomingSnapshot(snapRes.snapshot, false);
          }
        })
        .catch(() => {});

      const pending = [snapPromise];
      if (visibleAtMount) {
        const visSeq = ++state.visibilitySeq;
        const visPromise = requestWithRetry(
          "panel.visibility",
          { visible: true, visibilitySeq: visSeq },
          { maxRetries: 4, baseDelayMs: 50, timeoutMs: 4000 },
        )
          .then((visRes) => {
            if (!unloadSent && visRes?.snapshot) {
              onIncomingSnapshot(visRes.snapshot, false);
            }
          })
          .catch(() => {});
        pending.push(visPromise);
      }

      await Promise.allSettled(pending);

      // Bounded self-heal pull ONLY if initial hydration still lacks a valid snapshot
      // (e.g. startup burst rejected early requests + first push was dropped).
      // Immediately cancelled on first valid snapshot (zero resident polling overhead).
      if (!unloadSent && !state.snapshot?.latest) {
        const healDelays = [450, 1100];
        for (const ms of healDelays) {
          const tid = setTimeout(() => {
            if (unloadSent || state.snapshot?.latest) {
              clearSelfHealTimers();
              return;
            }
            const visNow = isDocumentVisible();
            requestWithRetry(
              "state.getSnapshot",
              { visible: visNow, visibilitySeq: ++state.visibilitySeq },
              { maxRetries: 1, baseDelayMs: 80, timeoutMs: 4000 },
            )
              .then((res) => {
                if (!unloadSent && res?.snapshot) {
                  onIncomingSnapshot(res.snapshot, false);
                }
              })
              .catch(() => {});
          }, ms);
          state.selfHealTimers.push(tid);
        }
      }
    }
  }

  window.__MAC_MEM_WATCH_ONE_SCREEN__ = {
    renderSnapshot(snap) {
      onIncomingSnapshot(snap, true);
    },
    setChartType,
    setExpandedCategory: toggleMemCategory,
    setExpandedCpuCategory: toggleCpuCategory,
    setHoverIndex(idx) {
      const g = state.memGeom || state.cpuGeom;
      state.hoverTs = g && idx !== null && g.points[idx] ? g.points[idx].ts : null;
      updateScrubOverlaysOnly();
    },
    lockTimestamp(ts) {
      state.lockedTs = ts;
      state.hoverTs = null;
      updateScrubOverlaysOnly();
    },
    backToNow() {
      state.activeHistReqSeq += 1;
      state.lockedTs = null;
      state.hoverTs = null;
      updateScrubOverlaysOnly();
    },
    setTheme,
    setReducedMotion(enabled) {
      document.documentElement.setAttribute("data-reduced-motion", enabled ? "true" : "false");
    },
    getProtocolState() {
      return {
        panelEpoch: state.panelEpoch,
        lastSnapshotSeq: state.lastSnapshotSeq,
        lockedTs: state.lockedTs,
        hoverTs: state.hoverTs,
        staleResponsesIgnored: state.staleResponsesIgnored,
        liveDetailRefreshCount: state.liveDetailRefreshCount,
        retryCount: state.retryCount,
        lastRpcError: state.lastRpcError,
        detailCacheSize: state.detailCache.size,
        remoteRssCacheSize: state.remoteRssCache.size,
      };
    },
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
