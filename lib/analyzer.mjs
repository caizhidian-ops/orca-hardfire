/**
 * Memory & CPU analyzer, trend evaluator, sleep-jump detector, and actionable Chinese advisor
 * for orca-hardfire (mac-mem-watch 0.1.2-rc.2+hardfire).
 *
 * STRICT METRIC HONESTY & ACCURACY RULES:
 * 1. System memory pressure level (`severity`) is derived EXCLUSIVELY from verified macOS kernel
 *    pressure level (`sysctl -n kern.memorystatus_vm_pressure_level`: 1=正常, 2=偏高, 4=严重).
 * 2. Whole-machine CPU % (`0..100%`), 5m trend, peak, and status are derived EXCLUSIVELY from
 *    adjacent valid host Node `os.cpus().times` cumulative deltas: `100 * (Δtotal - Δidle) / Δtotal`.
 *    First frame, counter regression, zero delta, core count change, long gap, paused, or unreadable
 *    ALWAYS evaluate to `null` (missing) + trend gap break — NEVER fake 0 and NEVER sum `ps`.
 * 3. Process CPU ranking independently normalizes `ps %CPU / logicalCpuCount` per process without
 *    duplication or rescaling to match whole-machine CPU.
 * 4. Compression & pageout deltas compare against `prevFullEvaluated` (last sample that ran `vm_stat`).
 */

import {
  CATEGORIES,
  CPU_SAMPLE_SOURCE,
  GIB,
  LIMITS,
  MIB,
  REFERENCE_THRESHOLDS_SPEC,
  SEVERITY,
  SEVERITY_META,
} from "./constants.mjs";

export function formatBytes(bytes) {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes)) {
    return "未知";
  }
  const abs = Math.abs(bytes);
  const sign = bytes < 0 ? "-" : "";
  if (abs >= GIB) {
    return `${sign}${(abs / GIB).toFixed(2)} GiB`;
  }
  if (abs >= MIB) {
    return `${sign}${(abs / MIB).toFixed(1)} MiB`;
  }
  if (abs >= 1024) {
    return `${sign}${(abs / 1024).toFixed(0)} KiB`;
  }
  return `${sign}${Math.round(abs)} B`;
}

export function formatSignedDeltaBytes(bytes) {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes)) {
    return "未知";
  }
  if (bytes === 0) return "0 MiB";
  const prefix = bytes > 0 ? "+" : "";
  return `${prefix}${formatBytes(bytes)}`;
}

export function mapKernelLevelToSeverity(kernelLevel) {
  if (kernelLevel === 1) return SEVERITY.NORMAL;
  if (kernelLevel === 2) return SEVERITY.WARNING;
  if (kernelLevel === 4) return SEVERITY.DANGER;
  return SEVERITY.UNKNOWN;
}

export function mapCpuPercentToLevel(cpuPct, status = null) {
  if (status === "paused") {
    return { severity: SEVERITY.UNKNOWN, label: "已暂停" };
  }
  if (status === "unsupported") {
    return { severity: SEVERITY.UNKNOWN, label: "未知" };
  }
  if (cpuPct === null || cpuPct === undefined || !Number.isFinite(cpuPct)) {
    return { severity: SEVERITY.UNKNOWN, label: "缺数" };
  }
  if (cpuPct >= (REFERENCE_THRESHOLDS_SPEC.cpuDangerPct ?? 90)) {
    return { severity: SEVERITY.DANGER, label: "严重" };
  }
  if (cpuPct >= (REFERENCE_THRESHOLDS_SPEC.cpuWarningPct ?? 70)) {
    return { severity: SEVERITY.WARNING, label: "偏高" };
  }
  return { severity: SEVERITY.NORMAL, label: "正常" };
}

/**
 * Computes whole-machine CPU % strictly from adjacent valid host Node `os.cpus().times`
 * cumulative snapshots: `100 * (deltaTotal - deltaIdle) / deltaTotal`.
 * Never fabricates 0 or borrows `ps` sums when invalid/missing.
 */
export function computeWholeMachineCpuFromOsTimes(prevSnap, currSnap, options = {}) {
  const supported = options.supported !== false;
  const paused = Boolean(options.paused);
  const sleepJump = Boolean(options.sleepJump);
  const afterRestartGap = Boolean(options.afterRestartGap);
  const afterPauseResume = Boolean(options.afterPauseResume);
  const timestamp = typeof options.timestamp === "number" ? options.timestamp : null;

  const mkMissing = ({ status, reasonCode, reasonLabel, coreCount = null, nextBaseline = null }) => ({
    source: CPU_SAMPLE_SOURCE,
    valid: false,
    status,
    reasonCode,
    reasonLabel,
    logicalCpuCount: coreCount,
    normalizedPercent: null,
    exactNormalizedPercent: null,
    deltaTotal: null,
    deltaIdle: null,
    deltaBusy: null,
    gapBreak: true,
    nextBaseline,
  });

  if (!supported) {
    return mkMissing({
      status: "unsupported",
      reasonCode: "unsupported_platform",
      reasonLabel: "仅支持 macOS",
      coreCount: currSnap?.coreCount ?? null,
      nextBaseline: null,
    });
  }

  if (paused) {
    return mkMissing({
      status: "paused",
      reasonCode: "paused",
      reasonLabel: "已停采",
      coreCount: currSnap?.coreCount ?? prevSnap?.coreCount ?? null,
      nextBaseline: null,
    });
  }

  if (!currSnap || !currSnap.ok || !Number.isInteger(currSnap.coreCount) || currSnap.coreCount <= 0) {
    return mkMissing({
      status: "missing",
      reasonCode: "unreadable",
      reasonLabel: "CPU 计数不可读",
      coreCount: null,
      nextBaseline: null,
    });
  }

  const validCurrBaseline = {
    timestamp,
    coreCount: currSnap.coreCount,
    total: currSnap.total,
    idle: currSnap.idle,
    perCore: Array.isArray(currSnap.perCore) ? currSnap.perCore : null,
  };

  if (afterPauseResume) {
    return mkMissing({
      status: "missing",
      reasonCode: "paused_resume_baseline",
      reasonLabel: "复采首帧建基线",
      coreCount: currSnap.coreCount,
      nextBaseline: validCurrBaseline,
    });
  }

  if (afterRestartGap || !prevSnap) {
    return mkMissing({
      status: "missing",
      reasonCode: "first_frame",
      reasonLabel: "首帧建基线",
      coreCount: currSnap.coreCount,
      nextBaseline: validCurrBaseline,
    });
  }

  if (sleepJump) {
    return mkMissing({
      status: "missing",
      reasonCode: "long_gap",
      reasonLabel: "长缺口重建基线",
      coreCount: currSnap.coreCount,
      nextBaseline: validCurrBaseline,
    });
  }

  if (currSnap.coreCount !== prevSnap.coreCount) {
    return mkMissing({
      status: "missing",
      reasonCode: "core_count_changed",
      reasonLabel: "逻辑核数变更",
      coreCount: currSnap.coreCount,
      nextBaseline: validCurrBaseline,
    });
  }

  if (
    Array.isArray(currSnap.perCore) &&
    Array.isArray(prevSnap.perCore) &&
    currSnap.perCore.length === prevSnap.perCore.length
  ) {
    for (let i = 0; i < currSnap.perCore.length; i += 1) {
      const cTot = currSnap.perCore[i].total - prevSnap.perCore[i].total;
      const cIdle = currSnap.perCore[i].idle - prevSnap.perCore[i].idle;
      const cBusy = cTot - cIdle;
      if (!Number.isFinite(cTot) || !Number.isFinite(cIdle) || cTot < 0 || cIdle < 0 || cBusy < 0) {
        return mkMissing({
          status: "missing",
          reasonCode: "counter_regression",
          reasonLabel: "计数倒退已跳过",
          coreCount: currSnap.coreCount,
          nextBaseline: validCurrBaseline,
        });
      }
    }
  }

  const deltaTotal = currSnap.total - prevSnap.total;
  const deltaIdle = currSnap.idle - prevSnap.idle;
  const deltaBusy = deltaTotal - deltaIdle;

  if (
    !Number.isFinite(deltaTotal) ||
    !Number.isFinite(deltaIdle) ||
    deltaTotal < 0 ||
    deltaIdle < 0 ||
    deltaBusy < 0
  ) {
    return mkMissing({
      status: "missing",
      reasonCode: "counter_regression",
      reasonLabel: "计数倒退已跳过",
      coreCount: currSnap.coreCount,
      nextBaseline: validCurrBaseline,
    });
  }

  if (deltaTotal === 0) {
    return mkMissing({
      status: "missing",
      reasonCode: "zero_delta",
      reasonLabel: "累计零差已跳过",
      coreCount: currSnap.coreCount,
      nextBaseline: validCurrBaseline,
    });
  }

  const exactPct = Math.min(100, Math.max(0, (100 * deltaBusy) / deltaTotal));
  return {
    source: CPU_SAMPLE_SOURCE,
    valid: true,
    status: "ok",
    reasonCode: "ok",
    reasonLabel: null,
    logicalCpuCount: currSnap.coreCount,
    normalizedPercent: Number(exactPct.toFixed(1)),
    exactNormalizedPercent: Number(exactPct.toFixed(4)),
    deltaTotal,
    deltaIdle,
    deltaBusy,
    gapBreak: false,
    nextBaseline: validCurrBaseline,
  };
}

export function detectSleepJump(prevTimestamp, currentTimestamp, intervalMs) {
  if (prevTimestamp === null || prevTimestamp === undefined) {
    return { sleepJump: false, elapsedMs: null, reason: null };
  }
  const elapsedMs = currentTimestamp - prevTimestamp;
  if (elapsedMs < 0) {
    return {
      sleepJump: true,
      elapsedMs,
      reason: "检测到系统时钟回拨，已跳过本次速率与趋势差分计算",
    };
  }
  const thresholdMs = Math.max(
    LIMITS.SLEEP_JUMP_MIN_GAP_MS,
    Math.round(intervalMs * LIMITS.SLEEP_JUMP_MULTIPLIER),
  );
  if (elapsedMs > thresholdMs) {
    return {
      sleepJump: true,
      elapsedMs,
      reason: `采样间隔达到 ${Math.round(elapsedMs / 1000)} 秒（疑为 Mac 休眠唤醒或宿主挂起），已断开趋势防突跳误报`,
    };
  }
  return { sleepJump: false, elapsedMs, reason: null };
}

function safeDelta(curr, prev, sleepJump) {
  if (sleepJump) return null;
  if (curr === null || curr === undefined || prev === null || prev === undefined) {
    return null;
  }
  return curr - prev;
}

function safeRatePerMin(delta, elapsedMs, sleepJump) {
  if (sleepJump || delta === null || elapsedMs === null || elapsedMs <= 0) {
    return null;
  }
  return Math.round((delta / elapsedMs) * 60000);
}

/**
 * Evaluates a full raw sample + attribution against previous sample and config.
 */
export function evaluateSample(rawSample, attribution, options = {}) {
  const prevEvaluated = options.prevEvaluated || null;
  const prevFullEvaluated =
    options.prevFullEvaluated !== undefined
      ? options.prevFullEvaluated
      : prevEvaluated?.probeMode === "fast_kernel"
        ? null
        : prevEvaluated;
  const config = options.config;
  const thresholds = config.thresholds;

  const { sleepJump, elapsedMs, reason: sleepJumpReason } = detectSleepJump(
    prevEvaluated?.timestamp ?? null,
    rawSample.timestamp,
    config.intervalMs,
  );

  const fullCadenceMs = Math.max(
    config.intervalMs || 10000,
    options.expectedFullIntervalMs || config.intervalMs || 10000,
  );
  const fullJump = detectSleepJump(
    prevFullEvaluated?.timestamp ?? null,
    rawSample.timestamp,
    fullCadenceMs,
  );

  const compressedDeltaBytes = safeDelta(
    rawSample.compression.compressedBytes,
    prevFullEvaluated?.compression?.compressedBytes,
    sleepJump || fullJump.sleepJump,
  );
  const compressedRateBytesPerMin = safeRatePerMin(
    compressedDeltaBytes,
    fullJump.elapsedMs,
    sleepJump || fullJump.sleepJump,
  );

  const pageoutsDelta = safeDelta(
    rawSample.compression.pageouts,
    prevFullEvaluated?.compression?.pageouts,
    sleepJump || fullJump.sleepJump,
  );
  const swapoutsDelta = safeDelta(
    rawSample.compression.swapouts,
    prevFullEvaluated?.compression?.swapouts,
    sleepJump || fullJump.sleepJump,
  );

  const swapDeltaBytes = safeDelta(
    rawSample.swap.usedBytes,
    prevEvaluated?.swap?.usedBytes,
    sleepJump,
  );
  const swapRateBytesPerMin = safeRatePerMin(swapDeltaBytes, elapsedMs, sleepJump);

  const exactPhysicalPct =
    rawSample.physical.totalBytes !== null &&
    rawSample.physical.totalBytes > 0 &&
    rawSample.physical.physicalUsedEstimateBytes !== null
      ? Math.min(
          100,
          Math.max(
            0,
            (rawSample.physical.physicalUsedEstimateBytes / rawSample.physical.totalBytes) * 100,
          ),
        )
      : null;
  const physicalUsedPercent =
    exactPhysicalPct !== null ? Number(exactPhysicalPct.toFixed(1)) : null;

  const kernelLevel = rawSample.supported ? rawSample.pressure.kernelLevel : null;
  const freePercent = rawSample.supported ? rawSample.pressure.freePercent : null;

  // Whole-machine CPU % EXCLUSIVELY from host Node os.cpus().times adjacent cumulative delta
  // NEVER summed from `ps` %cpu!
  const osCpuDelta = computeWholeMachineCpuFromOsTimes(
    options.prevCpuTimesSnapshot || null,
    rawSample.cpuTimesSnapshot || null,
    {
      supported: rawSample.supported,
      paused: Boolean(options.paused),
      sleepJump: Boolean(sleepJump || fullJump.sleepJump),
      afterRestartGap: Boolean(options.afterRestartGap),
      afterPauseResume: Boolean(options.afterPauseResume),
      timestamp: rawSample.timestamp,
    },
  );
  const cpuNormPct = osCpuDelta.valid ? osCpuDelta.normalizedPercent : null;
  const prevCpuNormPct =
    prevFullEvaluated?.cpu?.valid && prevFullEvaluated?.cpu?.source === CPU_SAMPLE_SOURCE
      ? prevFullEvaluated.cpu.normalizedPercent
      : null;
  const cpuDeltaPct = safeDelta(
    cpuNormPct,
    prevCpuNormPct,
    sleepJump || fullJump.sleepJump || osCpuDelta.gapBreak,
  );
  const cpuLevelMeta = mapCpuPercentToLevel(cpuNormPct, osCpuDelta.status);

  const swapUsedGiB =
    rawSample.swap.usedBytes !== null ? rawSample.swap.usedBytes / GIB : null;
  const swapTotalGiB =
    rawSample.swap.totalBytes !== null ? rawSample.swap.totalBytes / GIB : null;
  const swapUsedPercent =
    rawSample.swap.usedBytes !== null && rawSample.swap.totalBytes !== null
      ? rawSample.swap.totalBytes > 0
        ? Number(((rawSample.swap.usedBytes / rawSample.swap.totalBytes) * 100).toFixed(1))
        : rawSample.swap.usedBytes === 0
          ? 0
          : null
      : null;
  const compressedGiB =
    rawSample.compression.compressedBytes !== null
      ? rawSample.compression.compressedBytes / GIB
      : null;
  const swapRateMiBPerMin =
    swapRateBytesPerMin !== null ? swapRateBytesPerMin / MIB : null;

  // STRICT KERNEL-ONLY SYSTEM MEMORY PRESSURE LEVEL (正常 / 偏高 / 严重 / 未知)
  const severity = rawSample.supported ? mapKernelLevelToSeverity(kernelLevel) : SEVERITY.UNKNOWN;
  const severityMeta = SEVERITY_META[severity] || SEVERITY_META.unknown;

  const triggerReasons = [];
  if (!rawSample.supported) {
    triggerReasons.push(
      rawSample.unsupportedReason || "当前环境不支持 macOS 内核压力只读采集，状态标为未知",
    );
  } else if (severity === SEVERITY.UNKNOWN) {
    triggerReasons.push(
      "macOS 内核内存压力等级 (kern.memorystatus_vm_pressure_level) 不可用，如实标为“未知”，不以物理占用或 100-空闲% 冒充",
    );
  } else if (severity === SEVERITY.DANGER) {
    triggerReasons.push("macOS 内核内存压力等级达到 Critical (Level 4 / 严重)");
  } else if (severity === SEVERITY.WARNING) {
    triggerReasons.push("macOS 内核内存压力等级达到 Warn (Level 2 / 偏高)");
  } else {
    triggerReasons.push("macOS 内核内存压力等级为 Normal (Level 1 / 正常)");
  }

  const extraObservations = [];
  if (compressedGiB !== null && compressedGiB >= thresholds.warningCompressedGiB) {
    extraObservations.push(
      `压缩内存已达 ${compressedGiB.toFixed(2)} GiB（参考线 ${thresholds.warningCompressedGiB} GiB，单独展示不替代内核压力）`,
    );
  }
  if (
    swapUsedPercent !== null &&
    swapTotalGiB !== null &&
    swapTotalGiB >= 2 &&
    swapUsedPercent >= (thresholds.warningSwapUsagePct ?? 80)
  ) {
    extraObservations.push(
      `交换空间使用率 ${swapUsedPercent}%（${formatBytes(rawSample.swap.usedBytes)} / ${formatBytes(rawSample.swap.totalBytes)}，参考线 ${thresholds.warningSwapUsagePct ?? 80}%）`,
    );
  } else if (swapUsedGiB !== null && swapUsedGiB >= thresholds.warningSwapGiB) {
    extraObservations.push(
      `交换已用 ${swapUsedGiB.toFixed(2)} GiB（参考线 ${thresholds.warningSwapGiB} GiB）`,
    );
  }
  if (swapRateMiBPerMin !== null && swapRateMiBPerMin >= thresholds.warningSwapRateMiBPerMin) {
    extraObservations.push(`交换增速 +${Math.round(swapRateMiBPerMin)} MiB/min`);
  }

  const topGrower = attribution.topGrowers?.[0] || null;
  const topRss = attribution.topByRss?.[0] || null;
  const primaryCategory = topGrower?.category || topRss?.category || "unknown";

  const recommendations = buildRecommendations({
    severity,
    rawSample,
    freePercent,
    swapUsedGiB,
    swapRateMiBPerMin,
    compressedGiB,
    attribution,
    sleepJump,
  });

  const referenceChecks = {
    externalGuardPressureIndex90: {
      label: "外部 guard 压力指数 90%（外部口径）",
      availableInLocalKernel: false,
      thresholdPct: REFERENCE_THRESHOLDS_SPEC.externalGuardPressureIndexPct,
      note: REFERENCE_THRESHOLDS_SPEC.externalGuardPressureNote,
    },
    compressed6GB: {
      label: "压缩内存 6 GiB 参考线",
      currentGiB: compressedGiB !== null ? Number(compressedGiB.toFixed(2)) : null,
      thresholdGiB: REFERENCE_THRESHOLDS_SPEC.compressedWarningGiB,
      thresholdGB: REFERENCE_THRESHOLDS_SPEC.compressedWarningGiB,
      exceeded: compressedGiB !== null ? compressedGiB >= REFERENCE_THRESHOLDS_SPEC.compressedWarningGiB : null,
    },
    swapUsage80: {
      label: "交换使用率 80% 参考线",
      currentPct: swapUsedPercent,
      thresholdPct: REFERENCE_THRESHOLDS_SPEC.swapUsageWarningPct,
      exceeded: swapUsedPercent !== null ? swapUsedPercent >= 80 : null,
    },
    jetsamPanic48h: {
      label: REFERENCE_THRESHOLDS_SPEC.jetsamPanic48h.label,
      available: false,
      value: null,
      statusText: "无同口径指标（不读系统崩溃日志，不冒充）",
      detail: REFERENCE_THRESHOLDS_SPEC.jetsamPanic48h.detail,
    },
    triageCooldown60mNote: REFERENCE_THRESHOLDS_SPEC.triageCooldownNote,
  };

  return {
    timestamp: rawSample.timestamp,
    hostName: rawSample.hostName ?? null,
    physicalDataTimestamp: rawSample.timestamp,
    cpuDataTimestamp: rawSample.timestamp,
    processDataTimestamp: rawSample.timestamp,
    probeMode: rawSample.probeMode || "full",
    durationMs: rawSample.durationMs,
    supported: rawSample.supported,
    unsupportedReason: rawSample.unsupportedReason,
    sleepJump,
    sleepJumpReason,
    elapsedMs,
    severity,
    severityLabel: severityMeta.label,
    severityIcon: severityMeta.icon,
    tone: severityMeta.tone,
    triggerReasons,
    auxiliaryNotes: extraObservations,
    primaryCategory,
    referenceChecks,
    physical: {
      ...rawSample.physical,
      usedPercent: physicalUsedPercent,
      exactUsedPercent: exactPhysicalPct !== null ? Number(exactPhysicalPct.toFixed(4)) : null,
      definition:
        rawSample.physical.usedFormula === "activity_monitor_app_wired_compressor"
          ? "物理已用 = App Memory (Anonymous - Purgeable) + Wired + Compressor Occupied（与 macOS 活动监视器同口径）"
          : "物理估算已用 = Active + Wired + Compressor Occupied（来自 vm_stat，不等同于内存压力或进程 RSS 合计）",
      note: "物理内存与 CPU、压缩内存、交换空间、进程 RSS 分别统计，切勿重复累加。",
    },
    cpu: {
      source: CPU_SAMPLE_SOURCE,
      valid: osCpuDelta.valid,
      status: osCpuDelta.status,
      reasonCode: osCpuDelta.reasonCode,
      reasonLabel: osCpuDelta.reasonLabel,
      gapBreak: Boolean(osCpuDelta.gapBreak || options.forceCpuGapBreak),
      logicalCpuCount: osCpuDelta.logicalCpuCount ?? rawSample.cpu?.logicalCpuCount ?? null,
      normalizedPercent: osCpuDelta.valid ? osCpuDelta.normalizedPercent : null,
      exactNormalizedPercent: osCpuDelta.valid ? osCpuDelta.exactNormalizedPercent : null,
      deltaTotal: osCpuDelta.deltaTotal,
      deltaIdle: osCpuDelta.deltaIdle,
      deltaBusy: osCpuDelta.deltaBusy,
      deltaPercent: cpuDeltaPct !== null ? Number(cpuDeltaPct.toFixed(1)) : null,
      severity: cpuLevelMeta.severity,
      severityLabel: cpuLevelMeta.label,
      nextBaseline: osCpuDelta.nextBaseline,
      definition:
        "整机 CPU = macOS 宿主 Node os.cpus().times 各逻辑核相邻有效快照累计差 100*(总差-空闲差)/总差；不以 ps 相加替代。",
    },
    pressure: {
      kernelLevel,
      kernelLabel: rawSample.pressure.kernelLabel,
      systemLevel: severity,
      systemLevelLabel: severityMeta.label,
      freePercent,
      source: kernelLevel !== null ? "kern.memorystatus_vm_pressure_level" : "unavailable",
      note:
        kernelLevel !== null
          ? "系统压力等级仅依据已验证的 macOS 内核等级（Level 1 正常 / Level 2 偏高 / Level 4 严重）。"
          : "macOS 内核压力等级不可用，如实显示“未知”。",
    },
    compression: {
      ...rawSample.compression,
      deltaBytes: compressedDeltaBytes,
      rateBytesPerMin: compressedRateBytesPerMin,
      pageoutsDelta,
      swapoutsDelta,
      note: "压缩内存仅计 Pages occupied by compressor 实际占用的物理页（已含于物理已用中，不重复相加）。",
    },
    swap: {
      ...rawSample.swap,
      usedPercent: swapUsedPercent,
      deltaBytes: swapDeltaBytes,
      rateBytesPerMin: swapRateBytesPerMin,
      note: "交换空间位于磁盘，独立于物理内存展示。",
    },
    processRss: {
      totalEstimatedRssBytes: attribution.totalEstimatedRssBytes,
      totalDeltaRssBytes: attribution.totalDeltaRssBytes,
      processCount: attribution.processCount,
      missingRssProcessCount: attribution.missingRssProcessCount,
      categories: attribution.categories,
      unknownSubgroups: attribution.unknownSubgroups || [],
      displayGroups: attribution.displayGroups || [],
      ucommTruncationStats: attribution.ucommTruncationStats || null,
      unknownBreakdown: attribution.unknownBreakdown || [],
      unknownBreakdownOmittedCount: attribution.unknownBreakdownOmittedCount || 0,
      unknownBreakdownOmittedRssBytes: attribution.unknownBreakdownOmittedRssBytes || 0,
      topByRss: attribution.topByRss || [],
      topGrowers: attribution.topGrowers || [],
      tree: attribution.tree,
      omittedRootCount: attribution.omittedRootCount,
      pidReuseEvents: attribution.pidReuseEvents,
      note: "RSS 为各进程驻留集估算（含共享页重叠），分母严格为已统计进程总 RSS；未知进程细分为独立 Node/Py、Electron/终端与其他未知，绝不硬猜归属。",
    },
    processCpu: {
      methodology: "ps_per_core_normalized_estimate",
      independentOfWholeMachineCpu: true,
      psMissing: Boolean(rawSample.meta?.psFailed || (rawSample.processes?.length ?? 0) === 0),
      logicalCpuCount: attribution.logicalCpuCount ?? rawSample.cpu?.logicalCpuCount ?? null,
      totalNormalizedCpuPercent: attribution.totalNormalizedCpuPercent,
      estimatedProcessCpuSumPercent: attribution.totalNormalizedCpuPercent,
      rawTotalCpuPercent: attribution.rawTotalCpuPercent,
      clamped: false,
      displayGroups: attribution.cpuDisplayGroups || [],
      topByCpu: attribution.topByCpu || [],
      note: "进程排行按 ps %CPU / 逻辑核数独立归一估算，与整机 os.cpus() 采样窗口口径可能不同，不硬凑相等、不重复计入子进程。",
    },
    recommendations,
    nextAction: recommendations[0]?.action || "保持后台低开销监测。",
    meta: rawSample.meta,
  };
}

/**
 * Merges a lightweight closed-panel fast kernel probe (`sampleFastKernel()`) onto the last
 * evaluated full snapshot without stamping stale physical or CPU metrics.
 */
export function applyFastKernelProbe(prevEvaluated, fastProbe, config) {
  const kernelLevel = fastProbe.supported ? fastProbe.pressure.kernelLevel : null;
  const severity = fastProbe.supported ? mapKernelLevelToSeverity(kernelLevel) : SEVERITY.UNKNOWN;
  const severityMeta = SEVERITY_META[severity] || SEVERITY_META.unknown;

  const { sleepJump, elapsedMs, reason: sleepJumpReason } = detectSleepJump(
    prevEvaluated?.timestamp ?? null,
    fastProbe.timestamp,
    config.fastProbeIntervalMs || config.intervalMs,
  );

  const swapUsedBytes = fastProbe.swap?.usedBytes ?? null;
  const swapTotalBytes = fastProbe.swap?.totalBytes ?? null;
  const swapUsedPercent =
    swapUsedBytes !== null && swapTotalBytes !== null
      ? swapTotalBytes > 0
        ? Number(((swapUsedBytes / swapTotalBytes) * 100).toFixed(1))
        : swapUsedBytes === 0
          ? 0
          : null
      : null;
  const swapDeltaBytes = safeDelta(swapUsedBytes, prevEvaluated?.swap?.usedBytes, sleepJump);
  const swapRateBytesPerMin = safeRatePerMin(swapDeltaBytes, elapsedMs, sleepJump);

  const triggerReasons = [];
  if (!fastProbe.supported) {
    triggerReasons.push(fastProbe.unsupportedReason || "非 macOS 环境，内核压力标为未知");
  } else if (severity === SEVERITY.UNKNOWN) {
    triggerReasons.push("低开销内核探测未获取到有效等级，状态如实标为“未知”");
  } else if (severity === SEVERITY.DANGER) {
    triggerReasons.push("低开销内核探测发现 Critical (Level 4 / 严重)");
  } else if (severity === SEVERITY.WARNING) {
    triggerReasons.push("低开销内核探测发现 Warn (Level 2 / 偏高)");
  } else {
    triggerReasons.push("低开销内核探测确认 Normal (Level 1 / 正常)");
  }

  if (!prevEvaluated) {
    return {
      timestamp: fastProbe.timestamp,
      hostName: fastProbe.hostName ?? null,
      physicalDataTimestamp: null,
      cpuDataTimestamp: null,
      processDataTimestamp: null,
      probeMode: "fast_kernel",
      durationMs: fastProbe.durationMs,
      supported: fastProbe.supported,
      unsupportedReason: fastProbe.unsupportedReason,
      sleepJump,
      sleepJumpReason,
      elapsedMs,
      severity,
      severityLabel: severityMeta.label,
      severityIcon: severityMeta.icon,
      tone: severityMeta.tone,
      triggerReasons,
      auxiliaryNotes: [],
      primaryCategory: "unknown",
      referenceChecks: {
        externalGuardPressureIndex90: {
          label: "外部 guard 压力指数 90%（外部口径）",
          availableInLocalKernel: false,
          thresholdPct: REFERENCE_THRESHOLDS_SPEC.externalGuardPressureIndexPct,
          note: REFERENCE_THRESHOLDS_SPEC.externalGuardPressureNote,
        },
        compressed6GB: { label: "压缩内存 6 GiB 参考线", currentGiB: null, thresholdGiB: 6, thresholdGB: 6, exceeded: null },
        swapUsage80: {
          label: "交换使用率 80% 参考线",
          currentPct: swapUsedPercent,
          thresholdPct: 80,
          exceeded: swapUsedPercent !== null ? swapUsedPercent >= 80 : null,
        },
        jetsamPanic48h: {
          label: REFERENCE_THRESHOLDS_SPEC.jetsamPanic48h.label,
          available: false,
          value: null,
          statusText: "无同口径指标（不读系统崩溃日志，不冒充）",
          detail: REFERENCE_THRESHOLDS_SPEC.jetsamPanic48h.detail,
        },
        triageCooldown60mNote: REFERENCE_THRESHOLDS_SPEC.triageCooldownNote,
      },
      physical: {
        totalBytes: null,
        wiredBytes: null,
        activeBytes: null,
        inactiveBytes: null,
        speculativeBytes: null,
        purgeableBytes: null,
        anonymousBytes: null,
        fileBackedBytes: null,
        appMemoryBytes: null,
        freeBytes: null,
        physicalUsedEstimateBytes: null,
        usedPercent: null,
        exactUsedPercent: null,
        usedFormula: null,
        pageSizeBytes: null,
        definition: "等待首次完整采样补充物理内存构成",
        note: "低开销闭栏探测仅采样内核压力等级与交换空间。",
      },
      cpu: {
        source: CPU_SAMPLE_SOURCE,
        logicalCpuCount: fastProbe.cpu?.logicalCpuCount ?? null,
        valid: false,
        status: "missing",
        reasonCode: "first_frame",
        reasonLabel: "等待完整采样",
        gapBreak: true,
        rawTotalCpuPercent: null,
        normalizedPercent: null,
        exactNormalizedPercent: null,
        totalDeltaTicks: null,
        idleDeltaTicks: null,
        activeDeltaTicks: null,
        clamped: false,
        deltaPercent: null,
        severity: SEVERITY.UNKNOWN,
        severityLabel: "缺数",
        definition: "等待首次完整采样并获取相邻有效 os.cpus().times 快照。",
      },
      pressure: {
        kernelLevel,
        kernelLabel: fastProbe.pressure.kernelLabel,
        systemLevel: severity,
        systemLevelLabel: severityMeta.label,
        freePercent: null,
        source: kernelLevel !== null ? "kern.memorystatus_vm_pressure_level" : "unavailable",
        note: "系统压力等级仅依据已验证的 macOS 内核等级。",
      },
      compression: {
        compressedBytes: null,
        uncompressedStoredBytes: null,
        compressorOccupiedPages: null,
        pagesCompressed: null,
        pageouts: null,
        swapins: null,
        swapouts: null,
        deltaBytes: null,
        rateBytesPerMin: null,
        pageoutsDelta: null,
        swapoutsDelta: null,
        note: "等待完整采样补充压缩内存明细。",
      },
      swap: {
        ...fastProbe.swap,
        usedPercent: swapUsedPercent,
        deltaBytes: swapDeltaBytes,
        rateBytesPerMin: swapRateBytesPerMin,
        note: "交换空间位于磁盘，独立于物理内存展示。",
      },
      processRss: {
        totalEstimatedRssBytes: null,
        totalDeltaRssBytes: null,
        processCount: 0,
        missingRssProcessCount: 0,
        categories: [],
        unknownSubgroups: [],
        displayGroups: [],
        ucommTruncationStats: null,
        unknownBreakdown: [],
        unknownBreakdownOmittedCount: 0,
        unknownBreakdownOmittedRssBytes: 0,
        topByRss: [],
        topGrowers: [],
        tree: [],
        omittedRootCount: 0,
        pidReuseEvents: [],
        note: "RSS 是进程估算，等待完整采样补充进程树。",
      },
      processCpu: {
        methodology: "ps_per_core_normalized_estimate",
        independentOfWholeMachineCpu: true,
        psMissing: true,
        logicalCpuCount: fastProbe.cpu?.logicalCpuCount ?? null,
        totalNormalizedCpuPercent: null,
        estimatedProcessCpuSumPercent: null,
        rawTotalCpuPercent: null,
        clamped: false,
        displayGroups: [],
        topByCpu: [],
        note: "进程排行按 ps %CPU / 逻辑核数独立归一估算，与整机 os.cpus() 采样窗口口径可能不同，不硬凑相等、不重复计入子进程。",
      },
      recommendations: [
        {
          level: severity === SEVERITY.DANGER ? "danger" : severity === SEVERITY.WARNING ? "warning" : "info",
          title: `内核压力等级：${severityMeta.label}`,
          action:
            severity === SEVERITY.DANGER || severity === SEVERITY.WARNING
              ? "点击底栏直达面板查看占用与增长靠前进程，按需手动释放（不自动杀进程）。"
              : "底栏低开销监测运行中，打开面板可查看完整分布。",
        },
      ],
      nextAction:
        severity === SEVERITY.DANGER || severity === SEVERITY.WARNING
          ? "点击底栏直达面板查看占用与增长靠前进程，按需手动释放（不自动杀进程）。"
          : "底栏低开销监测运行中，打开面板可查看完整分布。",
      meta: fastProbe.meta,
    };
  }

  return {
    ...prevEvaluated,
    timestamp: fastProbe.timestamp,
    hostName: fastProbe.hostName || prevEvaluated.hostName || null,
    probeMode: "fast_kernel",
    durationMs: fastProbe.durationMs,
    supported: fastProbe.supported,
    unsupportedReason: fastProbe.unsupportedReason,
    sleepJump,
    sleepJumpReason,
    elapsedMs,
    severity,
    severityLabel: severityMeta.label,
    severityIcon: severityMeta.icon,
    tone: severityMeta.tone,
    triggerReasons,
    pressure: {
      ...prevEvaluated.pressure,
      kernelLevel,
      kernelLabel: fastProbe.pressure.kernelLabel,
      systemLevel: severity,
      systemLevelLabel: severityMeta.label,
      source: kernelLevel !== null ? "kern.memorystatus_vm_pressure_level" : "unavailable",
    },
    swap: {
      ...prevEvaluated.swap,
      ...fastProbe.swap,
      usedPercent: swapUsedPercent,
      deltaBytes: swapDeltaBytes,
      rateBytesPerMin: swapRateBytesPerMin,
    },
    meta: {
      ...prevEvaluated.meta,
      ...fastProbe.meta,
    },
  };
}

function buildRecommendations({
  severity,
  rawSample,
  freePercent,
  swapUsedGiB,
  swapRateMiBPerMin,
  compressedGiB,
  attribution,
  sleepJump,
}) {
  const tips = [];

  if (!rawSample.supported) {
    tips.push({
      level: "info",
      title: "当前环境不支持 Mac 只读采样",
      action: "请在 macOS 本机 Orca 1.4.320+ 中加载本插件，或使用离线预览查看合成场景。",
    });
    return tips;
  }

  if (severity === SEVERITY.UNKNOWN) {
    tips.push({
      level: "info",
      title: "内核压力等级暂不可用（未知）",
      action: "已如实标为未知，不以物理占用冒充；可点击刷新重试或检查 sysctl 读取权限。",
    });
  }

  const topGrower = attribution.topGrowers?.[0];
  const topRss = attribution.topByRss?.[0];
  const driver =
    topGrower && topGrower.deltaRssBytes >= 64 * MIB
      ? { node: topGrower, byGrowth: true }
      : topRss
        ? { node: topRss, byGrowth: false }
        : null;

  if (driver && (severity === SEVERITY.DANGER || severity === SEVERITY.WARNING || driver.byGrowth)) {
    const n = driver.node;
    const cat = n.category;
    const catMeta = CATEGORIES[cat];
    const metricTag = driver.byGrowth
      ? `增速 ${formatSignedDeltaBytes(n.deltaRssBytes)}`
      : `估算 RSS ${formatBytes(n.subtreeRssBytes)}`;
    if (cat === "browser") {
      tips.push({
        level: severity === SEVERITY.DANGER ? "danger" : "warning",
        title: `浏览器占用靠前（${n.name} · ${metricTag}）`,
        action: `先关闭 ${n.name} 闲置页签或高负载页面以释放内存（本插件不自动杀进程）。`,
      });
    } else if (cat === "wechat_devtools") {
      tips.push({
        level: severity === SEVERITY.DANGER ? "danger" : "warning",
        title: `微信开发者工具占用靠前（${n.name} · ${metricTag}）`,
        action: `检查 ${n.name} 编译预览与模拟器窗口，按需手动关闭多余项目（不自动杀进程）。`,
      });
    } else if (cat === "orca_runtime") {
      tips.push({
        level: severity === SEVERITY.DANGER ? "danger" : "warning",
        title: `orca-runtime 占用靠前（${n.name} · ${metricTag}）`,
        action: `核查 ${n.name} 扩展工作进程，必要时手动重载插件宿主（不自动杀进程）。`,
      });
    } else if (cat === "build_sim") {
      tips.push({
        level: severity === SEVERITY.DANGER ? "danger" : "warning",
        title: `构建/模拟器占用靠前（${n.name} · ${metricTag}）`,
        action: `检查 ${n.name} 并行编译、闲置模拟器或容器上限并按需手动降配（不自动杀进程）。`,
      });
    } else if (catMeta?.isHarness) {
      tips.push({
        level: severity === SEVERITY.DANGER ? "danger" : "warning",
        title: `${catMeta.shortLabel} 子树占用上升（${n.name} · ${metricTag}）`,
        action: `展开占用分布核对 ${n.name} 子执行器，必要时手动收敛并发 Worker（不自动杀进程）。`,
      });
    } else if (cat === "ade") {
      tips.push({
        level: severity === SEVERITY.DANGER ? "danger" : "warning",
        title: `Orca / ADE 占用靠前（${n.name} · ${metricTag}）`,
        action: `核查 ${n.name} 大仓库索引或语言服务缓存，必要时手动重载窗口释放内存。`,
      });
    } else if (cat === "unknown") {
      tips.push({
        level: severity === SEVERITY.DANGER ? "danger" : "warning",
        title: `独立运行时或未知进程靠前（${n.name} · ${metricTag}）`,
        action: `该进程无明确 Agent 父级，可在活动监视器核对 ${n.name} (PID ${n.pid}) 后决定是否手动退出。`,
      });
    }
  }

  if (sleepJump) {
    tips.push({
      level: "info",
      title: "已跳过休眠/挂起后的突跳区间",
      action: "等待下一次连续采样恢复增长率计算，无需手动干预。",
    });
  }

  if (
    (swapUsedGiB !== null && swapUsedGiB >= 4) ||
    (swapRateMiBPerMin !== null && swapRateMiBPerMin >= 256)
  ) {
    tips.push({
      level: severity === SEVERITY.DANGER ? "danger" : "warning",
      title: "交换空间持续偏高",
      action: "频繁换页会拖慢响应并增加 SSD 写入，建议优先手动释放占用靠前的非系统任务。",
    });
  }

  if (compressedGiB !== null && compressedGiB >= 6) {
    tips.push({
      level: "info",
      title: `压缩内存较高（${compressedGiB.toFixed(2)} GiB）`,
      action: "压缩内存达到 6 GiB 参考线，若内核等级升至偏高/严重建议分批关闭后台重负载应用。",
    });
  }

  if (rawSample.meta?.partialFailure) {
    tips.push({
      level: "info",
      title: "本次采样存在部分命令超时或缺失",
      action: "缺失项已如实标为“未知”且不计为 0；若频繁发生可适当调大采样间隔。",
    });
  }

  if (tips.length === 0) {
    tips.push({
      level: "normal",
      title: "内核压力正常，保持后台监听",
      action:
        freePercent !== null
          ? `内核等级 Normal (Level 1)，系统可用 ${freePercent}%，无需干预；关闭侧栏后底栏仍每 10 秒低开销刷新。`
          : "内核等级 Normal (Level 1)，系统平稳；关闭侧栏后底栏仍持续低开销刷新。",
    });
  }

  return tips.slice(0, 4);
}

/**
 * Builds a lightweight historical RSS + CPU attribution snapshot for synchronized time-scrubbing.
 * Strictly omitted (null) for `fast_kernel` probes so historical scrubbing NEVER fakes live values.
 */
export function buildCompactRssSnapshot(evaluated) {
  if (!evaluated || evaluated.probeMode === "fast_kernel") return null;
  const pr = evaluated.processRss;
  const pc = evaluated.processCpu;
  if (!pr || pr.totalEstimatedRssBytes === null || !Array.isArray(pr.categories)) return null;
  return {
    totalEstimatedRssBytes: pr.totalEstimatedRssBytes,
    categories: pr.categories
      .filter((c) => c && c.rssBytes !== null && c.rssBytes > 0)
      .map((c) => ({
        id: c.id,
        shortLabel: c.shortLabel || c.label,
        rssBytes: c.rssBytes,
        rssPercent: c.rssPercent ?? null,
        deltaRssBytes: c.deltaRssBytes ?? null,
        processCount: c.processCount || 0,
        instances: Array.isArray(c.instances) ? c.instances.slice(0, 5) : [],
      })),
    displayGroups: (pr.displayGroups || []).map((g) => ({
      id: g.id,
      label: g.label,
      isHarness: Boolean(g.isHarness),
      isUnknownSubgroup: Boolean(g.isUnknownSubgroup),
      rssBytes: g.rssBytes,
      rssPercent: g.rssPercent,
      deltaRssBytes: g.deltaRssBytes ?? null,
      processCount: g.processCount || 0,
      instances: (g.instances || []).slice(0, 5),
    })),
    cpu: pc
      ? {
          logicalCpuCount: pc.logicalCpuCount ?? null,
          totalNormalizedCpuPercent: pc.totalNormalizedCpuPercent ?? null,
          displayGroups: (pc.displayGroups || []).map((g) => ({
            id: g.id,
            label: g.label,
            isHarness: Boolean(g.isHarness),
            isUnknownSubgroup: Boolean(g.isUnknownSubgroup),
            cpuNormPct: g.cpuNormPct,
            cpuSharePct: g.cpuSharePct,
            deltaCpuNormPct: g.deltaCpuNormPct ?? null,
            processCount: g.processCount || 0,
            instances: (g.instances || []).slice(0, 5),
          })),
        }
      : null,
    unknownBreakdown: Array.isArray(pr.unknownBreakdown) ? pr.unknownBreakdown.slice(0, 8) : [],
  };
}

/**
 * Compact history point for recent 5m / 30m windows, trend summary & bounded persistence.
 * For `fast_kernel` probes, physicalUsedBytes, cpuNormalizedPercent, compressedBytes & rssSnapshot stay null.
 */
export function toHistoryPoint(evaluated, options = {}) {
  const isFast = evaluated.probeMode === "fast_kernel";
  const hasValidOsCpu =
    !isFast &&
    Boolean(evaluated.cpu?.valid) &&
    evaluated.cpu?.source === CPU_SAMPLE_SOURCE &&
    typeof evaluated.cpu?.normalizedPercent === "number" &&
    Number.isFinite(evaluated.cpu.normalizedPercent);
  return {
    timestamp: evaluated.timestamp,
    probeMode: evaluated.probeMode || "full",
    severity: evaluated.severity,
    kernelLevel: evaluated.pressure.kernelLevel,
    freePercent: isFast ? null : evaluated.pressure.freePercent,
    physicalUsedBytes: isFast ? null : (evaluated.physical?.physicalUsedEstimateBytes ?? null),
    physicalTotalBytes: evaluated.physical?.totalBytes ?? null,
    cpuSource: hasValidOsCpu ? CPU_SAMPLE_SOURCE : null,
    cpuNormalizedPercent: hasValidOsCpu ? evaluated.cpu.normalizedPercent : null,
    cpuGapBreak: Boolean(
      evaluated.sleepJump ||
      evaluated.cpu?.gapBreak ||
      options.forceCpuGapBreak ||
      (!isFast && !hasValidOsCpu),
    ),
    compressedBytes: isFast ? null : evaluated.compression.compressedBytes,
    swapUsedBytes: evaluated.swap.usedBytes,
    totalEstimatedRssBytes: isFast ? null : evaluated.processRss.totalEstimatedRssBytes,
    sleepJump: Boolean(evaluated.sleepJump),
    partialFailure: Boolean(evaluated.meta?.partialFailure),
    hasRssSnapshot: !isFast && Boolean(options.includeRssSnapshot && evaluated.processRss?.totalEstimatedRssBytes !== null),
  };
}

export function summarizeTrend(history) {
  if (!Array.isArray(history) || history.length < 2) {
    return {
      direction: "unknown",
      label: "样本不足",
      kernelLevelDelta: null,
      freePercentDelta: null,
      swapDeltaBytes: null,
      compressedDeltaBytes: null,
      validSpanCount: Array.isArray(history) ? history.length : 0,
    };
  }

  const recentSegment = [];
  for (let i = history.length - 1; i >= 0 && recentSegment.length < 12; i -= 1) {
    const point = history[i];
    recentSegment.unshift(point);
    if (point.sleepJump) break;
  }

  const validKernel = recentSegment.filter((p) => p.kernelLevel !== null && p.kernelLevel !== undefined);
  const validFree = recentSegment.filter((p) => p.freePercent !== null && p.freePercent !== undefined);
  const validSwap = recentSegment.filter((p) => p.swapUsedBytes !== null && p.swapUsedBytes !== undefined);
  const validCompressed = recentSegment.filter(
    (p) => p.compressedBytes !== null && p.compressedBytes !== undefined,
  );

  const kernelLevelDelta =
    validKernel.length >= 2
      ? validKernel[validKernel.length - 1].kernelLevel - validKernel[0].kernelLevel
      : null;

  const freePercentDelta =
    validFree.length >= 2
      ? Number(
          (validFree[validFree.length - 1].freePercent - validFree[0].freePercent).toFixed(1),
        )
      : null;

  const swapDeltaBytes =
    validSwap.length >= 2
      ? validSwap[validSwap.length - 1].swapUsedBytes - validSwap[0].swapUsedBytes
      : null;

  const compressedDeltaBytes =
    validCompressed.length >= 2
      ? validCompressed[validCompressed.length - 1].compressedBytes -
        validCompressed[0].compressedBytes
      : null;

  let direction = "steady";
  let label = "平稳";
  if (kernelLevelDelta === null && freePercentDelta === null && swapDeltaBytes === null) {
    direction = "unknown";
    label = "未知";
  } else if (
    (kernelLevelDelta !== null && kernelLevelDelta > 0) ||
    (freePercentDelta !== null && freePercentDelta <= -5) ||
    (swapDeltaBytes !== null && swapDeltaBytes >= 256 * MIB)
  ) {
    direction = "rising";
    label = "偏高上升";
  } else if (
    (kernelLevelDelta !== null && kernelLevelDelta < 0) ||
    (freePercentDelta !== null && freePercentDelta >= 5) ||
    (swapDeltaBytes !== null && swapDeltaBytes <= -256 * MIB)
  ) {
    direction = "falling";
    label = "回落";
  }

  return {
    direction,
    label,
    kernelLevelDelta,
    freePercentDelta,
    swapDeltaBytes,
    compressedDeltaBytes,
    validSpanCount: recentSegment.length,
  };
}
