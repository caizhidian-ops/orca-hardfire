/**
 * Local-day 00:00–24:00 intraday bucketing + exact same-source 5-minute Memory & CPU windows
 * for orca-hardfire (mac-mem-watch 0.1.2-rc.2+hardfire).
 *
 * Key Guarantees:
 * - `fast_kernel` probes NEVER stamp stale physical, compressed, or CPU values into buckets.
 * - Persisted legacy CPU values (without `cpuSource === "os_cpus_times_delta"`) are strictly isolated
 *   and stripped on rehydration so old `ps`-summed CPU numbers never contaminate `os.cpus().times` trends.
 * - Missing/invalid CPU ticks (`first_frame`, `counter_regression`, `zero_delta`, `core_count_changed`,
 *   `long_gap`, `paused`, `unreadable`) strictly break CPU trend segments (never bridged).
 */

import { CPU_SAMPLE_SOURCE, GIB, LIMITS } from "./constants.mjs";

export const BUCKET_MINUTES = 5;
export const BUCKETS_PER_DAY = (24 * 60) / BUCKET_MINUTES; // 288

export function getLocalDayInfo(timestampMs, tzOffsetMinutes = null) {
  if (typeof tzOffsetMinutes === "number" && Number.isFinite(tzOffsetMinutes)) {
    const shifted = new Date(timestampMs + tzOffsetMinutes * 60_000);
    const y = shifted.getUTCFullYear();
    const m = String(shifted.getUTCMonth() + 1).padStart(2, "0");
    const d = String(shifted.getUTCDate()).padStart(2, "0");
    const hour = shifted.getUTCHours();
    const minute = shifted.getUTCMinutes();
    const sec = shifted.getUTCSeconds();
    const minuteOfDay = hour * 60 + minute;
    return {
      dayKey: `${y}-${m}-${d}`,
      minuteOfDay,
      bucketIndex: Math.min(BUCKETS_PER_DAY - 1, Math.max(0, Math.floor(minuteOfDay / BUCKET_MINUTES))),
      hhmm: `${String(hour).padStart(2, "0")}:${String(minute).padStart(2, "0")}`,
      hhmmss: `${String(hour).padStart(2, "0")}:${String(minute).padStart(2, "0")}:${String(sec).padStart(2, "0")}`,
    };
  }

  const dt = new Date(timestampMs);
  const y = dt.getFullYear();
  const m = String(dt.getMonth() + 1).padStart(2, "0");
  const d = dt.getDate();
  const hour = dt.getHours();
  const minute = dt.getMinutes();
  const sec = dt.getSeconds();
  const minuteOfDay = hour * 60 + minute;
  return {
    dayKey: `${y}-${m}-${String(d).padStart(2, "0")}`,
    minuteOfDay,
    bucketIndex: Math.min(BUCKETS_PER_DAY - 1, Math.max(0, Math.floor(minuteOfDay / BUCKET_MINUTES))),
    hhmm: `${String(hour).padStart(2, "0")}:${String(minute).padStart(2, "0")}`,
    hhmmss: `${String(hour).padStart(2, "0")}:${String(minute).padStart(2, "0")}:${String(sec).padStart(2, "0")}`,
  };
}

export function formatBucketTime(bucketIndex) {
  const clamped = Math.min(BUCKETS_PER_DAY, Math.max(0, Math.floor(bucketIndex)));
  const totalMin = clamped * BUCKET_MINUTES;
  const hh = String(Math.floor(totalMin / 60)).padStart(2, "0");
  const mm = String(totalMin % 60).padStart(2, "0");
  return `${hh}:${mm}`;
}

export function createEmptyIntradayState(dayKey = null) {
  return {
    dayKey,
    bucketMinutes: BUCKET_MINUTES,
    bucketsPerDay: BUCKETS_PER_DAY,
    buckets: {},
    transitions: [],
    lastRecordedTs: null,
    lastBucketIndex: null,
  };
}

export function sanitizeIntradayState(raw, currentDayKey) {
  if (!raw || typeof raw !== "object" || raw.dayKey !== currentDayKey) {
    return createEmptyIntradayState(currentDayKey);
  }
  const cleanBuckets = {};
  const src = raw.buckets && typeof raw.buckets === "object" ? raw.buckets : {};
  for (const [key, val] of Object.entries(src)) {
    const idx = Number(key);
    if (!Number.isInteger(idx) || idx < 0 || idx >= BUCKETS_PER_DAY) continue;
    if (!val || typeof val !== "object") continue;
    const p = typeof val.p === "number" && Number.isFinite(val.p) ? val.p : null;
    const t = typeof val.t === "number" && Number.isFinite(val.t) ? val.t : null;
    const fallbackPct = p !== null && t !== null && t > 0 ? Math.min(100, Math.max(0, (p / t) * 100)) : null;
    const pct = typeof val.pct === "number" && Number.isFinite(val.pct) ? val.pct : fallbackPct;
    const pctCnt = Number.isInteger(val.pctCnt) && val.pctCnt > 0 ? val.pctCnt : pct !== null ? 1 : 0;
    const pctSum =
      typeof val.pctSum === "number" && Number.isFinite(val.pctSum)
        ? val.pctSum
        : pct !== null
          ? pct * pctCnt
          : 0;
    const pctPeak =
      typeof val.pctPeak === "number" && Number.isFinite(val.pctPeak)
        ? val.pctPeak
        : pct;
    // STRICT LEGACY CPU ISOLATION: strip persisted CPU unless explicitly tagged `os_cpus_times_delta`
    const hasValidOsCpu =
      val.cpuSource === CPU_SAMPLE_SOURCE &&
      typeof val.cpu === "number" &&
      Number.isFinite(val.cpu);
    const cpu = hasValidOsCpu ? val.cpu : null;
    const cpuSource = hasValidOsCpu ? CPU_SAMPLE_SOURCE : null;
    const cpuGap = hasValidOsCpu ? Boolean(val.cpuGap) : true;
    cleanBuckets[idx] = {
      b: idx,
      ts: typeof val.ts === "number" ? val.ts : null,
      k: val.k === 1 || val.k === 2 || val.k === 4 ? val.k : null,
      p,
      t,
      pct,
      pctSum,
      pctCnt,
      pctPeak,
      cpu,
      cpuSource,
      cpuGap,
      c: typeof val.c === "number" && Number.isFinite(val.c) ? val.c : null,
      s: typeof val.s === "number" && Number.isFinite(val.s) ? val.s : null,
      g: Boolean(val.g),
    };
  }
  return {
    dayKey: currentDayKey,
    bucketMinutes: BUCKET_MINUTES,
    bucketsPerDay: BUCKETS_PER_DAY,
    buckets: cleanBuckets,
    transitions: Array.isArray(raw.transitions) ? raw.transitions.slice(-48) : [],
    lastRecordedTs: typeof raw.lastRecordedTs === "number" ? raw.lastRecordedTs : null,
    lastBucketIndex: Number.isInteger(raw.lastBucketIndex) ? raw.lastBucketIndex : null,
  };
}

const round2 = (bytes) =>
  bytes !== null && bytes !== undefined && Number.isFinite(bytes)
    ? Number((bytes / GIB).toFixed(2))
    : null;

export function recordIntradaySample(prevState, evaluated, options = {}) {
  const tzOffsetMinutes = options.tzOffsetMinutes ?? null;
  const ts = evaluated?.timestamp;
  if (typeof ts !== "number" || !Number.isFinite(ts)) {
    return prevState || createEmptyIntradayState(null);
  }

  const info = getLocalDayInfo(ts, tzOffsetMinutes);
  let state =
    prevState && prevState.dayKey === info.dayKey
      ? prevState
      : createEmptyIntradayState(info.dayKey);

  const idx = info.bucketIndex;
  const prevIdx = state.lastBucketIndex;
  const prevTs = state.lastRecordedTs;

  const isGapBreak =
    Boolean(evaluated.sleepJump) ||
    Boolean(options.afterRestartGap) ||
    (prevIdx !== null && idx > prevIdx + 1) ||
    (prevTs !== null && ts - prevTs > BUCKET_MINUTES * 60_000 * 1.8);

  const kNew =
    evaluated.pressure?.kernelLevel === 1 ||
    evaluated.pressure?.kernelLevel === 2 ||
    evaluated.pressure?.kernelLevel === 4
      ? evaluated.pressure.kernelLevel
      : null;

  const existing = state.buckets[idx] || null;
  const prevBucket =
    prevIdx !== null && prevIdx !== idx ? state.buckets[prevIdx] || null : existing;
  const prevKernel = prevBucket ? prevBucket.k : null;

  let mergedKernel = kNew;
  if (existing && existing.k !== null) {
    mergedKernel = kNew === null ? existing.k : Math.max(existing.k, kNew);
  }

  const isFastProbe = evaluated.probeMode === "fast_kernel";
  const rawPhysBytes = isFastProbe ? null : evaluated.physical?.physicalUsedEstimateBytes;
  const rawTotalBytes = isFastProbe ? null : evaluated.physical?.totalBytes;
  const physGiB = round2(rawPhysBytes);
  const totalGiB = round2(rawTotalBytes);
  const compGiB = isFastProbe ? null : round2(evaluated.compression?.compressedBytes);
  const swapGiB = round2(evaluated.swap?.usedBytes);
  const cpuNorm =
    !isFastProbe &&
    Boolean(evaluated.cpu?.valid) &&
    evaluated.cpu?.source === CPU_SAMPLE_SOURCE &&
    typeof evaluated.cpu?.normalizedPercent === "number" &&
    Number.isFinite(evaluated.cpu.normalizedPercent)
      ? Number(Math.min(100, Math.max(0, evaluated.cpu.normalizedPercent)).toFixed(2))
      : null;

  const exactPct =
    typeof rawPhysBytes === "number" &&
    Number.isFinite(rawPhysBytes) &&
    typeof rawTotalBytes === "number" &&
    Number.isFinite(rawTotalBytes) &&
    rawTotalBytes > 0
      ? Math.min(100, Math.max(0, (rawPhysBytes / rawTotalBytes) * 100))
      : null;

  const prevSum = existing?.pctSum ?? 0;
  const prevCnt = existing?.pctCnt ?? 0;
  const prevPeak =
    existing?.pctPeak !== null && existing?.pctPeak !== undefined ? existing.pctPeak : null;

  const nextCnt = exactPct !== null ? prevCnt + 1 : prevCnt;
  const nextSum = exactPct !== null ? prevSum + exactPct : prevSum;
  const nextPeak =
    exactPct !== null
      ? prevPeak !== null
        ? Math.max(prevPeak, exactPct)
        : exactPct
      : prevPeak;

  const existingValidCpu =
    existing?.cpuSource === CPU_SAMPLE_SOURCE && typeof existing?.cpu === "number"
      ? existing.cpu
      : null;
  const entry = {
    b: idx,
    ts,
    k: mergedKernel,
    p: physGiB !== null ? physGiB : existing?.p ?? null,
    t: totalGiB !== null ? totalGiB : existing?.t ?? null,
    pct: exactPct !== null ? Number(exactPct.toFixed(4)) : existing?.pct ?? null,
    pctSum: Number(nextSum.toFixed(4)),
    pctCnt: nextCnt,
    pctPeak: nextPeak !== null ? Number(nextPeak.toFixed(4)) : null,
    cpu: cpuNorm !== null ? cpuNorm : existingValidCpu,
    cpuSource: cpuNorm !== null || existingValidCpu !== null ? CPU_SAMPLE_SOURCE : null,
    cpuGap: existing ? Boolean(existing.cpuGap || evaluated.cpu?.gapBreak) : Boolean(isGapBreak || evaluated.cpu?.gapBreak),
    c: compGiB !== null ? compGiB : existing?.c ?? null,
    s: swapGiB !== null ? swapGiB : existing?.s ?? null,
    g: existing ? existing.g : isGapBreak,
  };

  const nextBuckets = { ...state.buckets, [idx]: entry };
  const nextTransitions = [...(state.transitions || [])];

  if (kNew !== null && prevKernel !== null && kNew !== prevKernel) {
    nextTransitions.push({
      b: idx,
      ts,
      time: info.hhmm,
      from: prevKernel,
      to: kNew,
    });
  }

  return {
    dayKey: info.dayKey,
    bucketMinutes: BUCKET_MINUTES,
    bucketsPerDay: BUCKETS_PER_DAY,
    buckets: nextBuckets,
    transitions: nextTransitions.slice(-48),
    lastRecordedTs: ts,
    lastBucketIndex: idx,
  };
}

export function formatMinuteHHMM(minuteOfDay) {
  const clamped = Math.min(24 * 60, Math.max(0, Math.round(minuteOfDay)));
  const hh = String(Math.floor(clamped / 60)).padStart(2, "0");
  const mm = String(clamped % 60).padStart(2, "0");
  return `${hh}:${mm}`;
}

export function formatTimestampHHMMSS(timestampMs, tzOffsetMinutes = null) {
  if (typeof timestampMs !== "number" || !Number.isFinite(timestampMs)) return "--:--:--";
  return getLocalDayInfo(timestampMs, tzOffsetMinutes).hhmmss;
}

function getExactMinuteOfDay(timestampMs, tzOffsetMinutes = null) {
  if (typeof tzOffsetMinutes === "number" && Number.isFinite(tzOffsetMinutes)) {
    const shifted = new Date(timestampMs + tzOffsetMinutes * 60_000);
    return (
      shifted.getUTCHours() * 60 +
      shifted.getUTCMinutes() +
      shifted.getUTCSeconds() / 60
    );
  }
  const dt = new Date(timestampMs);
  return dt.getHours() * 60 + dt.getMinutes() + dt.getSeconds() / 60;
}

function splitPointsIntoSegments(points, maxGapMinutes) {
  const segments = [];
  let current = [];
  let prev = null;
  for (const pt of points) {
    const broken =
      prev !== null &&
      (Boolean(pt.g) || pt.m < prev.m || pt.m - prev.m > maxGapMinutes);
    if (broken && current.length > 0) {
      segments.push(current);
      current = [];
    }
    current.push(pt);
    prev = pt;
  }
  if (current.length > 0) {
    segments.push(current);
  }
  return segments;
}

export function computeWindowStats(pts) {
  let weightedSum = 0;
  let totalWeight = 0;
  let peakPct = -Infinity;
  let minPct = Infinity;
  let peakM = null;
  let peakP = null;
  let firstPct = null;
  let curPct = null;

  for (const pt of pts || []) {
    const val =
      pt.pct !== null && pt.pct !== undefined && Number.isFinite(pt.pct)
        ? pt.pct
        : null;
    if (val === null) continue;

    const ptWeight = Number.isInteger(pt.pctCnt) && pt.pctCnt > 0 ? pt.pctCnt : 1;
    const ptSum =
      typeof pt.pctSum === "number" && Number.isFinite(pt.pctSum) && ptWeight > 1
        ? pt.pctSum
        : val * ptWeight;
    const ptPeak =
      typeof pt.pctPeak === "number" && Number.isFinite(pt.pctPeak)
        ? Math.max(val, pt.pctPeak)
        : val;

    weightedSum += ptSum;
    totalWeight += ptWeight;
    if (firstPct === null) firstPct = val;
    curPct = val;
    if (val < minPct) minPct = val;
    if (ptPeak > peakPct) {
      peakPct = ptPeak;
      peakM = pt.m;
      peakP = typeof pt.p === "number" && Number.isFinite(pt.p) ? pt.p : null;
    }
  }

  if (totalWeight === 0) {
    return {
      validPctCount: 0,
      firstUsedPct: null,
      currentUsedPct: null,
      netDeltaPct: null,
      minUsedPct: null,
      avgUsedPct: null,
      peakUsedPct: null,
      peakMinute: null,
      peakTime: null,
      peakUsedGiB: null,
    };
  }

  const rawAvg = weightedSum / totalWeight;
  const clampedAvg = Math.min(peakPct, rawAvg);
  const netDelta = firstPct !== null && curPct !== null ? curPct - firstPct : null;

  return {
    validPctCount: totalWeight,
    firstUsedPct: Number(firstPct.toFixed(2)),
    currentUsedPct: Number(curPct.toFixed(2)),
    netDeltaPct: netDelta !== null ? Number(netDelta.toFixed(2)) : null,
    minUsedPct: Number(minPct.toFixed(2)),
    avgUsedPct: Number(clampedAvg.toFixed(2)),
    peakUsedPct: Number(peakPct.toFixed(2)),
    peakMinute: peakM,
    peakTime: peakM !== null ? formatMinuteHHMM(peakM) : null,
    peakUsedGiB: peakP,
  };
}

export function buildIntradayChartModel(state, nowMs, options = {}) {
  const tzOffsetMinutes = options.tzOffsetMinutes ?? null;
  const nowInfo = getLocalDayInfo(nowMs, tzOffsetMinutes);
  const nowExactMinute = Math.min(1440, Math.max(0, getExactMinuteOfDay(nowMs, tzOffsetMinutes)));

  const effectiveState =
    state && state.dayKey === nowInfo.dayKey
      ? state
      : createEmptyIntradayState(nowInfo.dayKey);

  const observed = [];
  for (let i = 0; i < BUCKETS_PER_DAY; i += 1) {
    const slot = effectiveState.buckets[i];
    if (!slot) continue;
    if (i > nowInfo.bucketIndex) continue;
    observed.push(slot);
  }

  const segments = [];
  let currentRun = [];
  let prevIdx = null;
  for (const pt of observed) {
    const broken = prevIdx !== null && (pt.b > prevIdx + 1 || pt.g);
    if (broken && currentRun.length > 0) {
      segments.push(currentRun);
      currentRun = [];
    }
    currentRun.push(pt);
    prevIdx = pt.b;
  }
  if (currentRun.length > 0) {
    segments.push(currentRun);
  }

  const rawHistory = Array.isArray(options.recentHistory) ? options.recentHistory : [];
  const recentHistoryPts = [];
  for (const h of rawHistory) {
    if (!h || typeof h.timestamp !== "number" || !Number.isFinite(h.timestamp)) continue;
    if (h.timestamp > nowMs) continue;
    const hInfo = getLocalDayInfo(h.timestamp, tzOffsetMinutes);
    if (hInfo.dayKey !== nowInfo.dayKey) continue;
    const exactM = Math.min(nowExactMinute, Math.max(0, getExactMinuteOfDay(h.timestamp, tzOffsetMinutes)));
    const pRaw =
      typeof h.physicalUsedBytes === "number" && Number.isFinite(h.physicalUsedBytes)
        ? h.physicalUsedBytes
        : null;
    const tRaw =
      typeof h.physicalTotalBytes === "number" && Number.isFinite(h.physicalTotalBytes) && h.physicalTotalBytes > 0
        ? h.physicalTotalBytes
        : null;
    const pctExact =
      pRaw !== null && tRaw !== null
        ? Math.min(100, Math.max(0, (pRaw / tRaw) * 100))
        : null;
    const hasValidOsCpu =
      h.cpuSource === CPU_SAMPLE_SOURCE &&
      typeof h.cpuNormalizedPercent === "number" &&
      Number.isFinite(h.cpuNormalizedPercent);
    const cpuExact = hasValidOsCpu
      ? Math.min(100, Math.max(0, h.cpuNormalizedPercent))
      : null;
    recentHistoryPts.push({
      m: Number(exactM.toFixed(3)),
      ts: h.timestamp,
      probeMode: h.probeMode || "full",
      hhmm: hInfo.hhmm,
      hhmmss: hInfo.hhmmss,
      k: h.kernelLevel === 1 || h.kernelLevel === 2 || h.kernelLevel === 4 ? h.kernelLevel : null,
      p: round2(pRaw),
      t: round2(tRaw),
      pct: pctExact !== null ? Number(pctExact.toFixed(4)) : null,
      cpuSource: hasValidOsCpu ? CPU_SAMPLE_SOURCE : null,
      cpuPct: cpuExact !== null ? Number(cpuExact.toFixed(2)) : null,
      cpuGapBreak: Boolean(h.cpuGapBreak || h.sleepJump || (h.probeMode !== "fast_kernel" && !hasValidOsCpu)),
      f: typeof h.freePercent === "number" && Number.isFinite(h.freePercent) ? h.freePercent : null,
      c: round2(h.compressedBytes),
      s: round2(h.swapUsedBytes),
      g: Boolean(h.sleepJump),
      r: Boolean(h.hasRssSnapshot),
    });
  }
  recentHistoryPts.sort((a, b) => a.ts - b.ts);

  let prevValidPct = null;
  let prevValidCpu = null;
  for (const pt of recentHistoryPts) {
    if (pt.g) {
      prevValidPct = null;
      prevValidCpu = null;
    }
    if (pt.cpuGapBreak) {
      prevValidCpu = null;
    }
    if (pt.pct !== null) {
      pt.deltaPct = prevValidPct !== null ? Number((pt.pct - prevValidPct).toFixed(2)) : 0;
      prevValidPct = pt.pct;
    } else {
      pt.deltaPct = null;
    }
    if (pt.cpuPct !== null) {
      pt.cpuDeltaPct = prevValidCpu !== null ? Number((pt.cpuPct - prevValidCpu).toFixed(2)) : 0;
      prevValidCpu = pt.cpuPct;
    } else {
      pt.cpuDeltaPct = null;
    }
  }

  const bucketAsMinutePts = observed.map((pt) => {
    const m =
      typeof pt.ts === "number" && Number.isFinite(pt.ts)
        ? Math.min(nowExactMinute, Math.max(0, getExactMinuteOfDay(pt.ts, tzOffsetMinutes)))
        : Math.min(nowExactMinute, pt.b * BUCKET_MINUTES + BUCKET_MINUTES / 2);
    const pctExact =
      typeof pt.pct === "number" && Number.isFinite(pt.pct)
        ? pt.pct
        : pt.p !== null && pt.t !== null && pt.t > 0
          ? Math.min(100, Math.max(0, (pt.p / pt.t) * 100))
          : null;
    const bTime = pt.ts ? getLocalDayInfo(pt.ts, tzOffsetMinutes) : null;
    const validBucketCpu =
      pt.cpuSource === CPU_SAMPLE_SOURCE && typeof pt.cpu === "number" && Number.isFinite(pt.cpu)
        ? pt.cpu
        : null;
    return {
      b: pt.b,
      m: Number(m.toFixed(3)),
      ts: pt.ts,
      probeMode: "bucket",
      hhmm: bTime ? bTime.hhmm : formatMinuteHHMM(m),
      hhmmss: bTime ? bTime.hhmmss : `${formatMinuteHHMM(m)}:00`,
      k: pt.k,
      p: pt.p,
      t: pt.t,
      pct: pctExact !== null ? Number(pctExact.toFixed(4)) : null,
      cpuSource: validBucketCpu !== null ? CPU_SAMPLE_SOURCE : null,
      cpuPct: validBucketCpu,
      cpuGapBreak: Boolean(pt.cpuGap || pt.g || validBucketCpu === null),
      pctSum: pt.pctSum,
      pctCnt: pt.pctCnt,
      pctPeak: pt.pctPeak,
      deltaPct: 0,
      cpuDeltaPct: 0,
      f: null,
      c: pt.c,
      s: pt.s,
      g: Boolean(pt.g),
      r: false,
    };
  });

  // 1. Backward-compatible 30-minute window
  let recentWindow;
  const hasBuckets = bucketAsMinutePts.length > 0;
  const hasRecentPts = recentHistoryPts.length > 0;

  if (!hasBuckets && !hasRecentPts) {
    recentWindow = {
      mode: "empty",
      resolution: "bucket",
      isSinglePoint: false,
      startMinute: 0,
      endMinute: 1440,
      startTime: "00:00",
      endTime: "24:00",
      nowMinute: Number(nowExactMinute.toFixed(2)),
      nowTime: nowInfo.hhmm,
      firstObservedMinute: null,
      lastObservedMinute: null,
      observedSpanMinutes: 0,
      pointCount: 0,
      segmentCount: 0,
      stats: computeWindowStats([]),
      segments: [],
    };
  } else {
    const firstBucketM = hasBuckets ? bucketAsMinutePts[0].m : Infinity;
    const firstHistM = hasRecentPts ? recentHistoryPts[0].m : Infinity;
    const lastBucketM = hasBuckets ? bucketAsMinutePts[bucketAsMinutePts.length - 1].m : -Infinity;
    const lastHistM = hasRecentPts ? recentHistoryPts[recentHistoryPts.length - 1].m : -Infinity;

    const firstObservedMinute = Math.min(firstBucketM, firstHistM);
    const lastObservedMinute = Math.max(lastBucketM, lastHistM);
    const totalDaySpan = Math.max(0, nowExactMinute - firstObservedMinute);

    const cutoff30m = Math.max(0, nowExactMinute - 30);
    const histIn30m = recentHistoryPts.filter((pt) => pt.m >= cutoff30m);
    const histWithPhysical = histIn30m.filter((pt) => pt.p !== null);
    const useFineHistory = histWithPhysical.length >= 2 || (recentHistoryPts.length >= 1 && !hasBuckets);

    let chosenPoints;
    let resolution;
    let maxGapMinutes;

    if (useFineHistory) {
      chosenPoints = histIn30m.length > 0 ? histIn30m : recentHistoryPts;
      resolution = "recent";
      maxGapMinutes = 2.5;
    } else if (hasBuckets) {
      chosenPoints = bucketAsMinutePts;
      resolution = "bucket";
      maxGapMinutes = BUCKET_MINUTES * 1.8;
    } else {
      chosenPoints = recentHistoryPts;
      resolution = "recent";
      maxGapMinutes = 2.5;
    }

    let windowStart;
    let windowEnd;
    let windowPts;
    const isSinglePoint = chosenPoints.length === 1;

    if (isSinglePoint) {
      const onlyM = chosenPoints[0].m;
      windowStart = Math.max(0, Math.floor(onlyM - 5));
      windowEnd = Math.min(1440, Math.max(windowStart + 10, Math.ceil(Math.max(nowExactMinute, onlyM) + 2)));
      windowPts = chosenPoints;
    } else if (totalDaySpan <= 35) {
      windowStart = Math.max(0, Math.floor(chosenPoints[0].m));
      windowEnd = Math.min(
        1440,
        Math.max(windowStart + 2, Math.ceil(Math.max(nowExactMinute, lastObservedMinute))),
      );
      windowPts = chosenPoints;
    } else {
      const recentCutoff = Math.max(0, Math.floor(nowExactMinute - 30));
      let filtered = chosenPoints.filter((pt) => pt.m >= recentCutoff);
      if (filtered.length < 2) {
        const fallbackCutoff = Math.max(0, Math.floor(nowExactMinute - 180));
        filtered = chosenPoints.filter((pt) => pt.m >= fallbackCutoff);
        if (filtered.length < 2) {
          filtered = chosenPoints.slice(-12);
        }
        windowStart = Math.max(0, Math.floor(filtered[0].m));
      } else {
        windowStart = Math.max(0, Math.floor(Math.min(recentCutoff, filtered[0].m)));
      }
      windowEnd = Math.min(
        1440,
        Math.max(windowStart + 5, Math.ceil(Math.max(nowExactMinute, lastObservedMinute))),
      );
      windowPts = filtered;
    }

    const windowSegments = splitPointsIntoSegments(windowPts, maxGapMinutes);

    recentWindow = {
      mode: isSinglePoint ? "single_point" : totalDaySpan <= 20 ? "short_history" : "recent_30m",
      resolution,
      isSinglePoint,
      startMinute: Number(windowStart.toFixed(2)),
      endMinute: Number(windowEnd.toFixed(2)),
      startTime: formatMinuteHHMM(windowStart),
      endTime: formatMinuteHHMM(windowEnd),
      nowMinute: Number(nowExactMinute.toFixed(2)),
      nowTime: nowInfo.hhmm,
      firstObservedMinute: Number(firstObservedMinute.toFixed(2)),
      lastObservedMinute: Number(lastObservedMinute.toFixed(2)),
      observedSpanMinutes: Number(Math.max(0, lastObservedMinute - firstObservedMinute).toFixed(1)),
      pointCount: windowPts.length,
      segmentCount: windowSegments.length,
      stats: computeWindowStats(windowPts),
      segments: windowSegments,
    };
  }

  // 2. Shared 5-minute window bounds for synchronized Memory & CPU charts
  const windowSpan5m = LIMITS.RECENT_5M_WINDOW_MINUTES || 5;
  const cutoff5m = Math.max(0, nowExactMinute - windowSpan5m);

  const fine5mMem = recentHistoryPts.filter((pt) => pt.m >= cutoff5m - 0.05 && pt.pct !== null);
  let pts5mMem = fine5mMem;
  let maxGap5m = 1.6;
  if (pts5mMem.length === 0 && bucketAsMinutePts.length > 0) {
    pts5mMem = bucketAsMinutePts.filter((pt) => pt.m >= Math.max(0, nowExactMinute - 15) && pt.pct !== null);
    if (pts5mMem.length === 0) pts5mMem = bucketAsMinutePts.slice(-3);
    maxGap5m = BUCKET_MINUTES * 1.8;
  }

  // Propagate CPU trend gap breaks across ANY missing/invalid/paused/regressed/core-changed tick!
  const all5mHistForCpu = recentHistoryPts.filter((pt) => pt.m >= cutoff5m - 0.05);
  const fine5mCpu = [];
  let pendingCpuGap = false;
  for (const pt of all5mHistForCpu) {
    const isFullLike = pt.probeMode !== "fast_kernel";
    if (pt.g || pt.cpuGapBreak || (isFullLike && pt.cpuPct === null)) {
      pendingCpuGap = true;
    }
    if (pt.cpuSource === CPU_SAMPLE_SOURCE && pt.cpuPct !== null) {
      fine5mCpu.push({
        ...pt,
        cpuEffectiveGap: Boolean(pt.g || pt.cpuGapBreak || pendingCpuGap),
      });
      pendingCpuGap = false;
    }
  }

  let pts5mCpuRaw = fine5mCpu;
  let maxGap5mCpu = 1.6;
  if (pts5mCpuRaw.length === 0 && bucketAsMinutePts.length > 0) {
    pts5mCpuRaw = bucketAsMinutePts
      .filter((pt) => pt.m >= Math.max(0, nowExactMinute - 15) && pt.cpuSource === CPU_SAMPLE_SOURCE && pt.cpuPct !== null)
      .map((pt) => ({ ...pt, cpuEffectiveGap: Boolean(pt.cpuGapBreak || pt.g) }));
    maxGap5mCpu = BUCKET_MINUTES * 1.8;
  }

  // Synchronize exact startMinute / endMinute between Memory 5m & CPU 5m!
  const candidateStarts = [cutoff5m];
  if (pts5mMem.length >= 2) candidateStarts.push(pts5mMem[0].m);
  if (pts5mCpuRaw.length >= 2) candidateStarts.push(pts5mCpuRaw[0].m);
  const start5m = Math.min(...candidateStarts);
  const end5m = Math.max(start5m + 0.5, nowExactMinute);

  let prev5mPct = null;
  const enriched5mMem = pts5mMem.map((pt) => {
    if (pt.g) prev5mPct = null;
    const stepDelta = prev5mPct !== null && pt.pct !== null ? Number((pt.pct - prev5mPct).toFixed(2)) : 0;
    if (pt.pct !== null) prev5mPct = pt.pct;
    return { ...pt, deltaPct: stepDelta };
  });
  const segments5mMem = splitPointsIntoSegments(enriched5mMem, maxGap5m);
  const stats5mMem = computeWindowStats(enriched5mMem);

  let prev5mCpu = null;
  const enriched5mCpu = pts5mCpuRaw.map((pt) => {
    const gap = Boolean(pt.cpuEffectiveGap || pt.cpuGapBreak || pt.g);
    if (gap) prev5mCpu = null;
    const stepDelta =
      prev5mCpu !== null && pt.cpuPct !== null ? Number((pt.cpuPct - prev5mCpu).toFixed(2)) : 0;
    if (pt.cpuPct !== null) prev5mCpu = pt.cpuPct;
    return {
      m: pt.m,
      ts: pt.ts,
      p: null,
      hhmm: pt.hhmm,
      hhmmss: pt.hhmmss,
      pct: pt.cpuPct,
      deltaPct: stepDelta,
      g: gap,
      r: Boolean(pt.r),
    };
  });
  const segments5mCpu = splitPointsIntoSegments(enriched5mCpu, maxGap5mCpu);
  const stats5mCpu = computeWindowStats(enriched5mCpu);

  const recent5mWindow = {
    mode: enriched5mMem.length === 0 ? "empty" : enriched5mMem.length === 1 ? "single_point" : "recent_5m",
    isSinglePoint: enriched5mMem.length === 1,
    startMinute: Number(start5m.toFixed(3)),
    endMinute: Number(end5m.toFixed(3)),
    startTime: formatMinuteHHMM(start5m),
    endTime: nowInfo.hhmm,
    nowMinute: Number(nowExactMinute.toFixed(3)),
    nowTime: nowInfo.hhmm,
    nowTimeSec: nowInfo.hhmmss,
    pointCount: enriched5mMem.length,
    segmentCount: segments5mMem.length,
    stats: stats5mMem,
    points: enriched5mMem,
    segments: segments5mMem,
  };

  const recent5mCpuWindow = {
    mode: enriched5mCpu.length === 0 ? "empty" : enriched5mCpu.length === 1 ? "single_point" : "recent_5m",
    isSinglePoint: enriched5mCpu.length === 1,
    startMinute: Number(start5m.toFixed(3)),
    endMinute: Number(end5m.toFixed(3)),
    startTime: formatMinuteHHMM(start5m),
    endTime: nowInfo.hhmm,
    nowMinute: Number(nowExactMinute.toFixed(3)),
    nowTime: nowInfo.hhmm,
    nowTimeSec: nowInfo.hhmmss,
    pointCount: enriched5mCpu.length,
    segmentCount: segments5mCpu.length,
    stats: stats5mCpu,
    points: enriched5mCpu,
    segments: segments5mCpu,
  };

  return {
    dayKey: nowInfo.dayKey,
    nowMinute: nowInfo.minuteOfDay,
    nowExactMinute: Number(nowExactMinute.toFixed(2)),
    nowBucketIndex: nowInfo.bucketIndex,
    nowTime: nowInfo.hhmm,
    nowTimeSec: nowInfo.hhmmss,
    bucketMinutes: BUCKET_MINUTES,
    bucketsPerDay: BUCKETS_PER_DAY,
    observedCount: observed.length,
    segmentCount: segments.length,
    buckets: observed,
    segments,
    transitions: (effectiveState.transitions || []).filter((tr) => tr.b <= nowInfo.bucketIndex),
    recentWindow,
    recent5mWindow,
    recent5mCpuWindow,
  };
}
