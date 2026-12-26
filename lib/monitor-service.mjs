/**
 * Background monitor service for orca-hardfire (internal id: mac-mem-watch, 0.1.2-rc.5+hardfire, Orca >=1.4.320).
 *
 * Key 0.1.2-rc.5 Orca 1.4.321 HTML Panel & Trusted-Worker Guarantees:
 * - Every `orca.panels.handle` return value is strictly a recursive JSON Value BEFORE serialization
 *   (zero nested `undefined`, zero `NaN`/`Infinity`, plain objects/arrays only) so `panel.request`
 *   never fails with `action_failed` while `post` succeeds.
 * - Multi-instance panel visibility is isolated per `ctx.panel.id` (`openPanels` Set) with `signal`
 *   abort checks, preventing delayed close events from an old panel instance clobbering a new instance.
 * - Handlers await `_initReadyPromise` (storage rehydration) before serving snapshots, never racing
 *   against startup, and support hidden-at-mount panels showing original cached values/timestamps cleanly.
 * - Unifies panel & status bar icons on `"layers"`, preserves 20+ item refresh depth & scroll,
 *   and enforces strict 256 KiB UTF-8 full-envelope wire budgets.
 */

import {
  BUILD_TAG,
  CONTRACT_ENGINE,
  COORDINATION_MODES,
  CPU_SAMPLE_SOURCE,
  EXTERNAL_BRIDGE_STATUS,
  FLEET_COEXISTENCE_NOTE,
  FULL_BUILD_VERSION,
  GUARD_LATENCY_PROFILE,
  IPC_WIRE_BUDGET,
  LIMITS,
  OPEN_PANEL_COMMAND_ID,
  PANEL_ID,
  PLUGIN_ID,
  PLUGIN_NAME,
  PLUGIN_VERSION,
  REFERENCE_THRESHOLDS_SPEC,
  SCHEMA_VERSION,
  SEVERITY,
  SEVERITY_META,
  STATUS_BAR_EXTRA_STATES,
  STATUS_BAR_ICON,
  STORAGE_KEYS,
  createDefaultConfig,
  sanitizeConfig,
  sanitizeConfigWithMigration,
} from "./constants.mjs";
import { buildAdaptiveRssBars, buildProcessAttribution } from "./attribution.mjs";
import {
  applyFastKernelProbe,
  buildCompactRssSnapshot,
  evaluateSample,
  formatBytes,
  formatSignedDeltaBytes,
  summarizeTrend,
  toHistoryPoint,
} from "./analyzer.mjs";
import { GUARD_CONTRACT_STATUS, GuardLogAdapter } from "./guard-adapter.mjs";
import {
  buildIntradayChartModel,
  createEmptyIntradayState,
  getLocalDayInfo,
  recordIntradaySample,
  sanitizeIntradayState,
} from "./intraday-buckets.mjs";
import { MacMemorySampler } from "./mac-sampler.mjs";
import {
  NotificationEngine,
  describeReadableThresholds,
} from "./notifications.mjs";
import {
  ORCA_CLI_OPEN_PANEL_SPEC,
  openPluginPanel,
} from "./panel-opener.mjs";

const FORBIDDEN_PATH_KEYS = new Set([
  "path",
  "filePath",
  "logPath",
  "guardPath",
  "alertsPath",
  "customPath",
  "file",
  "dir",
]);

export function measureWireEnvelopeBytes(envelope) {
  return Buffer.byteLength(JSON.stringify(envelope), "utf8");
}

export function measurePostEnvelopeBytes(event, payload) {
  return measureWireEnvelopeBytes({
    type: "panel_event",
    pluginId: PLUGIN_ID,
    panelId: PANEL_ID,
    event,
    payload,
  });
}

export function measureResponseEnvelopeBytes(method, result) {
  return measureWireEnvelopeBytes({
    type: "panel_response",
    pluginId: PLUGIN_ID,
    panelId: PANEL_ID,
    requestId: "req-999999",
    method,
    ok: true,
    result,
  });
}

/**
 * Recursively constructs a strict JSON Value (null | boolean | finite number | string | plain Array | plain Object)
 * without relying on `JSON.parse(JSON.stringify(...))`. Eliminates nested `undefined` properties and non-finite
 * numbers BEFORE Orca's pre-serialization handler return validator runs.
 */
export function toStrictJsonValue(value, seen = new Set()) {
  if (value === null || value === undefined) return null;
  const t = typeof value;
  if (t === "boolean" || t === "string") return value;
  if (t === "number") return Number.isFinite(value) ? value : null;
  if (t !== "object") return null;
  if (seen.has(value)) return null;
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      const out = new Array(value.length);
      for (let i = 0; i < value.length; i += 1) {
        out[i] = i in value ? toStrictJsonValue(value[i], seen) : null;
      }
      return out;
    }
    const out = {};
    for (const key of Object.keys(value)) {
      const v = value[key];
      if (v === undefined || typeof v === "function" || typeof v === "symbol") {
        continue;
      }
      out[key] = toStrictJsonValue(v, seen);
    }
    return out;
  } finally {
    seen.delete(value);
  }
}

/**
 * Slices a UTF-16 JS string starting at `startOffset` so that the resulting chunk fits within
 * `maxUtf8Bytes` in UTF-8 encoding and never splits a UTF-16 surrogate pair.
 */
export function sliceUtf8Safe(inputStr, startOffset = 0, maxUtf8Bytes = IPC_WIRE_BUDGET.MAX_ITEM_NAME_CHUNK_BYTES) {
  const str = String(inputStr || "");
  const totalChars = str.length;
  const budget = Math.max(64, Math.floor(maxUtf8Bytes));
  let start = Math.max(0, Math.min(totalChars, Math.floor(startOffset)));
  if (start > 0 && start < totalChars) {
    const code = str.charCodeAt(start);
    if (code >= 0xdc00 && code <= 0xdfff) start += 1;
  }
  if (start >= totalChars) {
    return { chunk: "", offset: start, nextOffset: null, hasMore: false, totalChars };
  }

  let end = start;
  let usedBytes = 0;
  while (end < totalChars) {
    const cp = str.codePointAt(end);
    const step = cp > 0xffff ? 2 : 1;
    const chBytes = cp <= 0x7f ? 1 : cp <= 0x7ff ? 2 : cp <= 0xffff ? 3 : 4;
    if (usedBytes + chBytes > budget) {
      if (end === start) {
        end += step;
      }
      break;
    }
    usedBytes += chBytes;
    end += step;
  }

  const chunk = str.slice(start, end);
  const hasMore = end < totalChars;
  return {
    chunk,
    offset: start,
    nextOffset: hasMore ? end : null,
    hasMore,
    totalChars,
  };
}

export class MemoryMonitorService {
  constructor(orca, options = {}) {
    this.orca = orca;
    this.now = options.now || (() => Date.now());
    this.autoStart = options.autoStart !== false;
    this.openPanelCliRunner = options.openPanelCliRunner;
    this.allowCliFallback = options.allowCliFallback !== false;
    this.hostSupportsPanelsOpen = Boolean(options.hostSupportsPanelsOpen);
    this.pluginKey =
      typeof options.pluginKey === "string" && options.pluginKey.trim()
        ? options.pluginKey.trim()
        : null;
    this.tzOffsetMinutes =
      typeof options.tzOffsetMinutes === "number" ? options.tzOffsetMinutes : null;

    this.sampler =
      options.sampler ||
      new MacMemorySampler({
        execRunner: options.execRunner,
        cpusProvider: options.cpusProvider,
        platform: options.platform,
        now: this.now,
        commandTimeoutMs: options.commandTimeoutMs,
        sampleBudgetMs: options.sampleBudgetMs,
        hostName: options.hostName,
        logicalCpuCount: options.logicalCpuCount,
      });

    this.guardAdapter =
      options.guardAdapter ||
      new GuardLogAdapter({
        fileOps: options.guardFileOps,
        homeDirProvider: options.guardHomeDirProvider,
        now: this.now,
      });

    this.notifications = new NotificationEngine({
      hostCall: (method, params) => this._hostCall(method, params),
      now: this.now,
    });

    this.config = createDefaultConfig();
    this.migrationInfo = {
      migratedFromLegacyStandalone: false,
      migrationReason: null,
    };
    this.history = [];
    this.intradayState = createEmptyIntradayState(
      getLocalDayInfo(this.now(), this.tzOffsetMinutes).dayKey,
    );
    this.pendingRestartIntradayGap = false;
    this.pendingRestartHistoryGap = false;
    this.pendingRestartCategoryGap = false;
    this.rehydratedFromStorage = false;
    this.rehydratedBucketCount = 0;
    this.rehydratedHistoryCount = 0;
    this.categoryTrends = {};
    this.rssHistorySnapshots = new Map();
    this.rssHistoryDetailIndex = new Map();
    this.latestDetailIndex = { mem: {}, cpu: {} };
    this.latestSample = null;
    this.lastFullEvaluatedSample = null;
    this.latestGuardState = null;
    this.prevProcessMap = new Map();
    this.prevPidToKey = new Map();

    // Wire protocol v3 monotonic sequence & telemetry
    this.snapshotSeq = 0;
    this.wireTelemetry = {
      protocolVersion: IPC_WIRE_BUDGET.PROTOCOL_VERSION,
      hostHardLimitBytes: IPC_WIRE_BUDGET.HOST_HARD_LIMIT_BYTES,
      maxMessageBytes: IPC_WIRE_BUDGET.MAX_MESSAGE_BYTES,
      peakBytesByType: {},
      globalMaxBytes: 0,
      droppedOverBudgetCount: 0,
    };

    // In-memory-only host os.cpus().times baseline (NEVER loaded from disk)
    this.prevCpuTimesSnapshot = null;
    this.lastValidCpuSampleAt = null;
    this.pendingCpuTrendGap = false;
    this.pendingPauseResumeCpuReset = false;

    // Machine identity & strict valid sample timestamp (frozen when paused!)
    this.hostName =
      typeof options.hostName === "string" && options.hostName.trim()
        ? options.hostName.trim()
        : null;
    this.lastValidSampleAt = null;
    this.pausedAt = null;

    // Closed-panel awareness & bounded per-panel.id lease tracking (prevents old-instance close clobber,
    // lost-close permanent leaks, rapid remount unbounded growth, and out-of-order visible:true resurrection;
    // zero resident timers or background scanners — reaps strictly on existing ticks and RPCs!)
    this.panelLeaseTtlMs = Math.max(
      15000,
      Number(options.panelLeaseTtlMs) || LIMITS.PANEL_LEASE_TTL_MS,
    );
    this.openPanels = new Set();
    this.openPanelLeases = new Map(); // panelId -> { lastSeenAt, maxSeq, panelEpoch }
    this.closedPanelTombstones = new Map(); // panelId -> { closedAt, maxSeq, panelEpoch, permanent }
    this.panelLeaseReapedCount = 0;
    this.panelStaleVisibilityIgnoredCount = 0;
    if (options.panelOpen) {
      const initNow = this.now();
      this.openPanels.add("__default__");
      this.openPanelLeases.set("__default__", {
        lastSeenAt: initNow,
        maxSeq: null,
        panelEpoch: null,
      });
    }
    this.panelOpen = this.openPanels.size > 0;
    this.panelReopenCount = 0;
    this.lastFullSampleAt = null;
    this.lastStatusBarPayloadKey = null;
    this.lastStatusBarPayload = null;
    this.statusBarUpdateCount = 0;
    this.statusBarDedupSkippedCount = 0;

    // Click-to-open command state
    this.commandDisposable = null;
    this.commandRegistered = false;
    this.lastOpenPanelResult = null;

    this.lastTiming = {
      probeMode: null,
      probeStartedAt: null,
      detectedAt: null,
      statusBarCallStartedAt: null,
      statusBarUpdatedAt: null,
      statusBarUpdateDurationMs: null,
      statusBarDeduplicated: false,
      panelPostedAt: null,
    };

    this.running = false;
    this.stopped = false;
    this.timer = null;
    this._initReadyPromise = null;
    this._bootstrapPromise = null;
    this._backgroundRefreshPromise = null;
    this.lastPayloadBytes = 0;
    this.panelPostErrors = 0;
    this.storageErrors = 0;
    this.statusBarErrors = 0;
    this.startedAt = null;
    this._guardGeneration = 0;
    this._guardPollSeq = 0;
  }

  async _hostCall(method, params) {
    return this.orca.host.call(method, params);
  }

  async _storageGet(key) {
    try {
      const res = await this._hostCall("storage.get", { key });
      return res && Object.prototype.hasOwnProperty.call(res, "value") ? res.value : null;
    } catch {
      this.storageErrors += 1;
      return null;
    }
  }

  async _storageSet(key, value) {
    try {
      await this._hostCall("storage.set", { key, value });
      return true;
    } catch {
      this.storageErrors += 1;
      return false;
    }
  }

  _getEffectiveLeaseTtlMs() {
    const interval = this.config?.intervalMs || 10000;
    return Math.max(this.panelLeaseTtlMs, Math.round(interval * 3.5));
  }

  _getEffectiveLeaseRenewIntervalMs() {
    const interval = this.config?.intervalMs || 10000;
    return Math.max(interval, Math.floor(this._getEffectiveLeaseTtlMs() / 2));
  }

  /**
   * Reaps expired panel leases and stale closed tombstones strictly inline on existing
   * sampling ticks and RPC paths (zero resident timers, zero background scans).
   */
  pruneStalePanels(nowMs = this.now()) {
    const ttlMs = this._getEffectiveLeaseTtlMs();
    const tombstoneTtlMs = Math.max(LIMITS.PANEL_TOMBSTONE_TTL_MS, ttlMs * 2);

    for (const [pid, tomb] of this.closedPanelTombstones.entries()) {
      const age = nowMs - tomb.closedAt;
      if (age < 0) {
        tomb.closedAt = nowMs;
      } else if (age > tombstoneTtlMs) {
        this.closedPanelTombstones.delete(pid);
      }
    }

    let reaped = 0;
    for (const [pid, lease] of this.openPanelLeases.entries()) {
      const age = nowMs - lease.lastSeenAt;
      if (age < 0) {
        // Clock rollback: clamp to now so active panel is not falsely dropped
        lease.lastSeenAt = nowMs;
      } else if (age > ttlMs) {
        this.openPanelLeases.delete(pid);
        this.openPanels.delete(pid);
        reaped += 1;
      }
    }
    if (reaped > 0) {
      this.panelLeaseReapedCount += reaped;
    }
    this.panelOpen = this.openPanels.size > 0;
    return reaped;
  }

  /**
   * Piggybacks lease renewal on existing panel-originated RPCs (details/history/config/etc.)
   * so actively used panels renew without sending extra heartbeat requests.
   */
  _touchOpenPanel(panelId, { nowMs = this.now(), panelEpoch = null } = {}) {
    if (typeof panelId !== "string" || !panelId.trim()) return false;
    const pid = panelId.trim();
    const lease = this.openPanelLeases.get(pid);
    if (!lease) return false;
    if (panelEpoch && lease.panelEpoch && lease.panelEpoch !== panelEpoch) {
      return false;
    }
    lease.lastSeenAt = nowMs;
    return true;
  }

  /**
   * Computes a monotonic lease-renewal epoch hint embedded into existing tick snapshots ONLY
   * when at least one active panel is due for renewal (>= half TTL since last RPC/ack).
   * Passively watched visible panels piggyback a single lightweight ack on the existing push;
   * dead/destroyed panels never ack and are automatically reaped after TTL.
   */
  _computePanelLeaseRenewEpoch(nowMs = this.now()) {
    this.pruneStalePanels(nowMs);
    if (this.openPanelLeases.size === 0) return null;
    const renewMs = this._getEffectiveLeaseRenewIntervalMs();
    let anyDue = false;
    for (const lease of this.openPanelLeases.values()) {
      if (nowMs - lease.lastSeenAt >= renewMs) {
        anyDue = true;
        break;
      }
    }
    return anyDue ? Math.floor(nowMs / renewMs) : null;
  }

  setPanelOpen(isOpen, panelId = "__default__", meta = {}) {
    const nowMs = this.now();
    this.pruneStalePanels(nowMs);
    const pid = typeof panelId === "string" && panelId.trim() ? panelId.trim() : "__default__";
    const seq =
      typeof meta?.visibilitySeq === "number" && Number.isFinite(meta.visibilitySeq)
        ? Math.floor(meta.visibilitySeq)
        : null;
    const epoch =
      typeof meta?.panelEpoch === "string" && meta.panelEpoch.trim()
        ? meta.panelEpoch.trim()
        : null;
    const permanent = Boolean(meta?.unloading);

    const wasAnyOpen = this.openPanels.size > 0;

    if (isOpen) {
      const tomb = this.closedPanelTombstones.get(pid);
      if (tomb) {
        const sameEpoch = !epoch || !tomb.panelEpoch || tomb.panelEpoch === epoch;
        const staleByPermanentUnload = tomb.permanent && sameEpoch && (seq === null || tomb.maxSeq === null || seq <= tomb.maxSeq);
        const staleBySeq =
          seq !== null && tomb.maxSeq !== null && seq <= tomb.maxSeq && sameEpoch;
        if (staleByPermanentUnload || staleBySeq) {
          this.panelStaleVisibilityIgnoredCount += 1;
          return { applied: false, staleIgnored: true };
        }
        // Newer epoch or strictly higher visibilitySeq (e.g. hidden -> visible) clears tombstone
        this.closedPanelTombstones.delete(pid);
      }

      const existing = this.openPanelLeases.get(pid);
      if (existing) {
        const sameEpoch = !epoch || !existing.panelEpoch || existing.panelEpoch === epoch;
        if (sameEpoch && seq !== null && existing.maxSeq !== null && seq < existing.maxSeq) {
          this.panelStaleVisibilityIgnoredCount += 1;
          return { applied: false, staleIgnored: true };
        }
        existing.lastSeenAt = nowMs;
        if (seq !== null) {
          existing.maxSeq = existing.maxSeq === null ? seq : Math.max(existing.maxSeq, seq);
        }
        if (epoch) existing.panelEpoch = epoch;
      } else {
        // Strictly bound openPanels cap via LRU eviction after stale pruning
        while (this.openPanelLeases.size >= LIMITS.MAX_OPEN_PANELS) {
          let oldestPid = null;
          let oldestTs = Infinity;
          for (const [k, v] of this.openPanelLeases.entries()) {
            if (v.lastSeenAt < oldestTs) {
              oldestTs = v.lastSeenAt;
              oldestPid = k;
            }
          }
          if (!oldestPid) break;
          this.openPanelLeases.delete(oldestPid);
          this.openPanels.delete(oldestPid);
          this.panelLeaseReapedCount += 1;
        }
        this.openPanels.add(pid);
        this.openPanelLeases.set(pid, {
          lastSeenAt: nowMs,
          maxSeq: seq,
          panelEpoch: epoch,
        });
      }
    } else {
      const existing = this.openPanelLeases.get(pid);
      if (existing) {
        const sameEpoch = !epoch || !existing.panelEpoch || existing.panelEpoch === epoch;
        if (sameEpoch && seq !== null && existing.maxSeq !== null && seq < existing.maxSeq) {
          this.panelStaleVisibilityIgnoredCount += 1;
          return { applied: false, staleIgnored: true };
        }
      }
      const prevMaxSeq =
        existing?.maxSeq ?? this.closedPanelTombstones.get(pid)?.maxSeq ?? null;
      const mergedMaxSeq =
        seq !== null
          ? prevMaxSeq !== null
            ? Math.max(prevMaxSeq, seq)
            : seq
          : prevMaxSeq;
      const prevPermanent = Boolean(this.closedPanelTombstones.get(pid)?.permanent);
      this.openPanels.delete(pid);
      this.openPanelLeases.delete(pid);

      while (
        !this.closedPanelTombstones.has(pid) &&
        this.closedPanelTombstones.size >= LIMITS.MAX_CLOSED_PANEL_TOMBSTONES
      ) {
        const oldestKey = this.closedPanelTombstones.keys().next().value;
        if (oldestKey === undefined) break;
        this.closedPanelTombstones.delete(oldestKey);
      }
      this.closedPanelTombstones.set(pid, {
        closedAt: nowMs,
        maxSeq: mergedMaxSeq,
        panelEpoch: epoch ?? existing?.panelEpoch ?? null,
        permanent: permanent || prevPermanent,
      });
    }

    const nowAnyOpen = this.openPanels.size > 0;
    if (!wasAnyOpen && nowAnyOpen && this.startedAt !== null) {
      this.panelReopenCount += 1;
    }
    this.panelOpen = nowAnyOpen;
    return { applied: true, staleIgnored: false };
  }

  isSampleStale(atMs = this.now()) {
    if (this.config.paused || this.lastValidSampleAt === null) return false;
    const ageMs = atMs - this.lastValidSampleAt;
    return ageMs > this.config.staleThresholdMs;
  }

  _isValidSamplePayload(evaluated) {
    if (!evaluated || !evaluated.supported) return false;
    const hasKernel = evaluated.pressure?.kernelLevel !== null && evaluated.pressure?.kernelLevel !== undefined;
    const hasPhys = evaluated.physical?.physicalUsedEstimateBytes !== null && evaluated.physical?.physicalUsedEstimateBytes !== undefined;
    const hasSwap = evaluated.swap?.usedBytes !== null && evaluated.swap?.usedBytes !== undefined;
    const hasCpu =
      Boolean(evaluated.cpu?.valid) &&
      evaluated.cpu?.source === CPU_SAMPLE_SOURCE &&
      evaluated.cpu?.normalizedPercent !== null &&
      evaluated.cpu?.normalizedPercent !== undefined;
    return hasKernel || hasPhys || hasSwap || hasCpu;
  }

  _recordValidSampleTimestamp(evaluated) {
    if (this.config.paused) return;
    if (evaluated?.hostName) {
      this.hostName = evaluated.hostName;
    }
    if (this._isValidSamplePayload(evaluated) && typeof evaluated.timestamp === "number") {
      this.lastValidSampleAt = evaluated.timestamp;
    }
    if (
      evaluated?.cpu?.valid &&
      evaluated.cpu.source === CPU_SAMPLE_SOURCE &&
      typeof evaluated.timestamp === "number"
    ) {
      this.lastValidCpuSampleAt = evaluated.timestamp;
    }
  }

  _getActiveGuardMemorySeverity() {
    const memEvents = this.latestGuardState?.byResource?.memory || [];
    if (memEvents.length === 0) return null;
    const newest = memEvents[0];
    if (!newest || newest.isRecovered) return null;
    return newest.severity === "danger" || newest.severity === "warning" ? newest.severity : null;
  }

  _invalidateGuardInFlight() {
    this._guardGeneration += 1;
    if (typeof this.guardAdapter?.invalidateInFlight === "function") {
      this.guardAdapter.invalidateInFlight();
    }
    return this._guardGeneration;
  }

  _isGuardBatchCurrent(gen, pollSeq, expectedAuthorized) {
    if (gen !== this._guardGeneration || pollSeq !== this._guardPollSeq) {
      return false;
    }
    const currentlyAuthorized = this.config.coordination.guardReadAuthorized === true;
    const currentlyEnabled =
      this.config.coordination.mode === COORDINATION_MODES.EXTERNAL_PRIMARY_SILENT;
    if (expectedAuthorized && (!currentlyAuthorized || !currentlyEnabled)) {
      return false;
    }
    return true;
  }

  async _pollGuardLogBatch() {
    const gen = this._guardGeneration;
    const pollSeq = ++this._guardPollSeq;
    const modeEnabled =
      this.config.coordination.mode === COORDINATION_MODES.EXTERNAL_PRIMARY_SILENT;
    const authorizedByUser = this.config.coordination.guardReadAuthorized === true;
    const result = await this.guardAdapter.poll({
      modeEnabled,
      authorizedByUser,
      shouldCommit: () => this._isGuardBatchCurrent(gen, pollSeq, authorizedByUser),
    });
    if (!result || !this._isGuardBatchCurrent(gen, pollSeq, authorizedByUser)) {
      return {
        applied: false,
        stale: true,
        gen,
        pollSeq,
        authorizedByUser,
        state: this.latestGuardState,
      };
    }
    this.latestGuardState = result;
    return {
      applied: true,
      stale: false,
      gen,
      pollSeq,
      authorizedByUser,
      state: result,
    };
  }

  async _pollGuardLog() {
    await this._pollGuardLogBatch();
    return this.latestGuardState;
  }

  _computeSingleStatusBanner() {
    const g = this.latestGuardState;
    const openErr =
      this.lastOpenPanelResult && !this.lastOpenPanelResult.ok
        ? this.lastOpenPanelResult.userMessage
        : null;

    if (openErr) {
      return {
        kind: "open_panel_error",
        tone: "warning",
        text: openErr,
        canAuthorizeGuard: false,
      };
    }

    if (this.config.paused) {
      return {
        kind: "paused",
        tone: "neutral",
        text: "后台采样已暂停；底栏显示“已暂停”，最后有效采样时间戳保持冻结。",
        canAuthorizeGuard: false,
      };
    }

    if (this.config.coordination.mode === COORDINATION_MODES.EXTERNAL_PRIMARY_SILENT) {
      if (g?.status === "not_authorized") {
        return {
          kind: "guard_not_authorized",
          tone: "neutral",
          text: "guard 唯一主发（未接入 · 首次不读日志），本机底栏仍实时有效。",
          canAuthorizeGuard: true,
        };
      }
      if (g?.status === "file_missing") {
        return {
          kind: "guard_file_missing",
          tone: "neutral",
          text: "guard 唯一主发 · 日志文件未生成（ENOENT），本机底栏正常运行且不补发。",
          canAuthorizeGuard: false,
        };
      }
      if (g?.status === "permission_denied") {
        return {
          kind: "guard_permission_denied",
          tone: "warning",
          text: "guard 日志权限被拒（EACCES），不扩权、不补发；本机内核等级照常刷新。",
          canAuthorizeGuard: false,
        };
      }
      if (g?.status === "connected" || g?.status === "ready") {
        const mem0 = g.byResource?.memory?.[0];
        if (mem0 && !mem0.delivery?.overallSuccess) {
          const zReason = mem0.delivery?.channels?.zongban?.reason;
          return {
            kind: "guard_partial_delivery",
            tone: "warning",
            text:
              zReason === "no_active_sender_terminal"
                ? "guard 桌面已展示（不代表已读），总办未送达（无活跃发送终端），插件不补发。"
                : "guard 最近事件未确认双渠道送达（未知/未收不算成功），请展开联动核对。",
            canAuthorizeGuard: false,
          };
        }
        return {
          kind: "guard_connected",
          tone: "success",
          text: "guard 唯一主发只读联动已接入 · 本插件零自动补发。",
          canAuthorizeGuard: false,
        };
      }
    }

    if (this.config.coordination.mode === COORDINATION_MODES.LOCAL_PRIMARY) {
      return {
        kind: "local_primary",
        tone: this.config.coordination.standaloneAutoPushLocked ? "neutral" : "warning",
        text: this.config.coordination.standaloneAutoPushLocked
          ? "独立审阅模式（真实推送已锁定 · 仅演练，防与 guard 重复）。"
          : "独立告警模式已解锁（切勿与外部 guard 同时主发）。",
        canAuthorizeGuard: false,
      };
    }

    return {
      kind: "observe_only",
      tone: "neutral",
      text: "仅观察静音模式 · 底栏持续反映 macOS 内核压力等级。",
      canAuthorizeGuard: false,
    };
  }

  _buildHumanAndAgentSummaries() {
    const s = this.latestSample;
    const g = this.latestGuardState;
    const stale = this.isSampleStale();
    const topRss = s?.processRss?.topByRss?.[0] || null;
    const topGrower = s?.processRss?.topGrowers?.[0] || null;
    const memEvents = g?.byResource?.memory || [];
    const diskEvents = g?.byResource?.disk || [];
    const latestMemEvent = memEvents[0] || null;
    const latestDiskEvent = diskEvents[0] || null;

    let nextStep = s?.nextAction || "保持后台低开销监测；关闭侧栏后底栏每 10 秒刷新内核等级。";
    if (this.config.paused) {
      nextStep = "已暂停采样；恢复后立即重新获取本机 macOS 内核压力、CPU 归一与占用分布。";
    } else if (stale) {
      nextStep = "上次采样已过时（可能刚从休眠唤醒）；等待下一次 10 秒探针自动恢复。";
    } else if (
      latestMemEvent &&
      !latestMemEvent.delivery?.overallSuccess &&
      (latestMemEvent.delivery?.channels?.zongban?.reason === "no_active_sender_terminal" ||
        !latestMemEvent.delivery?.channels?.zongban?.hasMessageId)
    ) {
      nextStep =
        "外部 guard 桌面虽可能已展示（不代表已读），总办未确认收到；请核查发送终端并手动处理高占用任务（不补发）。";
    }

    const effectiveSeverity = this.config.paused
      ? "paused"
      : stale
        ? "stale"
        : s?.severity || SEVERITY.UNKNOWN;
    const effectiveLabel = this.config.paused
      ? STATUS_BAR_EXTRA_STATES.paused.label
      : stale
        ? STATUS_BAR_EXTRA_STATES.stale.label
        : s?.severityLabel || SEVERITY_META.unknown.label;
    const effectiveIcon = this.config.paused
      ? STATUS_BAR_EXTRA_STATES.paused.icon
      : stale
        ? STATUS_BAR_EXTRA_STATES.stale.icon
        : s?.severityIcon || SEVERITY_META.unknown.icon;
    const effectiveTone = this.config.paused
      ? STATUS_BAR_EXTRA_STATES.paused.tone
      : stale
        ? STATUS_BAR_EXTRA_STATES.stale.tone
        : s?.tone || SEVERITY_META.unknown.tone;

    const topDriverSummary = topGrower
      ? `${topGrower.name}（${topGrower.categoryLabel} ${formatSignedDeltaBytes(topGrower.deltaRssBytes)}）`
      : topRss
        ? `${topRss.name}（${topRss.categoryLabel} ${formatBytes(topRss.subtreeRssBytes)}）`
        : "暂无进程数据";

    const singleStatusBanner = this._computeSingleStatusBanner();

    const humanSummary = {
      level: effectiveLabel,
      severity: effectiveSeverity,
      icon: effectiveIcon,
      tone: effectiveTone,
      stale,
      hostName: this.hostName || s?.hostName || null,
      kernelLabel: s?.pressure?.kernelLabel || "未知",
      sampleTimestamp: this.lastValidSampleAt ?? s?.timestamp ?? null,
      lastValidSampleAt: this.lastValidSampleAt,
      probeMode: s?.probeMode || null,
      sourceSummary: singleStatusBanner.text,
      topGrowerSummary: topDriverSummary,
      nextStep,
    };

    const serializeAgentEvent = (ev) => ({
      dedupId: ev.eventId,
      eventId: ev.eventId,
      resource: ev.resource,
      episodeId: ev.episodeId,
      seq: ev.seq,
      source: ev.source,
      phase: ev.phase,
      severity: ev.severity,
      isRecovered: ev.isRecovered,
      lastUpdatedTs: ev.lastUpdatedTs,
      receiptCount: ev.receiptCount,
      retryCount: ev.retryCount,
      overallStatus: ev.delivery?.overallStatus || "unknown",
      overallSuccess: Boolean(ev.delivery?.overallSuccess),
      isTriageCooldown: Boolean(ev.delivery?.isTriageCooldown),
      hasUnknownValues: Boolean(ev.hasUnknownValues),
      backgroundAttempt: ev.delivery?.backgroundAttempt || {
        attempted: false,
        attemptCount: null,
      },
      channels: {
        desktop: {
          status: ev.delivery?.channels?.desktop?.status || "unknown",
          isSuccess: Boolean(ev.delivery?.channels?.desktop?.isSuccess),
          humanReadConfirmed: false,
          note: ev.delivery?.channels?.desktop?.note || "桌面已展示不代表本人已读",
        },
        zongban: {
          status: ev.delivery?.channels?.zongban?.status || "unknown",
          reason: ev.delivery?.channels?.zongban?.reason || null,
          messageId: ev.delivery?.channels?.zongban?.messageId || null,
          hasMessageId: Boolean(ev.delivery?.channels?.zongban?.hasMessageId),
          isSuccess: Boolean(ev.delivery?.channels?.zongban?.isSuccess),
          note: ev.delivery?.channels?.zongban?.note || "未知不可算成功",
        },
      },
    });

    const facts = {
      systemKernelState: {
        factDomain: "local_macos_kernel_pressure",
        source: "sysctl:kern.memorystatus_vm_pressure_level",
        supported: s?.supported ?? null,
        kernelLevel: s?.pressure?.kernelLevel ?? null,
        kernelLabel: s?.pressure?.kernelLabel || "未知",
        severity: s?.severity || SEVERITY.UNKNOWN,
        severityLabel: s?.severityLabel || "未知",
        paused: Boolean(this.config.paused),
        stale,
        sampleTimestamp: this.lastValidSampleAt ?? s?.timestamp ?? null,
        neverImpersonatedByFreePct: true,
      },
      localState: {
        factDomain: "local_machine_readonly",
        source: "local_readonly_sampler",
        hostName: this.hostName || s?.hostName || null,
        lastValidSampleAt: this.lastValidSampleAt,
        supported: s?.supported ?? null,
        severity: s?.severity || SEVERITY.UNKNOWN,
        severityLabel: s?.severityLabel || "未知",
        kernelLevel: s?.pressure?.kernelLevel ?? null,
        freePercent: s?.pressure?.freePercent ?? null,
        physicalUsedEstimateBytes: s?.physical?.physicalUsedEstimateBytes ?? null,
        physicalTotalBytes: s?.physical?.totalBytes ?? null,
        physicalUsedPercent: s?.physical?.usedPercent ?? null,
        usedFormula: s?.physical?.usedFormula ?? null,
        cpuNormalizedPercent: s?.cpu?.normalizedPercent ?? null,
        cpuLogicalCores: s?.cpu?.logicalCpuCount ?? null,
        cpuSeverity: s?.cpu?.severity ?? SEVERITY.UNKNOWN,
        compressedBytes: s?.compression?.compressedBytes ?? null,
        compressedDeltaBytes: s?.compression?.deltaBytes ?? null,
        swapUsedBytes: s?.swap?.usedBytes ?? null,
        swapTotalBytes: s?.swap?.totalBytes ?? null,
        swapUsedPercent: s?.swap?.usedPercent ?? null,
        swapDeltaBytes: s?.swap?.deltaBytes ?? null,
        totalEstimatedRssBytes: s?.processRss?.totalEstimatedRssBytes ?? null,
        topByRss: (s?.processRss?.topByRss || []).slice(0, 3).map((n) => ({
          pid: n.pid,
          name: n.name,
          category: n.category,
          subtreeRssBytes: n.subtreeRssBytes,
          deltaRssBytes: n.deltaRssBytes,
        })),
        topByCpu: (s?.processCpu?.topByCpu || []).slice(0, 3).map((n) => ({
          pid: n.pid,
          name: n.name,
          category: n.category,
          subtreeCpuNormPct: n.subtreeCpuNormPct,
        })),
        topGrower: topGrower
          ? {
              pid: topGrower.pid,
              name: topGrower.name,
              category: topGrower.category,
              deltaRssBytes: topGrower.deltaRssBytes,
              subtreeRssBytes: topGrower.subtreeRssBytes,
            }
          : null,
        nextStep,
      },
      externalGuardFacts: {
        factDomain: "external_guard_readonly",
        source: "resource-guard",
        separateFromKernelPressure: true,
        contractStatus: GUARD_CONTRACT_STATUS.CODE,
        contractLabel: GUARD_CONTRACT_STATUS.LABEL,
        fixedPathDisplay: GUARD_CONTRACT_STATUS.FIXED_DISPLAY_PATH,
        adapterStatus: g?.status || "disabled",
        adapterStatusLabel: g?.statusLabel || "联动未启用",
        isConnected: Boolean(g?.isConnected),
        authorizedByUser: Boolean(this.config.coordination.guardReadAuthorized),
        latestMemoryEvent: latestMemEvent ? serializeAgentEvent(latestMemEvent) : null,
        latestDiskEvent: latestDiskEvent ? serializeAgentEvent(latestDiskEvent) : null,
        memoryEventCount: memEvents.length,
        diskEventCount: diskEvents.length,
        latencyProfile: GUARD_LATENCY_PROFILE,
      },
      fleetCoexistence: FLEET_COEXISTENCE_NOTE,
    };

    const agentReadableSummary = {
      schemaVersion: "0.1.2-rc.5", // Stable agent summary schema, independent of the display version.
      pluginId: PLUGIN_ID,
      pluginName: PLUGIN_NAME,
      hostName: this.hostName || s?.hostName || null,
      lastValidSampleAt: this.lastValidSampleAt,
      unknownNeverCountsAsSuccess: true,
      desktopShownNeverImpliesHumanRead: true,
      simulatedVisibleNeverImpliesHumanSaw: true,
      systemLevelStrictKernelOnly: true,
      coordinationMode: this.config.coordination.mode,
      standaloneAutoPushLocked: Boolean(this.config.coordination.standaloneAutoPushLocked),
      migratedFromLegacyStandalone: this.migrationInfo.migratedFromLegacyStandalone,
      openPanelCommand: {
        id: OPEN_PANEL_COMMAND_ID,
        registered: this.commandRegistered,
        lastResult: this.lastOpenPanelResult,
      },
      statusBar: this.lastStatusBarPayload,
      systemKernelState: facts.systemKernelState,
      localState: facts.localState,
      externalGuardFacts: {
        ...facts.externalGuardFacts,
        memoryEvents: memEvents.slice(0, 10).map(serializeAgentEvent),
        diskEvents: diskEvents.slice(0, 10).map(serializeAgentEvent),
      },
    };

    return { humanSummary, singleStatusBanner, facts, agentReadableSummary };
  }

  _composeStatusBarPayload() {
    const icon = STATUS_BAR_ICON;
    let text = `内存 ${STATUS_BAR_EXTRA_STATES.init.label}`;
    let tone = STATUS_BAR_EXTRA_STATES.init.tone;
    let stateCode = "init";
    let tooltip = "内存 初始化中 · CPU 待基线\n状态：等待首次采样";

    if (this.config.paused) {
      stateCode = "paused";
      text = `内存 ${STATUS_BAR_EXTRA_STATES.paused.label}`;
      tone = STATUS_BAR_EXTRA_STATES.paused.tone;
      tooltip = "内存 已暂停 · CPU 已停采\n状态：采样已暂停（时间戳冻结）";
    } else if (this.isSampleStale()) {
      stateCode = "stale";
      text = `内存 ${STATUS_BAR_EXTRA_STATES.stale.label}`;
      tone = STATUS_BAR_EXTRA_STATES.stale.tone;
      const ageSec = Math.max(0, Math.round((this.now() - this.lastValidSampleAt) / 1000));
      const pctStr =
        this.latestSample?.physical?.usedPercent !== null &&
        this.latestSample?.physical?.usedPercent !== undefined
          ? `${Math.round(this.latestSample.physical.usedPercent)}%`
          : "--%";
      tooltip = `内存 ${pctStr} · CPU 过时\n状态：已过时（${ageSec}s 未刷新）`;
    } else if (this.latestSample) {
      const s = this.latestSample;
      const sevMeta = SEVERITY_META[s.severity] || SEVERITY_META.unknown;
      stateCode = s.severity;
      tone = sevMeta.tone;
      text = `内存 ${sevMeta.shortLabel}`;

      const pctStr =
        s.physical?.usedPercent !== null && s.physical?.usedPercent !== undefined
          ? `${Math.round(s.physical.usedPercent)}%`
          : "--%";
      const gibStr =
        s.physical?.physicalUsedEstimateBytes !== null &&
        s.physical?.physicalUsedEstimateBytes !== undefined &&
        s.physical?.totalBytes !== null &&
        s.physical?.totalBytes !== undefined &&
        s.physical.totalBytes > 0
          ? ` (${(s.physical.physicalUsedEstimateBytes / (1024 ** 3)).toFixed(1)}/${Math.round(s.physical.totalBytes / (1024 ** 3))}G)`
          : "";
      const cpuStr =
        s.cpu?.valid && s.cpu?.normalizedPercent !== null && s.cpu?.normalizedPercent !== undefined
          ? `${Math.round(s.cpu.normalizedPercent)}%`
          : s.cpu?.reasonCode === "first_frame_baseline"
            ? "待2次"
            : "缺数";

      let reason = s.pressure?.kernelLabel || "内核未知";
      if (s.pressure?.kernelLevel === 1) reason = "内核平稳";
      else if (s.pressure?.kernelLevel === 2) reason = "内核偏高";
      else if (s.pressure?.kernelLevel === 4) reason = "内核严重";
      else if (s.supported === false) reason = "非macOS";

      const swapGiB =
        s.swap?.usedBytes !== null && s.swap?.usedBytes !== undefined
          ? s.swap.usedBytes / (1024 ** 3)
          : 0;
      if ((s.severity === SEVERITY.WARNING || s.severity === SEVERITY.DANGER) && swapGiB >= 4) {
        reason += `·交换${swapGiB.toFixed(1)}G`;
      } else if (this.lastOpenPanelResult && !this.lastOpenPanelResult.ok) {
        reason = "面板未打开";
      }

      tooltip = `内存 ${pctStr}${gibStr} · CPU ${cpuStr}\n状态：${sevMeta.shortLabel}（${reason}）`;
    }

    return {
      id: "memory",
      icon,
      text,
      tone,
      tooltip,
      stateCode,
    };
  }

  async _updateStatusBar(options = {}) {
    const force = Boolean(options.force);
    const payload = this._composeStatusBarPayload();
    const dedupKey = JSON.stringify({
      icon: payload.icon,
      text: payload.text,
      tone: payload.tone,
      tooltip: payload.tooltip,
    });

    this.lastStatusBarPayload = payload;
    this.lastTiming.statusBarCallStartedAt = this.now();

    if (!force && dedupKey === this.lastStatusBarPayloadKey) {
      this.statusBarDedupSkippedCount += 1;
      this.lastTiming.statusBarUpdatedAt = this.lastTiming.statusBarCallStartedAt;
      this.lastTiming.statusBarUpdateDurationMs = 0;
      this.lastTiming.statusBarDeduplicated = true;
      return { updated: false, deduplicated: true, payload };
    }

    try {
      await this._hostCall("statusBar.update", {
        id: payload.id,
        icon: payload.icon,
        text: payload.text,
        tone: payload.tone,
        tooltip: payload.tooltip,
      });
      this.lastStatusBarPayloadKey = dedupKey;
      this.statusBarUpdateCount += 1;
      this.lastTiming.statusBarUpdatedAt = this.now();
      this.lastTiming.statusBarUpdateDurationMs = Math.max(
        0,
        this.lastTiming.statusBarUpdatedAt - this.lastTiming.statusBarCallStartedAt,
      );
      this.lastTiming.statusBarDeduplicated = false;
      return { updated: true, deduplicated: false, payload };
    } catch {
      this.statusBarErrors += 1;
      this.lastTiming.statusBarUpdatedAt = this.now();
      this.lastTiming.statusBarUpdateDurationMs = Math.max(
        0,
        this.lastTiming.statusBarUpdatedAt - this.lastTiming.statusBarCallStartedAt,
      );
      this.lastTiming.statusBarDeduplicated = false;
      return { updated: false, deduplicated: false, error: true, payload };
    }
  }

  async checkStalenessAndUpdateStatusBar() {
    return this._updateStatusBar();
  }

  async handleOpenPanelCommand() {
    const result = await openPluginPanel({
      orca: this.orca,
      cliRunner: this.openPanelCliRunner,
      allowCliFallback: this.allowCliFallback,
      hostSupportsPanelsOpen: this.hostSupportsPanelsOpen,
      pluginKey: this.pluginKey,
      now: this.now,
    });
    this.lastOpenPanelResult = {
      ...result,
      at: this.now(),
    };
    if (!result.ok) {
      await this._updateStatusBar({ force: true });
      this._safePostToPanels("snapshot", this.getWireSnapshot({ bumpSeq: true }));
    }
    return this.lastOpenPanelResult;
  }

  _registerCommands() {
    if (!this.orca?.commands || typeof this.orca.commands.register !== "function") {
      this.commandRegistered = false;
      return;
    }
    try {
      const disposable = this.orca.commands.register(OPEN_PANEL_COMMAND_ID, async () => {
        return this.handleOpenPanelCommand();
      });
      this.commandDisposable = disposable || null;
      this.commandRegistered = true;
    } catch {
      this.commandRegistered = false;
    }
  }

  _recordWireMeasurement(kind, bytes) {
    const prev = this.wireTelemetry.peakBytesByType[kind] || 0;
    if (bytes > prev) this.wireTelemetry.peakBytesByType[kind] = bytes;
    if (bytes > this.wireTelemetry.globalMaxBytes) {
      this.wireTelemetry.globalMaxBytes = bytes;
    }
    if (kind === "post:snapshot" || kind === "resp:state.getSnapshot") {
      this.lastPayloadBytes = bytes;
    }
  }

  _safePostToPanels(event, payload) {
    if (!this.orca?.panels || typeof this.orca.panels.post !== "function") {
      return false;
    }
    try {
      const wireBytes = measurePostEnvelopeBytes(event, payload);
      this._recordWireMeasurement(`post:${event}`, wireBytes);
      if (wireBytes > IPC_WIRE_BUDGET.MAX_MESSAGE_BYTES) {
        this.wireTelemetry.droppedOverBudgetCount += 1;
        this.panelPostErrors += 1;
        return false;
      }
      const result = this.orca.panels.post(event, payload);
      if (result && typeof result.catch === "function") {
        result.catch(() => {
          this.panelPostErrors += 1;
        });
      }
      this.lastTiming.panelPostedAt = this.now();
      return true;
    } catch {
      this.panelPostErrors += 1;
      return false;
    }
  }

  _hasForbiddenPathKey(obj) {
    if (!obj || typeof obj !== "object") return false;
    for (const k of Object.keys(obj)) {
      if (FORBIDDEN_PATH_KEYS.has(k)) return true;
    }
    return false;
  }

  _registerPanelHandlers() {
    if (!this.orca?.panels || typeof this.orca.panels.handle !== "function") {
      return;
    }

    const awaitWithAbort = (promise, signal) => {
      if (!promise) return Promise.resolve();
      if (!signal) return promise;
      if (signal.aborted) return Promise.resolve();
      return Promise.race([
        promise,
        new Promise((resolve) => {
          signal.addEventListener("abort", () => resolve(), { once: true });
        }),
      ]);
    };

    const wrap = (name, fn) => {
      this.orca.panels.handle(name, async (input, ctx = {}) => {
        if (ctx?.signal?.aborted) {
          return { ok: false, error: "aborted" };
        }
        if (this._initReadyPromise) {
          await awaitWithAbort(this._initReadyPromise, ctx?.signal);
          if (ctx?.signal?.aborted) {
            return { ok: false, error: "aborted" };
          }
        }
        // Piggyback lease renewal on existing active panel RPCs (zero extra requests when active!)
        if (name !== "panel.visibility") {
          const touchEpoch = typeof input?.panelEpoch === "string" ? input.panelEpoch : null;
          const touchPid = ctx?.panel?.id || touchEpoch || null;
          if (touchPid) {
            this._touchOpenPanel(touchPid, { nowMs: this.now(), panelEpoch: touchEpoch });
          }
        }
        const rawRes = await fn(input || {}, ctx || {});
        if (ctx?.signal?.aborted) {
          return { ok: false, error: "aborted" };
        }
        const strictRes = toStrictJsonValue(rawRes);
        try {
          const respBytes = measureResponseEnvelopeBytes(name, strictRes);
          this._recordWireMeasurement(`resp:${name}`, respBytes);
        } catch {
          // Ignore telemetry error
        }
        return strictRes;
      });
    };

    wrap("state.getSnapshot", async (input, ctx) => {
      const panelEpoch = typeof input?.panelEpoch === "string" ? input.panelEpoch : null;
      const panelId = ctx?.panel?.id || panelEpoch || "__default__";
      const explicitVisible = input?.visible;
      if (explicitVisible === true) {
        this.setPanelOpen(true, panelId, {
          visibilitySeq: input?.visibilitySeq,
          panelEpoch,
        });
      }
      // If panel is mounted while visible AND no cached sample exists yet, run fast Phase 1 bootstrap
      // (hostname + physical memory only) and kick off Phase 2 asynchronously.
      // If panel is mounted while hidden (`visible === false`), return cached snapshot immediately without waking slow samplers!
      if (!this.latestSample && !this.config.paused && !this.stopped && explicitVisible !== false) {
        await awaitWithAbort(this.runFastBootstrapIfNeeded(), ctx?.signal);
        if (!ctx?.signal?.aborted) {
          this._triggerBackgroundFullRefresh({ reason: "cold_get_snapshot" });
        }
      }
      const snapshot = this.getWireSnapshot({ bumpSeq: false, panelEpoch });
      return {
        ok: true,
        protocolVersion: IPC_WIRE_BUDGET.PROTOCOL_VERSION,
        snapshotSeq: snapshot.snapshotSeq,
        panelId,
        panelEpoch,
        snapshot,
      };
    });

    wrap("details.getCategoryPage", async (input) => {
      return this.getCategoryDetailPage(input);
    });

    wrap("details.getItemChunk", async (input) => {
      return this.getDetailItemChunk(input);
    });

    wrap("history.getRssAt", async (input) => {
      return this.getBoundedHistoryRssAt(input);
    });

    wrap("history.getPage", async (input) => {
      return this.getBoundedHistoryPage(input);
    });

    wrap("panel.visibility", async (input, ctx) => {
      const visible = Boolean(input?.visible);
      const panelEpoch = typeof input?.panelEpoch === "string" ? input.panelEpoch : null;
      const panelId = ctx?.panel?.id || panelEpoch || "__default__";
      const visOutcome = this.setPanelOpen(visible, panelId, {
        visibilitySeq: input?.visibilitySeq,
        panelEpoch,
        unloading: Boolean(input?.unloading),
      });

      if (!visOutcome.applied) {
        return {
          ok: true,
          panelOpen: this.panelOpen,
          panelId,
          panelEpoch,
          staleVisibilityIgnored: true,
          snapshotSeq: this.snapshotSeq,
        };
      }

      if (!visible) {
        return {
          ok: true,
          panelOpen: this.panelOpen,
          panelId,
          panelEpoch,
          snapshotSeq: this.snapshotSeq,
        };
      }

      // Lightweight piggybacked lease acknowledgment from a passively watched visible panel:
      // already refreshed `lastSeenAt` above; no need to resend a full 14 KiB snapshot or wake extra scans!
      if (input?.leaseAck === true) {
        return {
          ok: true,
          panelOpen: this.panelOpen,
          panelId,
          panelEpoch,
          leaseAcked: true,
          snapshotSeq: this.snapshotSeq,
        };
      }

      if (!this.config.paused && !this.stopped) {
        if (!this.latestSample) {
          await awaitWithAbort(this.runFastBootstrapIfNeeded(), ctx?.signal);
          if (!ctx?.signal?.aborted) {
            this._triggerBackgroundFullRefresh({ reason: "panel_open_cold" });
          }
        } else {
          // Warm reopen / pre-sampled / expired cache: return cached original value + original
          // timestamp IMMEDIATELY, and refresh asynchronously single-flight in the background!
          const ageSinceFull =
            this.lastFullSampleAt === null ? Infinity : this.now() - this.lastFullSampleAt;
          const latestWasFast =
            this.latestSample?.probeMode === "fast_kernel" ||
            this.latestSample?.probeMode === "fast_bootstrap";
          if (latestWasFast || ageSinceFull >= this.config.intervalMs || this.isSampleStale()) {
            this._triggerBackgroundFullRefresh({ reason: "panel_reopen" });
          }
        }
      }
      const snapshot = this.getWireSnapshot({ bumpSeq: false, panelEpoch });
      return {
        ok: true,
        panelOpen: this.panelOpen,
        panelId,
        panelEpoch,
        snapshotSeq: snapshot.snapshotSeq,
        snapshot,
      };
    });

    wrap("sampling.refreshNow", async (input) => {
      const panelEpoch = typeof input?.panelEpoch === "string" ? input.panelEpoch : null;
      if (this.config.paused) {
        const snapshot = this.getWireSnapshot({ bumpSeq: false, panelEpoch });
        return {
          ok: true,
          skipped: true,
          reason: "paused",
          snapshot,
        };
      }
      const tickRes = await this.runSampleTick({ manual: true, forceFull: true });
      const snapshot = this.getWireSnapshot({ bumpSeq: false, panelEpoch });
      return {
        ok: true,
        skipped: Boolean(tickRes?.skipped),
        reason: tickRes?.reason || null,
        snapshot,
      };
    });

    wrap("sampling.setPaused", async (input) => {
      const paused = Boolean(input?.paused);
      const panelEpoch = typeof input?.panelEpoch === "string" ? input.panelEpoch : null;
      await this.setPaused(paused);
      return {
        ok: true,
        paused: this.config.paused,
        snapshot: this.getWireSnapshot({ bumpSeq: false, panelEpoch }),
      };
    });

    wrap("config.update", async (input) => {
      const patch = input?.patch || input || {};
      const panelEpoch = typeof input?.panelEpoch === "string" ? input.panelEpoch : null;
      if (this._hasForbiddenPathKey(patch) || this._hasForbiddenPathKey(patch?.coordination)) {
        return {
          ok: false,
          error: "arbitrary_path_forbidden",
          message: "安全限制：仅允许受授权的固定匿名日志路径，拒绝接受任意路径参数。",
        };
      }
      const res = await this.updateConfig(patch);
      return {
        ok: Boolean(res?.ok),
        persisted: Boolean(res?.persisted),
        ...(res?.error ? { error: res.error } : {}),
        ...(res?.persistedStateMayBeStale ? { persistedStateMayBeStale: true, warning: res.warning } : {}),
        config: this.config,
        snapshot: this.getWireSnapshot({ bumpSeq: false, panelEpoch }),
      };
    });

    wrap("coordination.update", async (input) => {
      const panelEpoch = typeof input?.panelEpoch === "string" ? input.panelEpoch : null;
      if (this._hasForbiddenPathKey(input)) {
        return {
          ok: false,
          error: "arbitrary_path_forbidden",
          message: "安全限制：仅允许受授权的固定匿名日志路径，拒绝接受任意路径参数。",
        };
      }
      const nextCoord = {
        ...this.config.coordination,
        ...(input || {}),
      };
      if (input?.standaloneAutoPushLocked === false && input?.confirmNoExternalGuardDuplicate !== true) {
        nextCoord.standaloneAutoPushLocked = true;
      }
      const res = await this.updateConfig({ coordination: nextCoord });
      return {
        ok: Boolean(res?.ok),
        persisted: Boolean(res?.persisted),
        ...(res?.error ? { error: res.error } : {}),
        ...(res?.persistedStateMayBeStale ? { persistedStateMayBeStale: true, warning: res.warning } : {}),
        config: this.config,
        snapshot: this.getWireSnapshot({ bumpSeq: false, panelEpoch }),
      };
    });

    wrap("guard.refreshNow", async (input) => {
      const panelEpoch = typeof input?.panelEpoch === "string" ? input.panelEpoch : null;
      const staleReply = () => {
        const g = this.latestGuardState;
        return {
          ok: false,
          stale: true,
          discarded: true,
          error: "guard_poll_superseded",
          guardSummary: g
            ? {
                status: g.status,
                statusLabel: g.statusLabel,
                totalUniqueEvents: g.mergeStats?.totalUniqueEvents ?? 0,
              }
            : null,
          snapshot: this.getWireSnapshot({ bumpSeq: false, panelEpoch }),
        };
      };
      const batch = await this._pollGuardLogBatch();
      if (batch.stale || !this._isGuardBatchCurrent(batch.gen, batch.pollSeq, batch.authorizedByUser)) {
        return staleReply();
      }
      await this._persistGuardEvents();
      if (!this._isGuardBatchCurrent(batch.gen, batch.pollSeq, batch.authorizedByUser)) {
        return staleReply();
      }
      await this._updateStatusBar();
      if (!this._isGuardBatchCurrent(batch.gen, batch.pollSeq, batch.authorizedByUser)) {
        return staleReply();
      }
      const snapshot = this.getWireSnapshot({ bumpSeq: true, panelEpoch });
      this._safePostToPanels("snapshot", snapshot);
      const g = this.latestGuardState;
      return {
        ok: true,
        guardSummary: g
          ? {
              status: g.status,
              statusLabel: g.statusLabel,
              totalUniqueEvents: g.mergeStats?.totalUniqueEvents ?? 0,
            }
          : null,
        snapshot,
      };
    });

    wrap("standalone.simulateDryRun", async (input) => {
      const panelEpoch = typeof input?.panelEpoch === "string" ? input.panelEpoch : null;
      const simulation = this.notifications.simulateStandaloneDryRun(
        this.latestSample,
        this.config,
      );
      return {
        ok: true,
        simulation,
        snapshot: this.getWireSnapshot({ bumpSeq: false, panelEpoch }),
      };
    });

    wrap("notifications.test", async (input) => {
      const panelEpoch = typeof input?.panelEpoch === "string" ? input.panelEpoch : null;
      if (input?.dryRun === true) {
        const simulation = this.notifications.simulateStandaloneDryRun(
          this.latestSample,
          this.config,
        );
        return {
          ok: true,
          dryRun: true,
          delivered: false,
          simulation,
          snapshot: this.getWireSnapshot({ bumpSeq: false, panelEpoch }),
        };
      }
      const result = await this.notifications.sendTestNotification(this.config);
      await this._persistAlertAndLogs();
      await this._updateStatusBar();
      const snapshot = this.getWireSnapshot({ bumpSeq: true, panelEpoch });
      this._safePostToPanels("snapshot", snapshot);
      return {
        ok: true,
        delivered: result.delivered,
        outcome: result.outcome,
        entry: result.entry,
        snapshot,
      };
    });

    wrap("notifications.clearHistory", async (input) => {
      const panelEpoch = typeof input?.panelEpoch === "string" ? input.panelEpoch : null;
      this.notifications.clearHistory();
      await this._persistAlertAndLogs();
      await this._updateStatusBar();
      const snapshot = this.getWireSnapshot({ bumpSeq: true, panelEpoch });
      this._safePostToPanels("snapshot", snapshot);
      return { ok: true, snapshot };
    });

    wrap("diagnostics.exportSpec", async () => {
      return {
        ok: true,
        spec: this.getCoordinationContractSpec({ compact: true }),
      };
    });
  }

  getCoordinationContractSpec({ compact = false } = {}) {
    const base = {
      schemaVersion: SCHEMA_VERSION,
      pluginId: PLUGIN_ID,
      pluginName: PLUGIN_NAME,
      pluginVersion: PLUGIN_VERSION,
      engines: { orca: CONTRACT_ENGINE },
      capabilities: [{ kind: "notifications:show" }, { kind: "storage:own" }],
      openPanelContract: {
        commandId: OPEN_PANEL_COMMAND_ID,
        panelId: PANEL_ID,
        cliFallback: `${ORCA_CLI_OPEN_PANEL_SPEC.bin} ${ORCA_CLI_OPEN_PANEL_SPEC.args.join(" ")}`,
        requiresWorkspaceWrite: false,
        triggeredByUserClickOnly: true,
      },
      externalBridgeStatus: EXTERNAL_BRIDGE_STATUS,
      guardContract: {
        status: GUARD_CONTRACT_STATUS,
        defaultMode: COORDINATION_MODES.EXTERNAL_PRIMARY_SILENT,
        firstStartReadsFile: false,
        eventIdFormat: "guard.v1:<memory|disk>:<episode_id>:<seq>",
        fixedReadOnlyPath: GUARD_CONTRACT_STATUS.FIXED_DISPLAY_PATH,
        allowedFields: ["event_id", "resource", "phase", "severity", "ts", "source", "delivery"],
        dualChannelRules: {
          desktop: "桌面展示/提交绝不代表本人已读（humanReadConfirmed 恒为 false）。",
          zongban:
            "总办需明确送达状态且含有效匿名消息 ID 才可算成功；not_received、no_active_sender_terminal、缺少消息 ID 或未知状态均不可算成功。",
          noFallbackPush:
            "联动模式下绝不并行从本地阈值推送，遇未送达/失败/未知/重试/缺授权/缺文件绝不自行补发。",
        },
        triageCooldownNote: REFERENCE_THRESHOLDS_SPEC.triageCooldownNote,
      },
      activeCoordination: { ...this.config.coordination },
      migrationInfo: { ...this.migrationInfo },
      privacyGuarantee:
        "不含进程命令行参数、环境变量、路径正文、系统崩溃日志、终端输出、账号或设备标识。",
    };
    if (compact) {
      return base;
    }
    const { agentReadableSummary } = this._buildHumanAndAgentSummaries();
    return {
      ...base,
      latencyProfile: GUARD_LATENCY_PROFILE,
      fleetCoexistence: FLEET_COEXISTENCE_NOTE,
      referenceThresholds: REFERENCE_THRESHOLDS_SPEC,
      agentReadableSummary,
    };
  }

  async _loadPersistedState() {
    const [
      savedConfig,
      savedAlertState,
      savedHistory,
      savedNotificationLog,
      savedGuardEvents,
      savedIntraday,
      savedCategoryTrends,
    ] = await Promise.all([
      this._storageGet(STORAGE_KEYS.CONFIG),
      this._storageGet(STORAGE_KEYS.ALERT_STATE),
      this._storageGet(STORAGE_KEYS.HISTORY),
      this._storageGet(STORAGE_KEYS.NOTIFICATION_LOG),
      this._storageGet(STORAGE_KEYS.GUARD_EVENTS),
      this._storageGet(STORAGE_KEYS.INTRADAY),
      this._storageGet(STORAGE_KEYS.CATEGORY_TRENDS),
    ]);

    const { config, migratedFromLegacyStandalone, migrationReason } =
      sanitizeConfigWithMigration(savedConfig);
    this.config = config;
    this.migrationInfo = { migratedFromLegacyStandalone, migrationReason };

    this.notifications.rehydrate(savedAlertState, savedNotificationLog);
    this.guardAdapter.rehydrate(savedGuardEvents);

    const todayKey = getLocalDayInfo(this.now(), this.tzOffsetMinutes).dayKey;
    this.intradayState = sanitizeIntradayState(savedIntraday, todayKey);
    const rehydratedBuckets = Object.keys(this.intradayState.buckets || {}).length;
    this.rehydratedBucketCount = rehydratedBuckets;

    this.pendingRestartIntradayGap = Boolean(
      savedIntraday &&
        savedIntraday.dayKey === todayKey &&
        this.intradayState.lastRecordedTs !== null,
    );

    if (migratedFromLegacyStandalone) {
      this.notifications.recordLegacyMigration(migrationReason);
      await Promise.all([this._persistConfig(), this._persistAlertAndLogs()]);
    }

    if (Array.isArray(savedHistory)) {
      this.history = savedHistory
        .filter((item) => item && typeof item === "object" && typeof item.timestamp === "number")
        .slice(-LIMITS.MAX_HISTORY_SAMPLES)
        .map((item) => {
          // STRICT LEGACY CPU ISOLATION: strip persisted CPU unless explicitly tagged `os_cpus_times_delta`
          if (item.cpuSource !== CPU_SAMPLE_SOURCE) {
            return {
              ...item,
              cpuSource: null,
              cpuNormalizedPercent: null,
              cpuGapBreak: true,
            };
          }
          return item;
        });
      this.rehydratedHistoryCount = this.history.length;
      if (this.history.length > 0) {
        this.pendingRestartHistoryGap = true;
      }
    }
    // Never carry os.cpus() baseline across restarts; enforce clean post-restart CPU gap break
    this.prevCpuTimesSnapshot = null;
    this.pendingCpuTrendGap = true;

    if (
      savedCategoryTrends &&
      typeof savedCategoryTrends === "object" &&
      savedCategoryTrends.dayKey === todayKey &&
      savedCategoryTrends.trends &&
      typeof savedCategoryTrends.trends === "object"
    ) {
      const cleanTrends = {};
      for (const [catId, arr] of Object.entries(savedCategoryTrends.trends)) {
        if (!Array.isArray(arr)) continue;
        cleanTrends[catId] = arr
          .filter((pt) => pt && typeof pt === "object" && typeof pt.ts === "number")
          .slice(-LIMITS.MAX_CATEGORY_TREND_POINTS);
      }
      this.categoryTrends = cleanTrends;
      if (Object.keys(cleanTrends).length > 0) {
        this.pendingRestartCategoryGap = true;
      }
    }

    this.rehydratedFromStorage = Boolean(
      rehydratedBuckets > 0 || this.rehydratedHistoryCount > 0,
    );
  }

  async _persistConfig() {
    return this._storageSet(STORAGE_KEYS.CONFIG, this.config);
  }

  async _persistAlertAndLogs() {
    await Promise.all([
      this._storageSet(STORAGE_KEYS.ALERT_STATE, this.notifications.getPersistedState()),
      this._storageSet(
        STORAGE_KEYS.NOTIFICATION_LOG,
        this.notifications.history.slice(-LIMITS.MAX_NOTIFICATION_HISTORY),
      ),
    ]);
  }

  async _persistGuardEvents() {
    await this._storageSet(STORAGE_KEYS.GUARD_EVENTS, this.guardAdapter.getPersistedEvents());
  }

  async _persistHistory() {
    const compact = this.history.slice(-LIMITS.MAX_PERSISTED_SAMPLES);
    await this._storageSet(STORAGE_KEYS.HISTORY, compact);
  }

  async _persistIntraday() {
    await this._storageSet(STORAGE_KEYS.INTRADAY, this.intradayState);
  }

  async _persistCategoryTrends() {
    const todayKey = getLocalDayInfo(this.now(), this.tzOffsetMinutes).dayKey;
    await this._storageSet(STORAGE_KEYS.CATEGORY_TRENDS, {
      dayKey: todayKey,
      trends: this.categoryTrends,
    });
  }

  _appendHistoryPoint(evaluated) {
    const compactRss = buildCompactRssSnapshot(evaluated);
    if (compactRss) {
      this.rssHistorySnapshots.set(evaluated.timestamp, compactRss);
      const maxSnaps = LIMITS.MAX_RSS_HISTORY_SNAPSHOTS || 48;
      while (this.rssHistorySnapshots.size > maxSnaps) {
        const oldestKey = this.rssHistorySnapshots.keys().next().value;
        this.rssHistorySnapshots.delete(oldestKey);
      }
    }
    const point = toHistoryPoint(evaluated, { includeRssSnapshot: Boolean(compactRss) });
    if (this.pendingRestartHistoryGap) {
      point.sleepJump = true;
      this.pendingRestartHistoryGap = false;
    }
    this.history.push(point);
    if (this.history.length > LIMITS.MAX_HISTORY_SAMPLES) {
      this.history.splice(0, this.history.length - LIMITS.MAX_HISTORY_SAMPLES);
    }
  }

  _recordIntraday(evaluated) {
    this.intradayState = recordIntradaySample(this.intradayState, evaluated, {
      tzOffsetMinutes: this.tzOffsetMinutes,
      afterRestartGap: this.pendingRestartIntradayGap,
    });
    this.pendingRestartIntradayGap = false;
  }

  _recordCategoryTrends(evaluated) {
    const cats = evaluated?.processRss?.categories || [];
    const gap = Boolean(evaluated?.sleepJump) || this.pendingRestartCategoryGap;
    this.pendingRestartCategoryGap = false;
    for (const c of cats) {
      if (!this.categoryTrends[c.id]) {
        this.categoryTrends[c.id] = [];
      }
      this.categoryTrends[c.id].push({
        ts: evaluated.timestamp,
        rssBytes: c.rssBytes,
        gap,
      });
      if (this.categoryTrends[c.id].length > LIMITS.MAX_CATEGORY_TREND_POINTS) {
        this.categoryTrends[c.id].splice(
          0,
          this.categoryTrends[c.id].length - LIMITS.MAX_CATEGORY_TREND_POINTS,
        );
      }
    }
  }

  async start() {
    if (this.running) return;
    this.stopped = false;
    this.running = true;
    this.startedAt = this.now();

    this._registerCommands();
    this._registerPanelHandlers();

    const initWork = (async () => {
      await this._loadPersistedState();
      await this._pollGuardLog();
      await this._updateStatusBar({ force: true });
    })();
    this._initReadyPromise = initWork;
    try {
      await initWork;
    } finally {
      if (this._initReadyPromise === initWork) {
        this._initReadyPromise = null;
      }
    }

    if (this.autoStart && !this.config.paused && !this.stopped) {
      await this.runFastBootstrapIfNeeded();
      this._triggerBackgroundFullRefresh({ initial: true });
      this._scheduleNext();
    }
  }

  _getNextTickDelayMs() {
    this.pruneStalePanels();
    if (!this.panelOpen) {
      return this.config.fastProbeIntervalMs || this.config.intervalMs;
    }
    return this.config.intervalMs;
  }

  _scheduleNext() {
    if (this.stopped || !this.running || this.config.paused) return;
    if (this.timer) {
      clearTimeout(this.timer);
      this.timer = null;
    }
    this.timer = setTimeout(async () => {
      this.timer = null;
      if (this.stopped || !this.running || this.config.paused) return;
      await this.runSampleTick({ scheduled: true });
      this._scheduleNext();
    }, this._getNextTickDelayMs());
    this.timer.unref?.();
  }

  async setPaused(paused) {
    const nextPaused = Boolean(paused);
    this.config = sanitizeConfig({ ...this.config, paused: nextPaused });
    if (this.config.paused) {
      this.pausedAt = this.now();
      this.prevCpuTimesSnapshot = null;
      this.pendingCpuTrendGap = true;
      this.pendingPauseResumeCpuReset = true;
      if (this.timer) {
        clearTimeout(this.timer);
        this.timer = null;
      }
      this.sampler.abortActive();
    } else {
      this.pausedAt = null;
      this.prevCpuTimesSnapshot = null;
      this.pendingCpuTrendGap = true;
      this.pendingPauseResumeCpuReset = true;
      if (this.running && !this.stopped) {
        await this.runSampleTick({ resumed: true, forceFull: true });
        this._scheduleNext();
      }
    }
    await this._persistConfig();
    await this._updateStatusBar({ force: true });
    this._safePostToPanels("snapshot", this.getWireSnapshot({ bumpSeq: true }));
  }

  async updateConfig(patch) {
    const coordPatch =
      patch?.coordination && typeof patch.coordination === "object" ? patch.coordination : null;
    if (
      coordPatch &&
      Object.prototype.hasOwnProperty.call(coordPatch, "guardReadAuthorized") &&
      typeof coordPatch.guardReadAuthorized !== "boolean"
    ) {
      return {
        ok: false,
        persisted: false,
        error: "invalid_guard_read_authorized",
        config: this.config,
      };
    }

    const prevConfig = this.config;
    const prevMode = prevConfig.coordination.mode;
    const merged = {
      ...prevConfig,
      ...(patch || {}),
      thresholds: {
        ...prevConfig.thresholds,
        ...(patch?.thresholds || {}),
      },
      notifications: {
        ...prevConfig.notifications,
        ...(patch?.notifications || {}),
        ...(patch?.notifications?.cooldownMs !== undefined &&
        patch?.notifications?.criticalReminderIntervalMs === undefined
          ? { criticalReminderIntervalMs: patch.notifications.cooldownMs }
          : {}),
      },
      coordination: {
        ...prevConfig.coordination,
        ...(coordPatch || {}),
      },
      ui: {
        ...prevConfig.ui,
        ...(patch?.ui || {}),
      },
    };

    const wasPaused = prevConfig.paused;
    const nextConfig = sanitizeConfig(merged);
    const wasAuthorized = prevConfig.coordination.guardReadAuthorized === true;
    const willAuthorize = nextConfig.coordination.guardReadAuthorized === true;
    const nextModeCandidate = nextConfig.coordination.mode;

    if (wasAuthorized && !willAuthorize) {
      // Revocation unconditionally stops in-memory guard reads even if CONFIG persistence later fails.
      this._invalidateGuardInFlight();
    }

    const configPersisted = await this._storageSet(STORAGE_KEYS.CONFIG, nextConfig);
    if (!configPersisted) {
      if (wasAuthorized && !willAuthorize) {
        // Revocation write failed: ONLY flip in-memory read flag to false (never adopt sibling failed fields).
        this.config = {
          ...prevConfig,
          coordination: {
            ...prevConfig.coordination,
            guardReadAuthorized: false,
          },
        };
        this._invalidateGuardInFlight();
        const batch = await this._pollGuardLogBatch();
        if (!batch.stale && this._isGuardBatchCurrent(batch.gen, batch.pollSeq, false)) {
          await this._updateStatusBar();
          if (this._isGuardBatchCurrent(batch.gen, batch.pollSeq, false)) {
            this._safePostToPanels("snapshot", this.getWireSnapshot({ bumpSeq: true }));
          }
        }
        return {
          ok: false,
          persisted: false,
          error: "storage_write_failed",
          persistedStateMayBeStale: true,
          warning: "当前会话已停止读取日志，但配置写入失败，重启后可能残留旧授权。",
          config: this.config,
        };
      }
      if (!wasAuthorized && willAuthorize) {
        // Grant write failed: keep denied in memory, do not read guard log or adopt failed fields.
        this.config = prevConfig;
        return {
          ok: false,
          persisted: false,
          error: "storage_write_failed",
          persistedStateMayBeStale: false,
          config: this.config,
        };
      }
    }

    this.config = nextConfig;

    const nextMode = this.config.coordination.mode;
    const guardTransitioned = wasAuthorized !== willAuthorize || prevMode !== nextModeCandidate;
    if (guardTransitioned) {
      this._invalidateGuardInFlight();
    }
    const guardBatch = await this._pollGuardLogBatch();

    if (prevMode !== nextMode) {
      this.notifications.handleModeSwitch({
        prevMode,
        nextMode,
        latestSample: this.latestSample,
        activeGuardMemorySeverity: this._getActiveGuardMemorySeverity(),
        config: this.config,
      });
      await this._persistAlertAndLogs();
    }

    if (
      !guardBatch.stale &&
      this._isGuardBatchCurrent(guardBatch.gen, guardBatch.pollSeq, guardBatch.authorizedByUser)
    ) {
      await this._persistGuardEvents();
    }

    if (this.config.paused) {
      if (!wasPaused) {
        this.pausedAt = this.now();
        this.prevCpuTimesSnapshot = null;
        this.pendingCpuTrendGap = true;
        this.pendingPauseResumeCpuReset = true;
      }
      if (this.timer) {
        clearTimeout(this.timer);
        this.timer = null;
      }
    } else if (this.running && !this.stopped) {
      this.pausedAt = null;
      if (wasPaused) {
        this.prevCpuTimesSnapshot = null;
        this.pendingCpuTrendGap = true;
        this.pendingPauseResumeCpuReset = true;
        await this.runSampleTick({ resumed: true, forceFull: true });
      }
      this._scheduleNext();
    }

    if (
      !guardTransitioned ||
      (!guardBatch.stale &&
        this._isGuardBatchCurrent(guardBatch.gen, guardBatch.pollSeq, guardBatch.authorizedByUser))
    ) {
      await this._updateStatusBar();
      if (
        !guardTransitioned ||
        this._isGuardBatchCurrent(guardBatch.gen, guardBatch.pollSeq, guardBatch.authorizedByUser)
      ) {
        this._safePostToPanels("snapshot", this.getWireSnapshot({ bumpSeq: true }));
      }
    }
    return {
      ok: configPersisted,
      persisted: configPersisted,
      error: configPersisted ? null : "storage_write_failed",
      config: this.config,
    };
  }

  /**
   * Single-flight Phase 1 cold-start bootstrap: immediately fetches hostname, physical memory,
   * kernel pressure, swap, and 1st `os.cpus().times` baseline (NO slow `ps` / `memory_pressure -Q`).
   * Whole-machine CPU honestly stays missing/baseline until the 2nd valid reading in Phase 2.
   */
  async runFastBootstrapIfNeeded() {
    if (this.stopped || this.config.paused || this.latestSample) {
      return { skipped: true, reason: this.latestSample ? "already_has_sample" : "inactive" };
    }
    if (this._bootstrapPromise) {
      return this._bootstrapPromise;
    }

    const run = (async () => {
      const probeStartedAt = this.now();
      const rawSample = await this.sampler.sampleFastBootstrap();
      if (rawSample.skipped) {
        return rawSample;
      }
      if (this.stopped || this.config.paused) {
        return { skipped: true, reason: "inactive_after_bootstrap" };
      }

      const detectedAt = this.now();
      const emptyAttribution = {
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
        processTree: [],
        processCpu: {
          methodology: "ps_per_core_normalized_estimate",
          independentOfWholeMachineCpu: true,
          psMissing: false,
          psPending: true,
          logicalCpuCount: rawSample.cpu?.logicalCpuCount ?? null,
          totalNormalizedCpuPercent: null,
          estimatedProcessCpuSumPercent: null,
          rawTotalCpuPercent: null,
          clamped: false,
          note: "进程 CPU 为后台异步采样估算，与整机 os.cpus() 独立统计。",
          displayGroups: [],
          topByCpu: [],
        },
        nextProcessMap: this.prevProcessMap,
        nextPidToKey: this.prevPidToKey,
        detailIndex: { mem: {}, cpu: {} },
      };

      const evaluated = evaluateSample(rawSample, emptyAttribution, {
        prevEvaluated: this.latestSample,
        prevFullEvaluated: this.lastFullEvaluatedSample,
        prevCpuTimesSnapshot: this.prevCpuTimesSnapshot,
        expectedFullIntervalMs: this.config.intervalMs,
        paused: this.config.paused,
        afterRestartGap: this.pendingRestartHistoryGap,
        afterPauseResume: false,
        forceCpuGapBreak: this.pendingCpuTrendGap,
        config: this.config,
      });

      this.prevCpuTimesSnapshot = evaluated.cpu?.nextBaseline ?? null;
      if (evaluated.cpu && Object.prototype.hasOwnProperty.call(evaluated.cpu, "nextBaseline")) {
        delete evaluated.cpu.nextBaseline;
      }
      this.pendingCpuTrendGap = !evaluated.cpu?.valid;

      evaluated.meta = {
        ...(evaluated.meta || {}),
        bootstrapPhase: true,
        psPending: Boolean(rawSample.supported),
        psFailed: false,
      };

      // Do NOT overwrite if a full sample already landed while bootstrap was in flight
      if (!this.latestSample) {
        this.latestSample = evaluated;
        this.lastFullEvaluatedSample = evaluated;
        this._recordValidSampleTimestamp(evaluated);
        this._recordIntraday(evaluated);
        this._appendHistoryPoint(evaluated);

        this.lastTiming.probeMode = "fast_bootstrap";
        this.lastTiming.probeStartedAt = probeStartedAt;
        this.lastTiming.detectedAt = detectedAt;

        await this._updateStatusBar({ force: true });
        this._safePostToPanels("snapshot", this.getWireSnapshot({ bumpSeq: true }));
      }

      return {
        skipped: false,
        probeMode: "fast_bootstrap",
        evaluated: this.latestSample,
        timing: { ...this.lastTiming },
      };
    })();

    this._bootstrapPromise = run.finally(() => {
      if (this._bootstrapPromise === run) {
        this._bootstrapPromise = null;
      }
    });
    return this._bootstrapPromise;
  }

  /**
   * Single-flight non-blocking Phase 2 / warm-reopen background refresh.
   * Ensures rapid open/close ("骤开关") NEVER piles up parallel subprocesses or blocks panel paint.
   */
  _triggerBackgroundFullRefresh(options = {}) {
    if (this.stopped || this.config.paused) return null;
    if (this._backgroundRefreshPromise) return this._backgroundRefreshPromise;

    const run = (async () => {
      try {
        if (this._bootstrapPromise) {
          await this._bootstrapPromise.catch(() => {});
        }
        if (this.stopped || this.config.paused) return null;
        return await this.runSampleTick({ forceFull: true, ...options });
      } catch {
        return null;
      }
    })();

    this._backgroundRefreshPromise = run.finally(() => {
      if (this._backgroundRefreshPromise === run) {
        this._backgroundRefreshPromise = null;
      }
    });
    return this._backgroundRefreshPromise;
  }

  async runSampleTick(options = {}) {
    if (this.stopped) {
      return { skipped: true, reason: "stopped" };
    }
    if (this.config.paused) {
      return { skipped: true, reason: "paused" };
    }

    const probeStartedAt = this.now();
    this.pruneStalePanels(probeStartedAt);
    const shouldUseFastProbe =
      options.fastOnly === true ||
      (!options.forceFull &&
        !this.panelOpen &&
        this.lastFullSampleAt !== null &&
        probeStartedAt - this.lastFullSampleAt < this.config.fullSampleClosedIntervalMs);

    if (shouldUseFastProbe) {
      const prevKernelLevel = this.latestSample?.pressure?.kernelLevel ?? null;
      const fastProbe = await this.sampler.sampleFastKernel();
      if (fastProbe.skipped) {
        return fastProbe;
      }

      const detectedAt = this.now();
      const evaluated = applyFastKernelProbe(this.latestSample, fastProbe, this.config);
      this.latestSample = evaluated;
      this._recordValidSampleTimestamp(evaluated);
      this._recordIntraday(evaluated);
      this._appendHistoryPoint(evaluated);

      this.lastTiming.probeMode = "fast_kernel";
      this.lastTiming.probeStartedAt = probeStartedAt;
      this.lastTiming.detectedAt = detectedAt;

      const guardBatch = await this._pollGuardLogBatch();
      const alertOutcome = await this.notifications.processEvaluatedSample(evaluated, this.config);
      const statusBarResult = await this._updateStatusBar();
      const persistTasks = [
        this._persistAlertAndLogs(),
        this._persistHistory(),
        this._persistIntraday(),
      ];
      if (
        !guardBatch.stale &&
        this._isGuardBatchCurrent(guardBatch.gen, guardBatch.pollSeq, guardBatch.authorizedByUser)
      ) {
        persistTasks.push(this._persistGuardEvents());
      }
      await Promise.all(persistTasks);

      const kernelChanged =
        fastProbe.supported &&
        prevKernelLevel !== null &&
        fastProbe.pressure.kernelLevel !== null &&
        fastProbe.pressure.kernelLevel !== prevKernelLevel;

      if (kernelChanged && options.fastOnly !== true) {
        await this._runFullSampleBody(this.now(), { skipNotificationEval: true });
      }

      return {
        skipped: false,
        probeMode: "fast_kernel",
        evaluated: this.latestSample,
        guard: this.latestGuardState,
        alertOutcome,
        statusBarResult,
        timing: { ...this.lastTiming },
      };
    }

    return this._runFullSampleBody(probeStartedAt, { resumed: Boolean(options.resumed) });
  }

  async _runFullSampleBody(probeStartedAt, opts = {}) {
    const rawSample = await this.sampler.sample();
    if (rawSample.skipped) {
      return rawSample;
    }

    const detectedAt = this.now();
    const prevFullTimestamp = this.lastFullSampleAt;
    const fullElapsedMs =
      prevFullTimestamp !== null ? rawSample.timestamp - prevFullTimestamp : null;
    const expectedFullCadenceMs = this.panelOpen
      ? this.config.intervalMs
      : Math.max(this.config.intervalMs, this.config.fullSampleClosedIntervalMs || 30000);
    const fullSleepThresholdMs = Math.max(
      LIMITS.SLEEP_JUMP_MIN_GAP_MS,
      Math.round(expectedFullCadenceMs * LIMITS.SLEEP_JUMP_MULTIPLIER),
    );
    const fullSleepJump =
      fullElapsedMs !== null && (fullElapsedMs < 0 || fullElapsedMs > fullSleepThresholdMs);

    const attribution = buildProcessAttribution(rawSample.processes, {
      previousProcessMap: this.prevProcessMap,
      previousPidToKey: this.prevPidToKey,
      elapsedMs: fullElapsedMs,
      sleepJump: fullSleepJump,
      logicalCpuCount: rawSample.cpu?.logicalCpuCount ?? null,
    });

    const afterPauseResume = Boolean(opts.resumed || this.pendingPauseResumeCpuReset);
    const evaluated = evaluateSample(rawSample, attribution, {
      prevEvaluated: this.latestSample,
      prevFullEvaluated: this.lastFullEvaluatedSample,
      prevCpuTimesSnapshot: this.prevCpuTimesSnapshot,
      expectedFullIntervalMs: expectedFullCadenceMs,
      paused: this.config.paused,
      afterRestartGap: this.pendingRestartHistoryGap,
      afterPauseResume,
      forceCpuGapBreak: this.pendingCpuTrendGap,
      config: this.config,
    });

    // Update in-memory-only os.cpus().times baseline & strip internal per-core baseline from public snapshot
    this.prevCpuTimesSnapshot = evaluated.cpu?.nextBaseline ?? null;
    if (evaluated.cpu && Object.prototype.hasOwnProperty.call(evaluated.cpu, "nextBaseline")) {
      delete evaluated.cpu.nextBaseline;
    }
    this.pendingPauseResumeCpuReset = false;
    this.pendingCpuTrendGap = !evaluated.cpu?.valid;

    this.prevProcessMap = attribution.nextProcessMap;
    this.prevPidToKey = attribution.nextPidToKey;
    this.latestDetailIndex = attribution.detailIndex || { mem: {}, cpu: {} };
    this.rssHistoryDetailIndex.set(evaluated.timestamp, this.latestDetailIndex);
    while (this.rssHistoryDetailIndex.size > LIMITS.MAX_RSS_HISTORY_SNAPSHOTS) {
      const oldestKey = this.rssHistoryDetailIndex.keys().next().value;
      if (oldestKey === undefined) break;
      this.rssHistoryDetailIndex.delete(oldestKey);
    }
    this.latestSample = evaluated;
    this.lastFullEvaluatedSample = evaluated;
    this.lastFullSampleAt = evaluated.timestamp;
    this._recordValidSampleTimestamp(evaluated);
    this._recordIntraday(evaluated);
    this._recordCategoryTrends(evaluated);

    this.lastTiming.probeMode = "full";
    this.lastTiming.probeStartedAt = probeStartedAt;
    this.lastTiming.detectedAt = detectedAt;

    this._appendHistoryPoint(evaluated);

    const guardBatch = await this._pollGuardLogBatch();
    const alertOutcome = opts.skipNotificationEval
      ? { action: "follow_up_process_refresh", entry: null }
      : await this.notifications.processEvaluatedSample(evaluated, this.config);
    const statusBarResult = await this._updateStatusBar();

    const persistTasks = [
      this._persistAlertAndLogs(),
      this._persistHistory(),
      this._persistIntraday(),
      this._persistCategoryTrends(),
    ];
    if (
      !guardBatch.stale &&
      this._isGuardBatchCurrent(guardBatch.gen, guardBatch.pollSeq, guardBatch.authorizedByUser)
    ) {
      persistTasks.push(this._persistGuardEvents());
    }
    await Promise.all(persistTasks);

    const wireSnapshot = this.getWireSnapshot({ bumpSeq: true });
    this._safePostToPanels("snapshot", wireSnapshot);

    return {
      skipped: false,
      probeMode: "full",
      evaluated,
      guard: this.latestGuardState,
      alertOutcome,
      statusBarResult,
      timing: { ...this.lastTiming },
    };
  }

  _buildHistoryDiagnostics(intraday) {
    const stats = this.sampler.getStats();
    const rw = intraday.recentWindow || {};
    const observedSpanMinutes = rw.observedSpanMinutes ?? 0;
    const pointCount = Math.max(intraday.observedCount || 0, rw.pointCount || 0);
    let diagnosis = "short_history_normal";
    let diagnosisDetail = "当前仅累积较短运行时段样本，属正常真实历史。";

    if (this.storageErrors > 0) {
      diagnosis = "storage_error";
      diagnosisDetail = `检测到 storage:own 读写异常 ${this.storageErrors} 次，可能影响跨重启历史恢复。`;
    } else if (pointCount === 0) {
      diagnosis = "no_samples";
      diagnosisDetail = "今日尚无有效采样点。";
    } else if (rw.isSinglePoint) {
      diagnosis = "single_point";
      diagnosisDetail = "今日仅 1 个有效观测点，等待下一次采样自动连线。";
    } else if (observedSpanMinutes >= 120) {
      diagnosis = "multi_hour_history";
      diagnosisDetail = `今日已连续/分段累积约 ${Math.round(observedSpanMinutes)} 分钟观测样本。`;
    }

    return {
      diagnosis,
      diagnosisDetail,
      firstObservedMinute: rw.firstObservedMinute ?? null,
      lastObservedMinute: rw.lastObservedMinute ?? null,
      observedSpanMinutes,
      intradayBucketCount: intraday.observedCount,
      recentPointCount: rw.pointCount ?? 0,
      historyLength: this.history.length,
      rehydratedFromStorage: this.rehydratedFromStorage,
      rehydratedBucketCount: this.rehydratedBucketCount,
      rehydratedHistoryCount: this.rehydratedHistoryCount,
      panelReopenCount: this.panelReopenCount,
      storageErrors: this.storageErrors,
      samplerErrorCount: stats.errorCount || 0,
      samplerTimeoutCount: stats.timeoutCount || 0,
    };
  }

  _buildLatestForSnapshot() {
    if (this.config.paused && this.latestSample) {
      return {
        ...this.latestSample,
        cpu: {
          ...(this.latestSample.cpu || {}),
          source: CPU_SAMPLE_SOURCE,
          valid: false,
          status: "paused",
          reasonCode: "paused",
          reasonLabel: "已停采",
          gapBreak: true,
          normalizedPercent: null,
          exactNormalizedPercent: null,
          severity: SEVERITY.UNKNOWN,
          severityLabel: "已暂停",
        },
      };
    }
    return this.latestSample;
  }

  /**
   * Builds the strictly bounded First-Screen Summary snapshot (`summaryOnly: true`, protocol v3)
   * for `orca.panels.post("snapshot", ...)` and `state.getSnapshot`.
   * NEVER streams full history (120), 288 intraday buckets, full trees, or instance lists.
   */
  getWireSnapshot(options = {}) {
    if (options.bumpSeq) {
      this.snapshotSeq += 1;
    }
    const nowMs = this.now();
    const { humanSummary, singleStatusBanner, agentReadableSummary } =
      this._buildHumanAndAgentSummaries();
    const intraday = buildIntradayChartModel(this.intradayState, nowMs, {
      tzOffsetMinutes: this.tzOffsetMinutes,
      recentHistory: this.history,
    });
    const latestFull = this._buildLatestForSnapshot();
    const lastValidSampleAgeSec =
      this.lastValidSampleAt !== null
        ? Math.max(0, Math.floor((nowMs - this.lastValidSampleAt) / 1000))
        : null;

    const trim5mWindow = (w, maxPoints = 32) => {
      if (!w) return null;
      const flat = [];
      for (const seg of w.segments || []) {
        for (const pt of seg) {
          flat.push({
            m: pt.m,
            ts: pt.ts,
            hhmmss: pt.hhmmss,
            pct: pt.pct,
            deltaPct: pt.deltaPct,
            g: Boolean(pt.g),
            r: Boolean(pt.r),
          });
        }
      }
      const trimmedSegs = [];
      let kept = 0;
      const sourceSegs = w.segments || [];
      // Preserve tail segments up to maxPoints while keeping exact segment breaks
      const totalPts = flat.length;
      let skip = Math.max(0, totalPts - maxPoints);
      for (const seg of sourceSegs) {
        const outSeg = [];
        for (const pt of seg) {
          if (skip > 0) {
            skip -= 1;
            continue;
          }
          if (kept >= maxPoints) break;
          outSeg.push({
            m: pt.m,
            ts: pt.ts,
            hhmmss: pt.hhmmss,
            pct: pt.pct,
            deltaPct: pt.deltaPct,
            g: Boolean(pt.g),
            r: Boolean(pt.r),
          });
          kept += 1;
        }
        if (outSeg.length > 0) trimmedSegs.push(outSeg);
      }
      return {
        mode: w.mode,
        isSinglePoint: Boolean(w.isSinglePoint),
        startMinute: w.startMinute,
        endMinute: w.endMinute,
        startTime: w.startTime,
        endTime: w.endTime,
        nowMinute: w.nowMinute,
        nowTime: w.nowTime,
        nowTimeSec: w.nowTimeSec,
        stats: w.stats,
        segments: trimmedSegs,
      };
    };

    const memGroupsSummary = (latestFull?.processRss?.displayGroups || []).map((g) => {
      const cnt = this.latestDetailIndex?.mem?.[g.id]?.length ?? g.instanceCount ?? (g.instances?.length || 0);
      return {
        id: g.id,
        label: g.label,
        isHarness: Boolean(g.isHarness),
        isUnknownSubgroup: Boolean(g.isUnknownSubgroup),
        rssBytes: g.rssBytes,
        rssPercent: g.rssPercent,
        deltaRssBytes: g.deltaRssBytes,
        processCount: g.processCount,
        instanceCount: cnt,
        hasDetails: cnt > 0,
      };
    });

    const cpuGroupsSummary = (latestFull?.processCpu?.displayGroups || []).map((g) => {
      const cnt = this.latestDetailIndex?.cpu?.[g.id]?.length ?? g.instanceCount ?? (g.instances?.length || 0);
      return {
        id: g.id,
        label: g.label,
        isHarness: Boolean(g.isHarness),
        isUnknownSubgroup: Boolean(g.isUnknownSubgroup),
        cpuNormPct: g.cpuNormPct,
        cpuSharePct: g.cpuSharePct,
        deltaCpuNormPct: g.deltaCpuNormPct,
        processCount: g.processCount,
        instanceCount: cnt,
        hasDetails: cnt > 0,
      };
    });

    const rawHost = this.hostName || latestFull?.hostName || null;
    const boundedHost =
      typeof rawHost === "string" && Buffer.byteLength(rawHost, "utf8") > 512
        ? sliceUtf8Safe(rawHost, 0, 500).chunk + "…"
        : rawHost;

    const summary = {
      protocolVersion: IPC_WIRE_BUDGET.PROTOCOL_VERSION,
      summaryOnly: true,
      snapshotSeq: this.snapshotSeq,
      panelEpoch: options.panelEpoch || null,
      schemaVersion: SCHEMA_VERSION,
      generatedAt: nowMs,
      hostName: boundedHost,
      lastValidSampleAt: this.lastValidSampleAt,
      lastValidCpuSampleAt: this.lastValidCpuSampleAt,
      lastValidSampleAgeSec,
      pausedAt: this.pausedAt,
      paused: this.config.paused,
      stale: this.isSampleStale(nowMs),
      panelLeaseRenewEpoch: this._computePanelLeaseRenewEpoch(nowMs),
      panelOpen: this.panelOpen,
      plugin: {
        id: PLUGIN_ID,
        name: PLUGIN_NAME,
        version: PLUGIN_VERSION,
        fullVersion: FULL_BUILD_VERSION,
      },
      config: {
        thresholds: {
          ramBusyPct: this.config.thresholds.ramBusyPct,
          warningSwapGiB: this.config.thresholds.warningSwapGiB,
        },
        ui: this.config.ui,
      },
      humanSummary: {
        level: humanSummary.level,
        severity: humanSummary.severity,
        hostName: boundedHost || humanSummary.hostName,
      },
      singleStatusBanner: singleStatusBanner
        ? {
            kind: singleStatusBanner.kind,
            tone: singleStatusBanner.tone,
            text: sliceUtf8Safe(singleStatusBanner.text || "", 0, 384).chunk,
          }
        : null,
      agentReadableSummary: {
        plugin: PLUGIN_ID,
        name: PLUGIN_NAME,
        version: FULL_BUILD_VERSION,
        hostName: boundedHost,
        severity: humanSummary.severity,
        level: humanSummary.level,
        physicalUsedPercent: latestFull?.physical?.usedPercent ?? null,
        cpuNormalizedPercent: latestFull?.cpu?.normalizedPercent ?? null,
        cpuSource: latestFull?.cpu?.source ?? CPU_SAMPLE_SOURCE,
        paused: this.config.paused,
        stale: this.isSampleStale(nowMs),
        lastValidSampleAt: this.lastValidSampleAt,
      },
      latest: latestFull
        ? {
            timestamp: latestFull.timestamp,
            probeMode: latestFull.probeMode || null,
            hostName: boundedHost,
            supported: latestFull.supported,
            severity: latestFull.severity,
            severityLabel: latestFull.severityLabel,
            meta: {
              psFailed: Boolean(latestFull.meta?.psFailed),
              psPending: Boolean(latestFull.meta?.psPending),
              bootstrapPhase: Boolean(latestFull.meta?.bootstrapPhase),
            },
            physical: {
              totalBytes: latestFull.physical?.totalBytes ?? null,
              physicalUsedEstimateBytes: latestFull.physical?.physicalUsedEstimateBytes ?? null,
              usedPercent: latestFull.physical?.usedPercent ?? null,
            },
            swap: {
              usedBytes: latestFull.swap?.usedBytes ?? null,
              totalBytes: latestFull.swap?.totalBytes ?? null,
            },
            cpu: latestFull.cpu
              ? {
                  source: latestFull.cpu.source || CPU_SAMPLE_SOURCE,
                  logicalCpuCount: latestFull.cpu.logicalCpuCount ?? null,
                  valid: latestFull.cpu.valid !== false,
                  status: latestFull.cpu.status || "ok",
                  reasonCode: latestFull.cpu.reasonCode || "ok",
                  reasonLabel: latestFull.cpu.reasonLabel || null,
                  gapBreak: Boolean(latestFull.cpu.gapBreak),
                  normalizedPercent: latestFull.cpu.normalizedPercent ?? null,
                  severity: latestFull.cpu.severity || SEVERITY.UNKNOWN,
                  severityLabel: latestFull.cpu.severityLabel || "缺数",
                }
              : null,
            processRss: {
              totalEstimatedRssBytes: latestFull.processRss?.totalEstimatedRssBytes ?? null,
              processCount: latestFull.processRss?.processCount ?? 0,
              displayGroups: memGroupsSummary,
            },
            processCpu: {
              methodology: latestFull.processCpu?.methodology || "ps_per_core_normalized_estimate",
              independentOfWholeMachineCpu: true,
              psMissing: Boolean(latestFull.processCpu?.psMissing),
              logicalCpuCount: latestFull.processCpu?.logicalCpuCount ?? null,
              totalNormalizedCpuPercent: latestFull.processCpu?.totalNormalizedCpuPercent ?? null,
              estimatedProcessCpuSumPercent: latestFull.processCpu?.estimatedProcessCpuSumPercent ?? null,
              rawTotalCpuPercent: latestFull.processCpu?.rawTotalCpuPercent ?? null,
              clamped: Boolean(latestFull.processCpu?.clamped),
              note: latestFull.processCpu?.note || "",
              displayGroups: cpuGroupsSummary,
            },
          }
        : null,
      intraday: {
        nowExactMinute: intraday.nowExactMinute,
        nowTime: intraday.nowTime,
        observedCount: intraday.observedCount,
        historyCount: this.history.length,
        recent5mWindow: trim5mWindow(intraday.recent5mWindow, 32),
        recent5mCpuWindow: trim5mWindow(intraday.recent5mCpuWindow, 32),
      },
      telemetry: {
        protocolVersion: IPC_WIRE_BUDGET.PROTOCOL_VERSION,
        wireBudgetBytes: IPC_WIRE_BUDGET.MAX_MESSAGE_BYTES,
        hostHardLimitBytes: IPC_WIRE_BUDGET.HOST_HARD_LIMIT_BYTES,
        historyLength: this.history.length,
        intradayBucketCount: intraday.observedCount,
        rssSnapshotCount: this.rssHistorySnapshots.size,
        lastPayloadBytes: 0,
      },
    };

    // Strict UTF-8 envelope byte-budget guard (guarantees <= MAX_FIRST_SCREEN_BYTES under all workloads)
    let wireBytes = measurePostEnvelopeBytes("snapshot", summary);
    if (wireBytes > IPC_WIRE_BUDGET.MAX_FIRST_SCREEN_BYTES) {
      summary.intraday.recent5mWindow = trim5mWindow(intraday.recent5mWindow, 16);
      summary.intraday.recent5mCpuWindow = trim5mWindow(intraday.recent5mCpuWindow, 16);
      wireBytes = measurePostEnvelopeBytes("snapshot", summary);
    }
    if (wireBytes > IPC_WIRE_BUDGET.MAX_FIRST_SCREEN_BYTES && summary.latest) {
      summary.latest.processRss.displayGroups = summary.latest.processRss.displayGroups.slice(0, 12);
      summary.latest.processCpu.displayGroups = summary.latest.processCpu.displayGroups.slice(0, 12);
      wireBytes = measurePostEnvelopeBytes("snapshot", summary);
    }

    summary.telemetry.lastPayloadBytes = wireBytes;
    this.lastPayloadBytes = wireBytes;
    return summary;
  }

  /**
   * On-demand paginated category details (`details.getCategoryPage`).
   * Strictly measures real UTF-8 response envelope bytes and slices overlong single items safely.
   */
  getCategoryDetailPage(input = {}) {
    const kind = input?.kind === "cpu" ? "cpu" : "mem";
    const categoryId = typeof input?.categoryId === "string" ? input.categoryId : "";
    const ts =
      input?.ts !== null && input?.ts !== undefined && Number.isFinite(Number(input.ts))
        ? Number(input.ts)
        : null;
    const cursor = Math.max(0, Math.floor(Number(input?.cursor) || 0));
    const requestedLimit = Math.floor(Number(input?.limit) || IPC_WIRE_BUDGET.DEFAULT_DETAIL_PAGE_SIZE);
    const limit = Math.max(1, Math.min(IPC_WIRE_BUDGET.MAX_DETAIL_PAGE_SIZE, requestedLimit));
    const requestSeq = Number.isFinite(Number(input?.requestSeq)) ? Number(input.requestSeq) : null;
    const panelEpoch = typeof input?.panelEpoch === "string" ? input.panelEpoch : null;

    const indexSrc = ts !== null ? this.rssHistoryDetailIndex.get(ts) || null : this.latestDetailIndex;
    const fullList = indexSrc && indexSrc[kind] && Array.isArray(indexSrc[kind][categoryId])
      ? indexSrc[kind][categoryId]
      : [];
    const totalCount = fullList.length;
    const totalRssBytes =
      ts !== null
        ? this.rssHistorySnapshots.get(ts)?.totalEstimatedRssBytes ?? null
        : this.latestSample?.processRss?.totalEstimatedRssBytes ?? null;

    const budgetBytes = IPC_WIRE_BUDGET.MAX_DETAIL_PAGE_BYTES;
    const items = [];
    let nextIdx = cursor;

    const packItem = (rawItem, maxNameBytes, maxChildren) => {
      const fullName = String(rawItem.fullName || rawItem.name || "未知进程");
      const nameSlice = sliceUtf8Safe(fullName, 0, maxNameBytes);
      const displayName =
        rawItem.childCount > 0 && !nameSlice.hasMore && rawItem.name
          ? rawItem.name
          : nameSlice.chunk;
      const allChildren = Array.isArray(rawItem.children) ? rawItem.children : [];
      const packedChildren = allChildren.slice(0, maxChildren).map((ch) => {
        const chFull = String(ch.fullName || ch.name || "未知进程");
        const chSlice = sliceUtf8Safe(chFull, 0, 256);
        return {
          itemId: ch.itemId || `ch-${ch.pid || 0}`,
          name: chSlice.chunk,
          nameTruncated: chSlice.hasMore,
          role: ch.role || "executor",
          roleLabel: ch.roleLabel || "执行器",
          rssBytes: ch.rssBytes ?? null,
          deltaRssBytes: ch.deltaRssBytes ?? null,
          cpuNormPct: ch.cpuNormPct ?? null,
          deltaCpuNormPct: ch.deltaCpuNormPct ?? null,
        };
      });

      return {
        itemId: rawItem.itemId || `inst-${rawItem.pid || nextIdx}`,
        pid: rawItem.pid ?? null,
        name: displayName,
        nameTruncated: nameSlice.hasMore,
        hasMoreNameChunks: nameSlice.hasMore,
        nextNameOffset: nameSlice.nextOffset,
        nameTotalChars: nameSlice.totalChars,
        role: rawItem.role || "executor",
        roleLabel: rawItem.roleLabel || "执行器",
        rssBytes: rawItem.rssBytes ?? null,
        deltaRssBytes: rawItem.deltaRssBytes ?? null,
        cpuNormPct: rawItem.cpuNormPct ?? null,
        deltaCpuNormPct: rawItem.deltaCpuNormPct ?? null,
        childCount: rawItem.childCount || allChildren.length,
        hasMoreChildren: allChildren.length > packedChildren.length,
        totalChildrenCount: allChildren.length,
        children: packedChildren,
      };
    };

    const baseRes = {
      ok: true,
      protocolVersion: IPC_WIRE_BUDGET.PROTOCOL_VERSION,
      kind,
      categoryId,
      ts,
      totalCount,
      totalRssBytes,
      cursor,
      nextCursor: null,
      hasMore: false,
      items,
      wireBytes: 0,
      budgetBytes,
      requestSeq,
      panelEpoch,
    };

    while (nextIdx < totalCount && items.length < limit) {
      const raw = fullList[nextIdx];
      let candidate = packItem(raw, 1536, 4);
      items.push(candidate);
      let bytes = measureResponseEnvelopeBytes("details.getCategoryPage", baseRes);
      if (bytes > budgetBytes) {
        items.pop();
        if (items.length === 0) {
          // Single item alone exceeded budget: tighten name chunk & children so single overlong item ALWAYS fits!
          candidate = packItem(raw, 512, 0);
          items.push(candidate);
          nextIdx += 1;
        }
        break;
      }
      nextIdx += 1;
    }

    baseRes.hasMore = nextIdx < totalCount;
    baseRes.nextCursor = baseRes.hasMore ? nextIdx : null;
    baseRes.wireBytes = measureResponseEnvelopeBytes("details.getCategoryPage", baseRes);
    return baseRes;
  }

  /**
   * Lossless UTF-8-safe continuation reader for overlong single item names (`details.getItemChunk`).
   */
  getDetailItemChunk(input = {}) {
    const kind = input?.kind === "cpu" ? "cpu" : "mem";
    const categoryId = typeof input?.categoryId === "string" ? input.categoryId : "";
    const itemId = typeof input?.itemId === "string" ? input.itemId : "";
    const ts =
      input?.ts !== null && input?.ts !== undefined && Number.isFinite(Number(input.ts))
        ? Number(input.ts)
        : null;
    const offset = Math.max(0, Math.floor(Number(input?.offset) || 0));
    const maxBytes = Math.max(
      256,
      Math.min(
        IPC_WIRE_BUDGET.MAX_ITEM_NAME_CHUNK_BYTES,
        Math.floor(Number(input?.maxBytes) || IPC_WIRE_BUDGET.MAX_ITEM_NAME_CHUNK_BYTES),
      ),
    );
    const requestSeq = Number.isFinite(Number(input?.requestSeq)) ? Number(input.requestSeq) : null;
    const panelEpoch = typeof input?.panelEpoch === "string" ? input.panelEpoch : null;

    const indexSrc = ts !== null ? this.rssHistoryDetailIndex.get(ts) || null : this.latestDetailIndex;
    const list = indexSrc && indexSrc[kind] && Array.isArray(indexSrc[kind][categoryId])
      ? indexSrc[kind][categoryId]
      : [];
    const hit = list.find((it) => it.itemId === itemId) || null;
    if (!hit) {
      return {
        ok: false,
        error: "item_not_found",
        kind,
        categoryId,
        itemId,
        requestSeq,
        panelEpoch,
      };
    }

    const fullName = String(hit.fullName || hit.name || "");
    const slice = sliceUtf8Safe(fullName, offset, maxBytes);
    const res = {
      ok: true,
      protocolVersion: IPC_WIRE_BUDGET.PROTOCOL_VERSION,
      kind,
      categoryId,
      ts,
      itemId,
      offset: slice.offset,
      nextOffset: slice.nextOffset,
      hasMore: slice.hasMore,
      totalChars: slice.totalChars,
      chunk: slice.chunk,
      wireBytes: 0,
      requestSeq,
      panelEpoch,
    };
    res.wireBytes = measureResponseEnvelopeBytes("details.getItemChunk", res);
    return res;
  }

  /**
   * Bounded historical attribution summary for chart scrubbing (`history.getRssAt`).
   * Returns summary rows ONLY (no embedded trees/instances); details are fetched via `details.getCategoryPage`.
   */
  getBoundedHistoryRssAt(input = {}) {
    const ts = Number(input?.timestamp);
    const requestSeq = Number.isFinite(Number(input?.requestSeq)) ? Number(input.requestSeq) : null;
    const panelEpoch = typeof input?.panelEpoch === "string" ? input.panelEpoch : null;
    if (!Number.isFinite(ts)) {
      return {
        ok: true,
        timestamp: null,
        rssSnapshot: null,
        cpuSnapshot: null,
        requestSeq,
        panelEpoch,
        wireBytes: 0,
      };
    }

    const exact = this.rssHistorySnapshots.get(ts) || null;
    const histDetail = this.rssHistoryDetailIndex.get(ts) || null;
    if (!exact) {
      const emptyRes = {
        ok: true,
        timestamp: ts,
        rssSnapshot: null,
        cpuSnapshot: null,
        requestSeq,
        panelEpoch,
        wireBytes: 0,
      };
      emptyRes.wireBytes = measureResponseEnvelopeBytes("history.getRssAt", emptyRes);
      return emptyRes;
    }

    const summaryMemGroups = (exact.displayGroups || []).map((g) => {
      const cnt = histDetail?.mem?.[g.id]?.length ?? g.instanceCount ?? (g.instances?.length || 0);
      return {
        id: g.id,
        label: g.label,
        rssBytes: g.rssBytes,
        rssPercent: g.rssPercent,
        deltaRssBytes: g.deltaRssBytes,
        processCount: g.processCount,
        instanceCount: cnt,
        hasDetails: cnt > 0,
      };
    });

    const summaryCpuGroups = (exact.cpu?.displayGroups || []).map((g) => {
      const cnt = histDetail?.cpu?.[g.id]?.length ?? g.instanceCount ?? (g.instances?.length || 0);
      return {
        id: g.id,
        label: g.label,
        cpuNormPct: g.cpuNormPct,
        cpuSharePct: g.cpuSharePct,
        deltaCpuNormPct: g.deltaCpuNormPct,
        processCount: g.processCount,
        instanceCount: cnt,
        hasDetails: cnt > 0,
      };
    });

    const compactSnap = {
      timestamp: ts,
      totalEstimatedRssBytes: exact.totalEstimatedRssBytes,
      displayGroups: summaryMemGroups,
      cpu: exact.cpu
        ? {
            logicalCpuCount: exact.cpu.logicalCpuCount ?? null,
            totalNormalizedCpuPercent: exact.cpu.totalNormalizedCpuPercent ?? null,
            displayGroups: summaryCpuGroups,
          }
        : null,
    };

    const res = {
      ok: true,
      protocolVersion: IPC_WIRE_BUDGET.PROTOCOL_VERSION,
      timestamp: ts,
      rssSnapshot: compactSnap,
      cpuSnapshot: compactSnap.cpu,
      requestSeq,
      panelEpoch,
      wireBytes: 0,
    };
    res.wireBytes = measureResponseEnvelopeBytes("history.getRssAt", res);
    return res;
  }

  /**
   * On-demand byte-budgeted pagination for full persisted/in-memory history (`history.getPage`):
   * - `scope: "samples"` (all up to 120 history samples)
   * - `scope: "intraday_buckets"` (all up to 288 full-day 5-min buckets)
   * - `scope: "notifications"` (all up to 50 notification log entries)
   * - `scope: "guard_events"` (all up to 60 guard events)
   * Dynamically packs items while measuring real UTF-8 envelope bytes <= MAX_DETAIL_PAGE_BYTES (32 KiB).
   */
  getBoundedHistoryPage(input = {}) {
    const scope = typeof input?.scope === "string" ? input.scope : "samples";
    const cursor = Math.max(0, Math.floor(Number(input?.cursor) || 0));
    const requestedLimit = Math.floor(Number(input?.limit) || IPC_WIRE_BUDGET.DEFAULT_HISTORY_PAGE_SIZE);
    const limit = Math.max(1, Math.min(IPC_WIRE_BUDGET.MAX_HISTORY_PAGE_SIZE, requestedLimit));
    const requestSeq = Number.isFinite(Number(input?.requestSeq)) ? Number(input.requestSeq) : null;
    const panelEpoch = typeof input?.panelEpoch === "string" ? input.panelEpoch : null;

    let sourceList = [];
    if (scope === "samples") {
      sourceList = this.history;
    } else if (scope === "intraday_buckets") {
      sourceList = Object.values(this.intradayState?.buckets || {}).sort((a, b) => a.b - b.b);
    } else if (scope === "notifications") {
      sourceList = this.notifications?.history || [];
    } else if (scope === "guard_events") {
      sourceList = [
        ...(this.latestGuardState?.byResource?.memory || []),
        ...(this.latestGuardState?.byResource?.disk || []),
      ];
    }

    const totalCount = sourceList.length;
    const budgetBytes = IPC_WIRE_BUDGET.MAX_DETAIL_PAGE_BYTES;
    const items = [];
    let nextIdx = cursor;

    const sanitizeRecord = (rec, maxStrBytes = 1024) => {
      if (!rec || typeof rec !== "object") return rec;
      const out = {};
      for (const [k, v] of Object.entries(rec)) {
        if (typeof v === "string" && Buffer.byteLength(v, "utf8") > maxStrBytes) {
          out[k] = sliceUtf8Safe(v, 0, maxStrBytes).chunk;
          out._truncated = true;
        } else {
          out[k] = v;
        }
      }
      return out;
    };

    const res = {
      ok: true,
      protocolVersion: IPC_WIRE_BUDGET.PROTOCOL_VERSION,
      scope,
      totalCount,
      cursor,
      nextCursor: null,
      hasMore: false,
      items,
      wireBytes: 0,
      budgetBytes,
      requestSeq,
      panelEpoch,
    };

    while (nextIdx < totalCount && items.length < limit) {
      const candidate = sanitizeRecord(sourceList[nextIdx], 1024);
      items.push(candidate);
      const bytes = measureResponseEnvelopeBytes("history.getPage", res);
      if (bytes > budgetBytes) {
        items.pop();
        if (items.length === 0) {
          // Single overlong record: compact strictly so single record NEVER exceeds budget!
          items.push(sanitizeRecord(sourceList[nextIdx], 256));
          nextIdx += 1;
        }
        break;
      }
      nextIdx += 1;
    }

    res.hasMore = nextIdx < totalCount;
    res.nextCursor = res.hasMore ? nextIdx : null;
    res.wireBytes = measureResponseEnvelopeBytes("history.getPage", res);
    return res;
  }

  getSnapshot() {
    const nowMs = this.now();
    const { humanSummary, singleStatusBanner, facts, agentReadableSummary } =
      this._buildHumanAndAgentSummaries();
    const intraday = buildIntradayChartModel(this.intradayState, nowMs, {
      tzOffsetMinutes: this.tzOffsetMinutes,
      recentHistory: this.history,
    });
    const historyDiagnostics = this._buildHistoryDiagnostics(intraday);
    const categories = this.latestSample?.processRss?.categories || [];
    const categoryBars = buildAdaptiveRssBars(categories, this.categoryTrends, 10);

    // Compactly include recent 12 historical snapshots (memory + CPU) in broadcast payload;
    // full instance details for any retained timestamp are fetched via `history.getRssAt`.
    const rssSnapshotsByTs = {};
    const recentEntries = [...this.rssHistorySnapshots.entries()].slice(-12);
    for (const [ts, snapRss] of recentEntries) {
      rssSnapshotsByTs[ts] = {
        totalEstimatedRssBytes: snapRss.totalEstimatedRssBytes,
        categories: snapRss.categories.map((c) => ({
          id: c.id,
          shortLabel: c.shortLabel,
          rssBytes: c.rssBytes,
          rssPercent: c.rssPercent,
          deltaRssBytes: c.deltaRssBytes,
          processCount: c.processCount,
        })),
        displayGroups: (snapRss.displayGroups || []).map((g) => ({
          id: g.id,
          label: g.label,
          rssBytes: g.rssBytes,
          rssPercent: g.rssPercent,
          deltaRssBytes: g.deltaRssBytes,
        })),
        cpu: snapRss.cpu
          ? {
              logicalCpuCount: snapRss.cpu.logicalCpuCount,
              totalNormalizedCpuPercent: snapRss.cpu.totalNormalizedCpuPercent,
              displayGroups: (snapRss.cpu.displayGroups || []).map((g) => ({
                id: g.id,
                label: g.label,
                cpuNormPct: g.cpuNormPct,
                cpuSharePct: g.cpuSharePct,
                deltaCpuNormPct: g.deltaCpuNormPct,
              })),
            }
          : null,
      };
    }

    const lastValidSampleAgeSec =
      this.lastValidSampleAt !== null
        ? Math.max(0, Math.floor((nowMs - this.lastValidSampleAt) / 1000))
        : null;

    const latestForSnapshot =
      this.config.paused && this.latestSample
        ? {
            ...this.latestSample,
            cpu: {
              ...(this.latestSample.cpu || {}),
              source: CPU_SAMPLE_SOURCE,
              valid: false,
              status: "paused",
              reasonCode: "paused",
              reasonLabel: "已停采",
              gapBreak: true,
              normalizedPercent: null,
              exactNormalizedPercent: null,
              severity: SEVERITY.UNKNOWN,
              severityLabel: "已暂停",
            },
          }
        : this.latestSample;

    const snapshot = {
      schemaVersion: SCHEMA_VERSION,
      generatedAt: nowMs,
      hostName: this.hostName || this.latestSample?.hostName || null,
      lastValidSampleAt: this.lastValidSampleAt,
      lastValidCpuSampleAt: this.lastValidCpuSampleAt,
      lastValidSampleAgeSec,
      pausedAt: this.pausedAt,
      plugin: {
        id: PLUGIN_ID,
        name: PLUGIN_NAME,
        version: PLUGIN_VERSION,
        buildTag: BUILD_TAG,
        fullVersion: FULL_BUILD_VERSION,
        engines: { orca: CONTRACT_ENGINE },
      },
      paused: this.config.paused,
      stale: this.isSampleStale(nowMs),
      panelOpen: this.panelOpen,
      config: this.config,
      migrationInfo: { ...this.migrationInfo },
      humanSummary,
      singleStatusBanner,
      statusBar: this.lastStatusBarPayload,
      openPanelStatus: {
        commandId: OPEN_PANEL_COMMAND_ID,
        registered: this.commandRegistered,
        lastResult: this.lastOpenPanelResult,
      },
      facts,
      agentReadableSummary,
      readableThresholds: describeReadableThresholds(this.config),
      referenceThresholds: REFERENCE_THRESHOLDS_SPEC,
      latencyProfile: GUARD_LATENCY_PROFILE,
      fleetCoexistence: FLEET_COEXISTENCE_NOTE,
      latest: latestForSnapshot,
      intraday,
      historyDiagnostics,
      categoryTrends: this.categoryTrends,
      categoryBars,
      rssSnapshotsByTs,
      guard: this.latestGuardState,
      trend: summarizeTrend(this.history),
      history: this.history.slice(-LIMITS.MAX_HISTORY_SAMPLES),
      notifications: this.notifications.getSnapshot(),
      coordinationSpec: this.getCoordinationContractSpec({ compact: true }),
      telemetry: {
        ...this.sampler.getStats(),
        historyLength: this.history.length,
        historyCap: LIMITS.MAX_HISTORY_SAMPLES,
        intradayBucketCount: intraday.observedCount,
        notificationHistoryLength: this.notifications.history.length,
        notificationHistoryCap: LIMITS.MAX_NOTIFICATION_HISTORY,
        guardEventCount: this.latestGuardState?.mergeStats?.totalUniqueEvents ?? 0,
        statusBarUpdateCount: this.statusBarUpdateCount,
        statusBarDedupSkippedCount: this.statusBarDedupSkippedCount,
        panelReopenCount: this.panelReopenCount,
        lastTiming: { ...this.lastTiming },
        panelPostErrors: this.panelPostErrors,
        storageErrors: this.storageErrors,
        statusBarErrors: this.statusBarErrors,
        lastPayloadBytes: this.lastPayloadBytes,
        wireTelemetry: { ...this.wireTelemetry },
      },
    };

    if (!this.lastPayloadBytes) {
      try {
        const wire = this.getWireSnapshot({ bumpSeq: false });
        snapshot.telemetry.lastPayloadBytes = wire.telemetry.lastPayloadBytes;
      } catch {
        // Ignore measurement error
      }
    }

    return snapshot;
  }

  async stop() {
    this.stopped = true;
    this.running = false;
    this._invalidateGuardInFlight();
    this.openPanels.clear();
    this.openPanelLeases.clear();
    this.closedPanelTombstones.clear();
    this.panelOpen = false;
    this._initReadyPromise = null;
    this._bootstrapPromise = null;
    this._backgroundRefreshPromise = null;
    if (this.timer) {
      clearTimeout(this.timer);
      this.timer = null;
    }
    if (this.commandDisposable && typeof this.commandDisposable.dispose === "function") {
      try {
        this.commandDisposable.dispose();
      } catch {
        // Ignore command cleanup errors
      }
      this.commandDisposable = null;
    }
    this.sampler.abortActive();
    await Promise.all([
      this._persistAlertAndLogs(),
      this._persistHistory(),
      this._persistGuardEvents(),
      this._persistIntraday(),
      this._persistCategoryTrends(),
    ]);
  }
}
