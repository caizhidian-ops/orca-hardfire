/**
 * Desktop anomaly notification state machine, 2-minute sustained recovery re-arming,
 * 10-minute critical reminders, restart deduplication, delivery failure diagnostics,
 * and external single-sender coordination contract for orca-hardfire (0.1.2-rc.1+hardfire).
 */

import {
  CATEGORIES,
  COORDINATION_MODES,
  EXTERNAL_BRIDGE_STATUS,
  LIMITS,
  PLUGIN_ID,
  PLUGIN_NAME,
  PLUGIN_VERSION,
  SCHEMA_VERSION,
  SEVERITY,
  SEVERITY_META,
} from "./constants.mjs";
import { formatBytes, formatSignedDeltaBytes } from "./analyzer.mjs";

export function createInitialAlertState() {
  return {
    schemaVersion: SCHEMA_VERSION,
    activeIncidentId: null,
    activeSeverity: null,
    lastNotifiedAt: null,
    lastEventFingerprint: null,
    lastDedupKey: null,
    consecutiveWarning: 0,
    consecutiveDanger: 0,
    consecutiveNormal: 0,
    recoveryStartedAt: null,
    cooldownSuppressedCount: 0,
    lastCooldownLoggedAt: null,
    lastDeliveryWarning: null,
    rehydratedFromStorage: false,
    pendingRestartDedup: false,
    pendingModeSwitchBackfillGuard: false,
    lastModeSwitchedAt: null,
  };
}

export function describeReadableThresholds(config) {
  const t = config.thresholds;
  const n = config.notifications;
  const cooldownMin = Math.round(n.cooldownMs / 60000);
  const critRemMin = Math.round((n.criticalReminderIntervalMs ?? n.cooldownMs) / 60000);
  const restartDedupMin = Math.round(n.restartDedupWindowMs / 60000);
  const rearmClause =
    (n.recoveryRearmDurationMs ?? 0) > 0
      ? `持续低于偏高满 ${Number((n.recoveryRearmDurationMs / 60000).toFixed(1))} 分钟且连续 ${n.recoveryDebounceSamples} 次有效采样恢复`
      : `连续 ${n.recoveryDebounceSamples} 次恢复`;

  return [
    {
      level: "warning",
      label: "偏高（Kernel Level 2 / 唯一系统压力口径）",
      summary:
        "macOS 内核内存压力等级 kern.memorystatus_vm_pressure_level = 2 (Warn)；不以 100-空闲% 或物理占用冒充压力。",
    },
    {
      level: "danger",
      label: "严重（Kernel Level 4 / 唯一系统压力口径）",
      summary:
        "macOS 内核内存压力等级 kern.memorystatus_vm_pressure_level = 4 (Critical)；不可用时如实标“未知”。",
    },
    {
      level: "reference",
      label: "参考指标（单独展示、不替代内核压力）",
      summary: `压缩内存参考线 ${t.warningCompressedGiB} GiB、交换使用率参考线 ${t.warningSwapUsagePct ?? 80}% / ${t.warningSwapGiB} GiB；48h 异常崩溃无同口径只读指标（不读崩溃日志、不冒充）；既有 60 分钟为分诊冷却，绝不当作成功或恢复。`,
    },
    {
      level: "policy",
      label: "防抖 / 冷却 / 恢复重允许 / 重启去重",
      summary: `偏高连续 ${n.debounceSamples} 次有效采样防抖，严重首样本即触发；同级冷却 ${cooldownMin} 分钟（严重提醒 ${critRemMin} 分钟）；升级立即突破冷却；${rearmClause}后${n.notifyOnRecovery ? "发送恢复通知并重允许" : "静默解除并重允许"}；重启去重窗口 ${restartDedupMin} 分钟（默认由 guard 唯一主发、本地自动推送锁定）。`,
    },
  ];
}

export function buildDedupEnvelope({
  incidentId,
  type,
  severity,
  primaryCategory,
  timestamp,
  config,
}) {
  const namespace = config.coordination.dedupNamespace || PLUGIN_ID;
  const bucketSec = config.coordination.bucketSeconds || 300;
  const bucket = Math.floor(timestamp / (bucketSec * 1000));
  const safeIncident = incidentId || `inc-${bucket}`;
  const safeCat = primaryCategory || "unknown";
  const fingerprint = `${namespace}:v${SCHEMA_VERSION}:${severity}:${safeCat}`;
  const dedupKey = `${namespace}:v${SCHEMA_VERSION}:${safeIncident}:${type}:${severity}:${safeCat}:${bucket}`;

  return {
    schemaVersion: SCHEMA_VERSION,
    sourceId: namespace,
    incidentId: safeIncident,
    eventType: type,
    severity,
    primaryCategory: safeCat,
    fingerprint,
    dedupKey,
    occurredAt: timestamp,
    coordinationMode: config.coordination.mode,
    externalSenderLabel: config.coordination.externalSenderLabel,
    externalBridgeStatus: EXTERNAL_BRIDGE_STATUS.CODE,
    externalBridgeLabel: EXTERNAL_BRIDGE_STATUS.LABEL,
  };
}

function buildNotificationMessage(type, evaluated) {
  const pctStr =
    evaluated.physical?.usedPercent !== null && evaluated.physical?.usedPercent !== undefined
      ? ` ${Math.round(evaluated.physical.usedPercent)}%`
      : "";
  const swapStr = formatBytes(evaluated.swap.usedBytes);
  const topGrower = evaluated.processRss.topGrowers?.[0];
  const topRss = evaluated.processRss.topByRss?.[0];
  const driverStr = topGrower
    ? `${topGrower.name}（${CATEGORIES[topGrower.category]?.shortLabel || "未知"} ${formatSignedDeltaBytes(topGrower.deltaRssBytes)}）`
    : topRss
      ? `${topRss.name}（${CATEGORIES[topRss.category]?.shortLabel || "未知"} ${formatBytes(topRss.subtreeRssBytes)}）`
      : "暂无显著单点突增";

  const sevLabel = SEVERITY_META[evaluated.severity]?.label || "未知";

  if (type === "escalation") {
    return {
      title: `${PLUGIN_NAME} · 内存告警 [升级为${sevLabel}]${pctStr}`,
      body: `焦点进程：${driverStr} · 额外交换 ${swapStr}，建议手动释放高占用任务。`,
    };
  }
  if (type === "recovery") {
    return {
      title: `${PLUGIN_NAME} · [已恢复正常]${pctStr}`,
      body: `内核内存压力已平稳回落，当前交换 ${swapStr}。`,
    };
  }
  if (type === "reminder") {
    return {
      title: `${PLUGIN_NAME} · 持续${sevLabel} [提醒]${pctStr}`,
      body: `压力尚未解除：${driverStr} · 交换 ${swapStr}。`,
    };
  }
  return {
    title: `${PLUGIN_NAME} · 内存${sevLabel} [${sevLabel}]${pctStr}`,
    body: `焦点进程：${driverStr} · 交换 ${swapStr}。`,
  };
}

export class NotificationEngine {
  constructor(options = {}) {
    this.hostCall = options.hostCall;
    this.now = options.now || (() => Date.now());
    this.state = createInitialAlertState();
    this.history = [];
    this.incidentSeq = 0;
  }

  rehydrate(persistedState, persistedHistory) {
    const base = createInitialAlertState();
    if (persistedState && typeof persistedState === "object") {
      this.state = {
        ...base,
        activeIncidentId:
          typeof persistedState.activeIncidentId === "string"
            ? persistedState.activeIncidentId
            : null,
        activeSeverity:
          persistedState.activeSeverity === SEVERITY.WARNING ||
          persistedState.activeSeverity === SEVERITY.DANGER
            ? persistedState.activeSeverity
            : null,
        lastNotifiedAt:
          typeof persistedState.lastNotifiedAt === "number" &&
          Number.isFinite(persistedState.lastNotifiedAt)
            ? persistedState.lastNotifiedAt
            : null,
        recoveryStartedAt:
          typeof persistedState.recoveryStartedAt === "number" &&
          Number.isFinite(persistedState.recoveryStartedAt)
            ? persistedState.recoveryStartedAt
            : null,
        lastEventFingerprint:
          typeof persistedState.lastEventFingerprint === "string"
            ? persistedState.lastEventFingerprint
            : null,
        lastDedupKey:
          typeof persistedState.lastDedupKey === "string"
            ? persistedState.lastDedupKey
            : null,
        lastDeliveryWarning:
          persistedState.lastDeliveryWarning &&
          typeof persistedState.lastDeliveryWarning === "object"
            ? persistedState.lastDeliveryWarning
            : null,
        rehydratedFromStorage: true,
        pendingRestartDedup: Boolean(
          persistedState.activeSeverity && persistedState.lastNotifiedAt,
        ),
      };
    } else {
      this.state = base;
    }

    if (Array.isArray(persistedHistory)) {
      this.history = persistedHistory
        .filter((item) => item && typeof item === "object")
        .slice(-LIMITS.MAX_NOTIFICATION_HISTORY);
    } else {
      this.history = [];
    }
  }

  getPersistedState() {
    return {
      schemaVersion: SCHEMA_VERSION,
      activeIncidentId: this.state.activeIncidentId,
      activeSeverity: this.state.activeSeverity,
      lastNotifiedAt: this.state.lastNotifiedAt,
      recoveryStartedAt: this.state.recoveryStartedAt,
      lastEventFingerprint: this.state.lastEventFingerprint,
      lastDedupKey: this.state.lastDedupKey,
      lastDeliveryWarning: this.state.lastDeliveryWarning,
    };
  }

  getSnapshot() {
    return {
      state: { ...this.state },
      history: [...this.history].reverse(),
      externalBridge: { ...EXTERNAL_BRIDGE_STATUS },
    };
  }

  clearHistory() {
    this.history = [];
    this.state.lastDeliveryWarning = null;
  }

  handleModeSwitch({ prevMode, nextMode, latestSample, activeGuardMemorySeverity }) {
    if (prevMode === nextMode) return null;
    const now = this.now();

    this.state.consecutiveWarning = 0;
    this.state.consecutiveDanger = 0;
    this.state.consecutiveNormal = 0;
    this.state.recoveryStartedAt = null;
    this.state.lastModeSwitchedAt = now;

    if (nextMode === COORDINATION_MODES.LOCAL_PRIMARY) {
      const ongoingSev =
        activeGuardMemorySeverity === SEVERITY.DANGER || latestSample?.severity === SEVERITY.DANGER
          ? SEVERITY.DANGER
          : activeGuardMemorySeverity === SEVERITY.WARNING || latestSample?.severity === SEVERITY.WARNING
            ? SEVERITY.WARNING
            : this.state.activeSeverity;

      if (ongoingSev === SEVERITY.WARNING || ongoingSev === SEVERITY.DANGER) {
        this.state.activeSeverity = ongoingSev;
        this.state.activeIncidentId = this.state.activeIncidentId || this._newIncidentId(now);
        this.state.lastNotifiedAt = now;
        this.state.pendingModeSwitchBackfillGuard = true;
      } else {
        this.state.pendingModeSwitchBackfillGuard = false;
      }

      return this._recordHistory({
        id: `ntf-${now}-${this.history.length + 1}`,
        at: now,
        type: "mode_switch",
        severity: ongoingSev || SEVERITY.NORMAL,
        title: "已切换至独立告警模式（防历史补发保护生效）",
        body:
          ongoingSev
            ? "切换前已存在持续异常，已跳过历史事件补发；仅在后续升级或恢复后再发新事件时触发独立通知。"
            : "已切换至独立告警模式；不会补发切换前的历史事件。",
        outcome: "suppressed_mode_switch_backfill",
        delivered: false,
        detail: `互斥模式切换：${prevMode} → ${nextMode}。`,
        isTest: false,
        dedupKey: null,
        incidentId: this.state.activeIncidentId,
        coordinationMode: nextMode,
        externalBridgeStatus: EXTERNAL_BRIDGE_STATUS.CODE,
      });
    }

    this.state.pendingModeSwitchBackfillGuard = false;
    return this._recordHistory({
      id: `ntf-${now}-${this.history.length + 1}`,
      at: now,
      type: "mode_switch",
      severity: SEVERITY.NORMAL,
      title:
        nextMode === COORDINATION_MODES.EXTERNAL_PRIMARY_SILENT
          ? "已切换至 guard 唯一主发只读联动模式（本地不推送）"
          : "已切换至仅观察静音模式",
      body:
        nextMode === COORDINATION_MODES.EXTERNAL_PRIMARY_SILENT
          ? "现有 guard 作为唯一主发；插件仅展示与复用 guard.v1 事件，不并行推送、不自行补发。"
          : "已静音全部自动桌面弹窗（仍保留手动演练与测试能力）。",
      outcome: "suppressed_external_primary",
      delivered: false,
      detail: `互斥模式切换：${prevMode} → ${nextMode}。`,
      isTest: false,
      dedupKey: null,
      incidentId: this.state.activeIncidentId,
      coordinationMode: nextMode,
      externalBridgeStatus: EXTERNAL_BRIDGE_STATUS.CODE,
    });
  }

  recordLegacyMigration(reason) {
    const now = this.now();
    this.state.consecutiveWarning = 0;
    this.state.consecutiveDanger = 0;
    this.state.consecutiveNormal = 0;
    this.state.recoveryStartedAt = null;
    this.state.pendingRestartDedup = true;
    return this._recordHistory({
      id: `ntf-${now}-${this.history.length + 1}`,
      at: now,
      type: "upgrade_migration",
      severity: SEVERITY.NORMAL,
      title: "已从旧版独立配置安全迁移至 guard 唯一主发模式",
      body: reason || "升级后默认锁定本地自动推送且首次不读取外部文件，防止重复或无意自动发通知。",
      outcome: "suppressed_upgrade_migration",
      delivered: false,
      detail: `${PLUGIN_VERSION} 升级保护：零自动通知、零隐式文件读取。`,
      isTest: false,
      dedupKey: null,
      incidentId: this.state.activeIncidentId,
      coordinationMode: COORDINATION_MODES.EXTERNAL_PRIMARY_SILENT,
      externalBridgeStatus: EXTERNAL_BRIDGE_STATUS.CODE,
    });
  }

  simulateStandaloneDryRun(evaluated, config) {
    const at = evaluated?.timestamp ?? this.now();
    if (!evaluated) {
      return {
        dryRunOnly: true,
        realNotificationSent: false,
        wouldTrigger: false,
        severity: SEVERITY.UNKNOWN,
        reason: "尚无本机采样样本，无法演练独立阈值。",
        previewTitle: null,
        previewBody: null,
      };
    }

    const sev = evaluated.severity;
    const wouldTrigger = sev === SEVERITY.WARNING || sev === SEVERITY.DANGER;
    const preview = wouldTrigger ? buildNotificationMessage("alert", evaluated) : null;
    const envelope = wouldTrigger
      ? buildDedupEnvelope({
          incidentId: `dryrun-${Math.floor(at / 1000)}`,
          type: "alert",
          severity: sev,
          primaryCategory: evaluated.primaryCategory,
          timestamp: at,
          config,
        })
      : null;

    return {
      dryRunOnly: true,
      realNotificationSent: false,
      wouldTrigger,
      severity: sev,
      severityLabel: SEVERITY_META[sev]?.label || "未知",
      debounceRequired: sev === SEVERITY.DANGER ? (config.notifications.dangerDebounceSamples ?? 1) : config.notifications.debounceSamples,
      reason: wouldTrigger
        ? `独立模式演练：达到「${SEVERITY_META[sev]?.label}」条件时生成如下预览（仅演练，未调用真实 notifications.show）。`
        : `独立模式演练：当前本机等级为「${SEVERITY_META[sev]?.label || "未知"}」，未达自动通知阈值。`,
      previewTitle: preview?.title || null,
      previewBody: preview?.body || null,
      dedupKey: envelope?.dedupKey || null,
    };
  }

  _recordHistory(entry) {
    this.history.push(entry);
    if (this.history.length > LIMITS.MAX_NOTIFICATION_HISTORY) {
      this.history.splice(0, this.history.length - LIMITS.MAX_NOTIFICATION_HISTORY);
    }
    return entry;
  }

  _newIncidentId(timestamp) {
    this.incidentSeq += 1;
    return `inc-${Math.floor(timestamp / 1000)}-${this.incidentSeq}`;
  }

  async _dispatchDesktop({ type, severity, title, body, envelope, isTest = false }) {
    const at = this.now();
    let outcome = "error";
    let delivered = false;
    let detail = "";

    try {
      if (typeof this.hostCall !== "function") {
        throw new Error("hostCall 不可用");
      }
      const res = await this.hostCall("notifications.show", { title, body });
      if (res && res.delivered === true) {
        outcome = "delivered";
        delivered = true;
        detail =
          "宿主已提交系统通知（delivered=true，受 macOS 通知权限与专注模式影响，不等同于人眼已读）。";
        this.state.lastDeliveryWarning = null;
      } else {
        outcome = "undelivered";
        delivered = false;
        detail =
          "宿主返回 delivered=false：桌面通知未送达（可能权限被拒绝、被专注模式静音或宿主未允许通知）。";
        this.state.lastDeliveryWarning = {
          code: "UNDELIVERED",
          at,
          title,
          isTest,
          message: detail,
        };
      }
    } catch (err) {
      outcome = "error";
      delivered = false;
      const safeMsg = String(err?.message || err || "未知异常").slice(0, 160);
      detail = `调用 notifications.show 发生异常（${safeMsg}）。后台监控继续运行。`;
      this.state.lastDeliveryWarning = {
        code: "HOST_ERROR",
        at,
        title,
        isTest,
        message: detail,
      };
    }

    const entry = this._recordHistory({
      id: `ntf-${at}-${this.history.length + 1}`,
      at,
      type,
      severity,
      title,
      body,
      outcome,
      delivered,
      deliveryStages: {
        statusBarRefreshed: true,
        handedToOsByOrca: delivered,
        actualVisibleConfirmed: false,
      },
      detail,
      isTest,
      dedupKey: envelope?.dedupKey || null,
      incidentId: envelope?.incidentId || null,
      coordinationMode: envelope?.coordinationMode || COORDINATION_MODES.LOCAL_PRIMARY,
      externalBridgeStatus: EXTERNAL_BRIDGE_STATUS.CODE,
    });

    if (!isTest && delivered) {
      if (!Array.isArray(this.state.hourlyDispatchLog)) {
        this.state.hourlyDispatchLog = [];
      }
      this.state.hourlyDispatchLog.push({ at, severity, type });
      const oneHourAgo = at - 60 * 60 * 1000;
      this.state.hourlyDispatchLog = this.state.hourlyDispatchLog.filter((x) => x.at >= oneHourAgo);
    }

    return { entry, delivered, outcome };
  }

  async sendTestNotification(config) {
    const at = this.now();
    const envelope = buildDedupEnvelope({
      incidentId: `test-${Math.floor(at / 1000)}`,
      type: "test",
      severity: SEVERITY.NORMAL,
      primaryCategory: "system",
      timestamp: at,
      config,
    });

    const title = `${PLUGIN_NAME} [测试通知]`;
    const body = "通知通道已就绪，内存压力偏高或严重时将及时提醒。";

    return this._dispatchDesktop({
      type: "test",
      severity: SEVERITY.NORMAL,
      title,
      body,
      envelope,
      isTest: true,
    });
  }

  async processEvaluatedSample(evaluated, config) {
    const now = evaluated.timestamp ?? this.now();
    const nCfg = config.notifications;
    const severity = evaluated.severity;

    if (evaluated.sleepJump || severity === SEVERITY.UNKNOWN) {
      this.state.consecutiveWarning = 0;
      this.state.consecutiveDanger = 0;
      this.state.consecutiveNormal = 0;
      this.state.recoveryStartedAt = null;
      return { action: "skipped_discontinuity_or_unknown", entry: null };
    }

    const isDanger = severity === SEVERITY.DANGER;
    const isWarningOrHigher = severity === SEVERITY.WARNING || isDanger;

    if (isDanger) {
      this.state.consecutiveDanger += 1;
      this.state.consecutiveWarning += 1;
      this.state.consecutiveNormal = 0;
      this.state.recoveryStartedAt = null;
    } else if (isWarningOrHigher) {
      this.state.consecutiveWarning += 1;
      this.state.consecutiveDanger = 0;
      this.state.consecutiveNormal = 0;
      this.state.recoveryStartedAt = null;
    } else {
      this.state.consecutiveWarning = 0;
      this.state.consecutiveDanger = 0;
      this.state.consecutiveNormal += 1;
      if (this.state.activeSeverity !== null && this.state.recoveryStartedAt === null) {
        this.state.recoveryStartedAt = now;
      }
    }

    // 1. Recovery & Re-Arm path when an incident was active
    if (this.state.activeSeverity !== null && !isWarningOrHigher) {
      const minSamplesMet = this.state.consecutiveNormal >= (nCfg.recoveryDebounceSamples ?? 2);
      const requiredDurationMs = nCfg.recoveryRearmDurationMs ?? 0;
      const sustainedMs =
        this.state.recoveryStartedAt !== null ? Math.max(0, now - this.state.recoveryStartedAt) : 0;
      const durationMet = requiredDurationMs <= 0 || sustainedMs >= requiredDurationMs;

      if (minSamplesMet && durationMet) {
        const recoveredIncidentId = this.state.activeIncidentId || this._newIncidentId(now);
        const envelope = buildDedupEnvelope({
          incidentId: recoveredIncidentId,
          type: "recovery",
          severity: SEVERITY.NORMAL,
          primaryCategory: evaluated.primaryCategory,
          timestamp: now,
          config,
        });

        this.state.activeSeverity = null;
        this.state.activeIncidentId = null;
        this.state.recoveryStartedAt = null;
        this.state.lastNotifiedAt = now;
        this.state.lastEventFingerprint = envelope.fingerprint;
        this.state.lastDedupKey = envelope.dedupKey;
        this.state.pendingRestartDedup = false;
        this.state.cooldownSuppressedCount = 0;

        if (!nCfg.notifyOnRecovery) {
          const entry = this._recordHistory({
            id: `ntf-${now}-${this.history.length + 1}`,
            at: now,
            type: "recovery",
            severity: SEVERITY.NORMAL,
            title: `${PLUGIN_NAME} [已恢复（静默）]`,
            body: "已静默解除告警状态并重新允许后续异常告警。",
            outcome: "suppressed_muted",
            delivered: false,
            detail: "已按配置关闭恢复弹窗通知并完成重允许（re-arm）。",
            isTest: false,
            dedupKey: envelope.dedupKey,
            incidentId: envelope.incidentId,
            coordinationMode: config.coordination.mode,
            externalBridgeStatus: EXTERNAL_BRIDGE_STATUS.CODE,
          });
          return { action: "recovery_muted", entry };
        }

        return this._handleCoordinationAndSend("recovery", evaluated, envelope, config);
      }

      return {
        action: "recovering_pending_rearm",
        entry: null,
        sustainedMs,
        requiredDurationMs,
      };
    }

    // 2. Determine debounced target alert severity
    const dangerNeeded = nCfg.dangerDebounceSamples ?? 1;
    const warningNeeded = nCfg.debounceSamples ?? 2;
    let targetSeverity = null;
    if (this.state.consecutiveDanger >= dangerNeeded) {
      targetSeverity = SEVERITY.DANGER;
    } else if (this.state.consecutiveWarning >= warningNeeded) {
      targetSeverity = SEVERITY.WARNING;
    }

    if (!targetSeverity) {
      return { action: "debouncing_or_normal", entry: null };
    }

    // 3. Transition check: new alert, immediate escalation, restart-dedup, cooldown, or reminder
    const prevSeverity = this.state.activeSeverity;
    const isEscalation =
      prevSeverity === SEVERITY.WARNING && targetSeverity === SEVERITY.DANGER;

    if (
      this.state.pendingRestartDedup &&
      !isEscalation &&
      prevSeverity !== null &&
      this.state.lastNotifiedAt !== null
    ) {
      const sinceLast = now - this.state.lastNotifiedAt;
      if (sinceLast >= 0 && sinceLast < nCfg.restartDedupWindowMs) {
        this.state.pendingRestartDedup = false;
        const incidentId = this.state.activeIncidentId || this._newIncidentId(now);
        const envelope = buildDedupEnvelope({
          incidentId,
          type: "restart_dedup",
          severity: targetSeverity,
          primaryCategory: evaluated.primaryCategory,
          timestamp: now,
          config,
        });
        const entry = this._recordHistory({
          id: `ntf-${now}-${this.history.length + 1}`,
          at: now,
          type: "restart_dedup",
          severity: targetSeverity,
          title: `${PLUGIN_NAME} [重启去重跳过]`,
          body: `插件重启后检测到同一进行中事件（${SEVERITY_META[targetSeverity].label}），距上次通知 ${Math.round(sinceLast / 1000)} 秒，在重启去重窗口内未重复弹窗。`,
          outcome: "suppressed_restart_dedup",
          delivered: false,
          detail: "通过 storage:own 持久化状态完成重启去重。",
          isTest: false,
          dedupKey: envelope.dedupKey,
          incidentId,
          coordinationMode: config.coordination.mode,
          externalBridgeStatus: EXTERNAL_BRIDGE_STATUS.CODE,
        });
        return { action: "suppressed_restart_dedup", entry };
      }
      this.state.pendingRestartDedup = false;
    }

    if (!isEscalation && prevSeverity !== null) {
      const prevRank = SEVERITY_META[prevSeverity]?.rank ?? 0;
      const targetRank = SEVERITY_META[targetSeverity]?.rank ?? 0;
      const elapsedSinceNotify =
        this.state.lastNotifiedAt !== null ? now - this.state.lastNotifiedAt : Infinity;
      const activeCooldownWindowMs =
        prevSeverity === SEVERITY.DANGER && targetSeverity === SEVERITY.DANGER
          ? (nCfg.criticalReminderIntervalMs ?? nCfg.cooldownMs)
          : nCfg.cooldownMs;

      if (targetRank <= prevRank && elapsedSinceNotify < activeCooldownWindowMs) {
        this.state.cooldownSuppressedCount += 1;
        if (
          this.state.lastCooldownLoggedAt === null ||
          this.state.lastCooldownLoggedAt < (this.state.lastNotifiedAt ?? 0)
        ) {
          this.state.lastCooldownLoggedAt = now;
          const incidentId = this.state.activeIncidentId || this._newIncidentId(now);
          const envelope = buildDedupEnvelope({
            incidentId,
            type: "cooldown",
            severity: targetSeverity,
            primaryCategory: evaluated.primaryCategory,
            timestamp: now,
            config,
          });
          const entry = this._recordHistory({
            id: `ntf-${now}-${this.history.length + 1}`,
            at: now,
            type: "cooldown",
            severity: targetSeverity,
            title: `${PLUGIN_NAME} [冷却期内抑制重复]`,
            body: `同级别异常仍在冷却窗口内（剩余约 ${Math.ceil((activeCooldownWindowMs - elapsedSinceNotify) / 60000)} 分钟），已抑制重复弹窗；若恶化升级将立即突破冷却。`,
            outcome: "suppressed_cooldown",
            delivered: false,
            detail: "冷却去重生效。",
            isTest: false,
            dedupKey: envelope.dedupKey,
            incidentId,
            coordinationMode: config.coordination.mode,
            externalBridgeStatus: EXTERNAL_BRIDGE_STATUS.CODE,
          });
          return { action: "suppressed_cooldown", entry };
        }
        return { action: "suppressed_cooldown_silent", entry: null };
      }
    }

    if (
      config.coordination.mode === COORDINATION_MODES.LOCAL_PRIMARY &&
      !config.coordination.standaloneAutoPushLocked
    ) {
      const oneHourAgo = now - 60 * 60 * 1000;
      const recent = (this.state.hourlyDispatchLog || []).filter((x) => x.at >= oneHourAgo);
      this.state.hourlyDispatchLog = recent;
      const totalHr = recent.length;
      const warnHr = recent.filter((x) => x.severity === SEVERITY.WARNING).length;
      const critHr = recent.filter((x) => x.severity === SEVERITY.DANGER).length;
      const maxTotal = nCfg.maxNotificationsPerHour ?? 6;
      const maxWarn = nCfg.maxWarningPerHour ?? 3;
      const maxCrit = nCfg.maxCriticalPerHour ?? 5;

      const rateLimited =
        totalHr >= maxTotal ||
        (targetSeverity === SEVERITY.WARNING && warnHr >= maxWarn) ||
        (targetSeverity === SEVERITY.DANGER && !isEscalation && critHr >= maxCrit);

      if (rateLimited) {
        const incidentId = this.state.activeIncidentId || this._newIncidentId(now);
        const envelope = buildDedupEnvelope({
          incidentId,
          type: "rate_limited",
          severity: targetSeverity,
          primaryCategory: evaluated.primaryCategory,
          timestamp: now,
          config,
        });
        const entry = this._recordHistory({
          id: `ntf-${now}-${this.history.length + 1}`,
          at: now,
          type: "rate_limited",
          severity: targetSeverity,
          title: `${PLUGIN_NAME} [小时限频保护]`,
          body: `近 1 小时已发 ${totalHr}/${maxTotal} 条（偏高 ${warnHr}/${maxWarn}、严重 ${critHr}/${maxCrit}），触发限频保护防止刷屏。`,
          outcome: "suppressed_rate_limit",
          delivered: false,
          detail: "小时限频去重生效（保留严重告警通道余量）。",
          isTest: false,
          dedupKey: envelope.dedupKey,
          incidentId,
          coordinationMode: config.coordination.mode,
          externalBridgeStatus: EXTERNAL_BRIDGE_STATUS.CODE,
        });
        return { action: "suppressed_rate_limit", entry };
      }
    }

    let eventType = "alert";
    if (isEscalation) {
      eventType = "escalation";
    } else if (prevSeverity !== null) {
      eventType = "reminder";
    }

    const incidentId =
      this.state.activeIncidentId && prevSeverity !== null
        ? this.state.activeIncidentId
        : this._newIncidentId(now);

    const envelope = buildDedupEnvelope({
      incidentId,
      type: eventType,
      severity: targetSeverity,
      primaryCategory: evaluated.primaryCategory,
      timestamp: now,
      config,
    });

    this.state.activeIncidentId = incidentId;
    this.state.activeSeverity = targetSeverity;
    this.state.lastNotifiedAt = now;
    this.state.lastEventFingerprint = envelope.fingerprint;
    this.state.lastDedupKey = envelope.dedupKey;
    this.state.pendingRestartDedup = false;
    this.state.cooldownSuppressedCount = 0;

    return this._handleCoordinationAndSend(eventType, evaluated, envelope, config);
  }

  async _handleCoordinationAndSend(eventType, evaluated, envelope, config) {
    const mode = config.coordination.mode;
    const { title, body } = buildNotificationMessage(eventType, evaluated);
    const now = evaluated.timestamp ?? this.now();

    if (mode === COORDINATION_MODES.EXTERNAL_PRIMARY_SILENT) {
      const entry = this._recordHistory({
        id: `ntf-${now}-${this.history.length + 1}`,
        at: now,
        type: eventType,
        severity: evaluated.severity,
        title: `${title} [外部主发已静默本地]`,
        body,
        outcome: "suppressed_external_primary",
        delivered: false,
        detail: `已按单一发送方约定静默本地弹窗（去重键：${envelope.dedupKey}）。`,
        isTest: false,
        dedupKey: envelope.dedupKey,
        incidentId: envelope.incidentId,
        coordinationMode: mode,
        externalBridgeStatus: EXTERNAL_BRIDGE_STATUS.CODE,
      });
      return { action: "suppressed_external_primary", entry, envelope };
    }

    if (mode === COORDINATION_MODES.OBSERVE_ONLY) {
      const entry = this._recordHistory({
        id: `ntf-${now}-${this.history.length + 1}`,
        at: now,
        type: eventType,
        severity: evaluated.severity,
        title: `${title} [仅观察模式已静音]`,
        body,
        outcome: "suppressed_muted",
        delivered: false,
        detail: "当前处于“仅观察静音”模式，仅更新状态栏与面板，不触发桌面弹窗。",
        isTest: false,
        dedupKey: envelope.dedupKey,
        incidentId: envelope.incidentId,
        coordinationMode: mode,
        externalBridgeStatus: EXTERNAL_BRIDGE_STATUS.CODE,
      });
      return { action: "suppressed_muted", entry, envelope };
    }

    if (config.coordination.standaloneAutoPushLocked !== false) {
      const entry = this._recordHistory({
        id: `ntf-${now}-${this.history.length + 1}`,
        at: now,
        type: eventType,
        severity: evaluated.severity,
        title: `${title} [独立审阅锁定 · 未发真实通知]`,
        body,
        outcome: "suppressed_standalone_review_locked",
        delivered: false,
        detail: `${PLUGIN_VERSION} 默认锁定独立模式真实自动推送，仅保留审阅与演练记录，防止与现有 guard 重复。`,
        isTest: false,
        dedupKey: envelope.dedupKey,
        incidentId: envelope.incidentId,
        coordinationMode: mode,
        externalBridgeStatus: EXTERNAL_BRIDGE_STATUS.CODE,
      });
      return { action: "suppressed_standalone_review_locked", entry, envelope };
    }

    const result = await this._dispatchDesktop({
      type: eventType,
      severity: evaluated.severity,
      title,
      body,
      envelope,
      isTest: false,
    });
    return { action: eventType, ...result, envelope };
  }
}
