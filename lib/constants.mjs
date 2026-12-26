/**
 * Core constants, defaults, legacy upgrade migration, limits, and metadata
 * for orca-hardfire (internal id: mac-mem-watch, 0.1.2-rc.5+hardfire).
 * Node built-in only, zero external dependencies.
 */

export const PLUGIN_ID = "mac-mem-watch";
export const PLUGIN_NAME = "Hardfire for Orca";
export const PLUGIN_VERSION = "0.1.3";
export const BUILD_TAG = "hardfire";
export const FULL_BUILD_VERSION = PLUGIN_VERSION;
export const CONTRACT_ENGINE = ">=1.4.320";
export const SCHEMA_VERSION = 2;
export const CANDIDATE_POLICY_VERSION = "0.1.2-rc.5";
export const CPU_SAMPLE_SOURCE = "os_cpus_times_delta";
export const PANEL_ID = "memory-panel";
export const OPEN_PANEL_COMMAND_ID = "mac-mem-watch.openPanel";
export const STATUS_BAR_ICON = "layers";

export const IPC_WIRE_BUDGET = Object.freeze({
  PROTOCOL_VERSION: 3,
  HOST_HARD_LIMIT_BYTES: 262144, // 256 KiB Orca host IPC hard cap
  MAX_MESSAGE_BYTES: 65536, // 64 KiB strict rc.3 ceiling (>= 196 KiB / 75% safety margin)
  ENVELOPE_RESERVE_BYTES: 1024, // Explicit reserve for host IPC envelope metadata
  MAX_FIRST_SCREEN_BYTES: 49152, // 48 KiB ceiling for first-screen summary snapshot
  MAX_DETAIL_PAGE_BYTES: 32768, // 32 KiB ceiling per on-demand detail / history page
  MAX_ITEM_NAME_CHUNK_BYTES: 4096, // 4 KiB UTF-8 chunk ceiling for overlong single item continuation
  DEFAULT_DETAIL_PAGE_SIZE: 12,
  MAX_DETAIL_PAGE_SIZE: 40,
  DEFAULT_HISTORY_PAGE_SIZE: 40,
  MAX_HISTORY_PAGE_SIZE: 100,
});

export const STORAGE_KEYS = Object.freeze({
  CONFIG: "mac-mem-watch:config:v1",
  ALERT_STATE: "mac-mem-watch:alert-state:v1",
  HISTORY: "mac-mem-watch:history:v1",
  INTRADAY: "mac-mem-watch:intraday:v1",
  CATEGORY_TRENDS: "mac-mem-watch:category-trends:v1",
  NOTIFICATION_LOG: "mac-mem-watch:notification-log:v1",
  GUARD_EVENTS: "mac-mem-watch:guard-events:v1",
});

export const LIMITS = Object.freeze({
  MAX_HISTORY_SAMPLES: 120,
  MAX_PERSISTED_SAMPLES: 90,
  MAX_RSS_HISTORY_SNAPSHOTS: 48,
  MAX_CATEGORY_TREND_POINTS: 16,
  MAX_UNKNOWN_BREAKDOWN_ITEMS: 12,
  MAX_INSTANCES_PER_CATEGORY: 6,
  MAX_CHILDREN_PER_INSTANCE: 5,
  MAX_NOTIFICATION_HISTORY: 50,
  MAX_TREE_ROOTS: 24,
  MAX_TREE_NODES: 90,
  MAX_TOP_GROWERS: 8,
  COMMAND_TIMEOUT_MS: 2500,
  OPEN_PANEL_TIMEOUT_MS: 3000,
  SAMPLE_BUDGET_MS: 4500,
  COMMAND_MAX_BUFFER_BYTES: 2 * 1024 * 1024,
  MIN_INTERVAL_MS: 5000,
  MAX_INTERVAL_MS: 300000,
  FAST_PROBE_INTERVAL_MS: 10000,
  FULL_SAMPLE_CLOSED_INTERVAL_MS: 30000,
  STALE_THRESHOLD_MS: 35000,
  SLEEP_JUMP_MULTIPLIER: 2.5,
  SLEEP_JUMP_MIN_GAP_MS: 30000,
  MAX_PROCESS_NAME_LENGTH: 64,
  MAX_HOST_NAME_LENGTH: 128,
  DARWIN_UCOMM_MAXLEN: 15,
  RECENT_5M_WINDOW_MINUTES: 5,
  MAX_OPEN_PANELS: 8,
  MAX_CLOSED_PANEL_TOMBSTONES: 32,
  PANEL_LEASE_TTL_MS: 35000,
  PANEL_TOMBSTONE_TTL_MS: 90000,
});

/**
 * Verified macOS kernel memory pressure levels ONLY:
 * - normal  <- kern.memorystatus_vm_pressure_level === 1 (正常)
 * - warning <- kern.memorystatus_vm_pressure_level === 2 (偏高)
 * - danger  <- kern.memorystatus_vm_pressure_level === 4 (严重)
 * - unknown <- kernel level unavailable / non-darwin / command failed (未知)
 * Never impersonated with 100-free%, physical usage %, swap %, or external guard thresholds.
 */
export const SEVERITY = Object.freeze({
  UNKNOWN: "unknown",
  NORMAL: "normal",
  WARNING: "warning",
  DANGER: "danger",
});

export const SEVERITY_META = Object.freeze({
  unknown: Object.freeze({
    id: "unknown",
    label: "未知",
    shortLabel: "未知",
    icon: "?",
    tone: "neutral",
    rank: -1,
    description: "macOS 内核内存压力等级缺失或当前环境不支持，绝不以物理占用、100-空闲% 或外部阈值冒充。",
  }),
  normal: Object.freeze({
    id: "normal",
    label: "正常",
    shortLabel: "正常",
    icon: "●",
    tone: "success",
    rank: 0,
    description: "macOS 内核内存压力等级为 Normal (Level 1)，系统内存压力平稳。",
  }),
  warning: Object.freeze({
    id: "warning",
    label: "偏高",
    shortLabel: "偏高",
    icon: "▲",
    tone: "warning",
    rank: 2,
    description: "macOS 内核内存压力等级为 Warn (Level 2)，系统内存压力偏高。",
  }),
  danger: Object.freeze({
    id: "danger",
    label: "严重",
    shortLabel: "严重",
    icon: "◆",
    tone: "danger",
    rank: 3,
    description: "macOS 内核内存压力等级为 Critical (Level 4)，系统内存严重承压。",
  }),
});

export const STATUS_BAR_EXTRA_STATES = Object.freeze({
  init: Object.freeze({
    code: "init",
    label: "初始化",
    icon: "…",
    tone: "neutral",
  }),
  paused: Object.freeze({
    code: "paused",
    label: "已暂停",
    icon: "‖",
    tone: "neutral",
  }),
  stale: Object.freeze({
    code: "stale",
    label: "过时",
    icon: "⏱",
    tone: "neutral",
  }),
});

export const CATEGORIES = Object.freeze({
  codex: Object.freeze({
    id: "codex",
    label: "Codex",
    shortLabel: "Codex",
    displayLabel: "Codex",
    isHarness: true,
    description: "Codex CLI / Desktop（含 Codex (Aperitif 等 15 字符截断名）及其明确派生的子执行器（每进程仅计一次）。",
  }),
  claude_code: Object.freeze({
    id: "claude_code",
    label: "Claude Code",
    shortLabel: "Claude Code",
    displayLabel: "Claude Code",
    isHarness: true,
    description: "Claude Code CLI / Harness 及其明确派生的子执行器（每进程仅计一次）。",
  }),
  dsh: Object.freeze({
    id: "dsh",
    label: "DeepSeek Harness",
    shortLabel: "DeepSeek Harness",
    displayLabel: "DeepSeek Harness",
    isHarness: true,
    description: "DeepSeek Harness（dsh / DeepSeek Harnes 等）及其明确派生的子执行器（每进程仅计一次）。",
  }),
  agy: Object.freeze({
    id: "agy",
    label: "AGY",
    shortLabel: "AGY",
    displayLabel: "AGY",
    isHarness: true,
    description: "AGY / Antigravity Harness 及其明确派生的子执行器（每进程仅计一次）。",
  }),
  other_agent: Object.freeze({
    id: "other_agent",
    label: "其他 Agent",
    shortLabel: "其他 Agent",
    displayLabel: "其他 Agent",
    isHarness: true,
    description: "其他明确识别的 Agent CLI / Harness 及其派生子执行器。",
  }),
  orca_runtime: Object.freeze({
    id: "orca_runtime",
    label: "orca-runtime",
    shortLabel: "orca-runtime",
    displayLabel: "orca-runtime",
    isHarness: false,
    description: "orca-runtime 宿主及其明确派生的运行时工作进程（不盲猜独立 node / python）。",
  }),
  ade: Object.freeze({
    id: "ade",
    label: "Orca / ADE",
    shortLabel: "ADE",
    displayLabel: "Orca / ADE",
    isHarness: false,
    description: "Orca / IDE / 代码编辑器主进程及明确语言服务（不将独立 node / python 一概算 ADE）。",
  }),
  wechat_devtools: Object.freeze({
    id: "wechat_devtools",
    label: "微信开发者工具",
    shortLabel: "微信开发者工具",
    displayLabel: "微信开发者工具",
    isHarness: false,
    description: "wechatwebdevtool / 微信开发者工具宿主及其明确派生的 nwjs / 渲染与编译子执行器。",
  }),
  browser: Object.freeze({
    id: "browser",
    label: "浏览器",
    shortLabel: "浏览器",
    displayLabel: "浏览器",
    isHarness: false,
    description: "浏览器宿主、渲染页签、GPU 与网络辅助子执行器。",
  }),
  build_sim: Object.freeze({
    id: "build_sim",
    label: "构建/模拟",
    shortLabel: "构建/模拟",
    displayLabel: "构建/模拟",
    isHarness: false,
    description: "编译器、打包器、iOS/Android 模拟器、容器与虚拟机。",
  }),
  system: Object.freeze({
    id: "system",
    label: "系统",
    shortLabel: "系统",
    displayLabel: "系统",
    isHarness: false,
    description: "macOS 内核、窗口服务、索引与其他系统守护进程。",
  }),
  unknown: Object.freeze({
    id: "unknown",
    label: "未知",
    shortLabel: "未知",
    displayLabel: "未知",
    isHarness: false,
    description: "归属不明的进程（在界面中诚实细分为独立 Node / Py、Electron / 终端与其他未知，可点击展开核对，绝不硬猜归属）。",
  }),
});

export const CATEGORY_ORDER = Object.freeze([
  "codex",
  "claude_code",
  "dsh",
  "agy",
  "other_agent",
  "orca_runtime",
  "ade",
  "wechat_devtools",
  "browser",
  "build_sim",
  "system",
  "unknown",
]);

/**
 * Honest sub-classifications within `unknown` using ONLY authorized `ucomm` + parent-child structure.
 * Never guesses which Agent/IDE owns a generic `node` or `python` without a verified Harness ancestor.
 */
export const UNKNOWN_SUBGROUPS = Object.freeze({
  standalone_runtime: Object.freeze({
    id: "standalone_runtime",
    label: "独立 Node / Py",
    shortLabel: "独立 Node / Py",
    parentCategory: "unknown",
  }),
  electron_terminal: Object.freeze({
    id: "electron_terminal",
    label: "Electron / 终端",
    shortLabel: "Electron / 终端",
    parentCategory: "unknown",
  }),
  other_unknown: Object.freeze({
    id: "other_unknown",
    label: "其他未知",
    shortLabel: "其他未知",
    parentCategory: "unknown",
  }),
});

export const CORE_VISIBLE_CATEGORIES = Object.freeze([
  "codex",
  "claude_code",
  "dsh",
  "agy",
  "orca_runtime",
  "ade",
  "wechat_devtools",
  "browser",
  "unknown",
]);

export const COORDINATION_MODES = Object.freeze({
  EXTERNAL_PRIMARY_SILENT: "external_primary_silent",
  LOCAL_PRIMARY: "local_primary",
  OBSERVE_ONLY: "observe_only",
});

export const EXTERNAL_BRIDGE_STATUS = Object.freeze({
  CODE: "proposed_unreleased",
  LABEL: "guard 唯一主发（未接入 / 拟议只读适配）",
  FIXED_LOG_PATH: "~/.local/share/resource-guard/alerts.jsonl",
  DETAIL:
    "0.1.3 默认以现有 guard 为唯一主发：首次启动不读取任何外部文件、绝不自动发通知、不更改真实守护策略；无权读日志时仍立即通过低开销 macOS 内核等级刷新底栏，授权后只读展示固定匿名日志与桌面/总办双渠道事实，绝不补发。",
  DUPLICATE_WARNING:
    "防重复红线：默认锁定本地自动推送并禁止自动切回独立模式；若与外部 guard 主发同时开启真实推送将造成重复告警。",
});

export const GUARD_LATENCY_PROFILE = Object.freeze({
  guardSampleIntervalSec: 300,
  guardConsecutiveSamples: 2,
  guardWorstCasePushLatencySec: 600,
  guardBestCasePushLatencySec: 300,
  pluginFastProbeIntervalSec: 10,
  pluginFullSampleClosedIntervalSec: 30,
  differenceExplanation:
    "现有外部 guard 守护每 300 秒采样且常规转态需连续 2 次，因此外部告警推送最坏时延约 600 秒（最快约 300 秒）；本插件在关闭侧栏时采用 10 秒低开销内核级快速探测更新底栏（仅 2 条 sysctl），将本机底栏感知刷新时延控制在约 10 秒内，同时不修改 guard 配置、不发第二个横幅。",
  advisoryGuardOptimization:
    "只读建议（不自动修改外部守护）：若需缩短 guard 自身推送时延且保持低开销，可在 guard 侧采用分层探测（常规 300s；当 sysctl kern.memorystatus_vm_pressure_level >= 2 时临时缩短确认间隔至 30~60s，连续 2 次即触发，恢复后回退 300s）。",
});

export const REFERENCE_THRESHOLDS_SPEC = Object.freeze({
  ramBusyThresholdPct: 90,
  ramBusyNote:
    "公开参考默认物理 RAM 已用 ≥ 90% 仅记为“繁忙”参考线，绝不单独判定为偏高或严重，也不替代 macOS 内核压力等级。",
  cpuWarningPct: 70,
  cpuDangerPct: 90,
  cpuNormNote:
    "整机 CPU 归一百分比 = Σ(进程 %CPU) / 逻辑核心数（上限 100%），与内存完全分开统计，不替代 macOS 内核内存压力等级。",
  pressureReferenceThresholdsPct: Object.freeze([75, 88, 95]),
  pressureReferenceNote:
    "压力参考刻度 75% / 88% / 95% 为独立口径，严禁与物理已用百分比或系统可用百分比（memory_pressure -Q）混算或倒推。",
  externalGuardPressureIndexPct: 90,
  externalGuardPressureNote:
    "外部 guard 口径的压力指数 90% 仅作外部参考展示，绝不用 100 - 空闲内存% 或物理占用% 冒充本机内核压力等级。",
  compressedWarningGiB: 6,
  swapUsageWarningPct: 80,
  upstreamReferencePolicy: Object.freeze({
    sourceNote: "公开说明参考默认值（不代表本机已实装行为，亦不改写本机 guard）",
    strainedConsecutiveSamples: 2,
    criticalFirstSample: true,
    escalateImmediately: true,
    recoveryBelowStrainedMinutes: 2,
    criticalReminderMinutes: 10,
    maxNotificationsPerHour: 6,
    maxStrainedPerHour: 3,
    maxCriticalPerHour: 5,
    deliveryDistinction:
      "严格区分三阶段：① 底栏刷新（statusBar.update）；② Orca 转交系统（notifications.show 返回 delivered=true）；③ 实际可见（受专注模式/系统通知开关影响，不能由 API 回执假定人眼已读）。",
  }),
  jetsamPanic48h: Object.freeze({
    available: false,
    label: "48h 新增异常崩溃计数",
    detail: "无同口径只读指标：本插件严格禁止读取系统崩溃日志，绝不冒充该项指标。",
  }),
  triageCooldownMinutes: 60,
  triageCooldownNote:
    "既有 60 分钟为分诊冷却窗口，绝不能当作通知已成功送达，亦绝不能当作系统已恢复正常。",
});

export const FLEET_COEXISTENCE_NOTE =
  "与 Fleet 完全并行共存：不探测、不修改、不干扰 Fleet 进程、配置或状态栏项。";

export const GIB = 1024 * 1024 * 1024;
export const MIB = 1024 * 1024;
export const KIB = 1024;

export function createDefaultConfig() {
  return {
    schemaVersion: SCHEMA_VERSION,
    policyVersion: CANDIDATE_POLICY_VERSION,
    paused: false,
    intervalMs: 10000,
    fastProbeIntervalMs: LIMITS.FAST_PROBE_INTERVAL_MS,
    fullSampleClosedIntervalMs: LIMITS.FULL_SAMPLE_CLOSED_INTERVAL_MS,
    staleThresholdMs: LIMITS.STALE_THRESHOLD_MS,
    thresholds: {
      ramBusyPct: 90,
      pressureRefBusyPct: 75,
      pressureRefStrainedPct: 88,
      pressureRefCriticalPct: 95,
      warningSwapGiB: 4,
      dangerSwapGiB: 8,
      warningSwapUsagePct: 80,
      warningCompressedGiB: 6,
      dangerCompressedGiB: 10,
      warningSwapRateMiBPerMin: 512,
      dangerSwapRateMiBPerMin: 1024,
      warningGrowthMiBPerMin: 768,
    },
    notifications: {
      debounceSamples: 2,
      dangerDebounceSamples: 1,
      recoveryDebounceSamples: 2,
      recoveryRearmDurationMs: 0,
      cooldownMs: 10 * 60 * 1000,
      criticalReminderIntervalMs: 10 * 60 * 1000,
      restartDedupWindowMs: 10 * 60 * 1000,
      maxNotificationsPerHour: 6,
      maxWarningPerHour: 3,
      maxCriticalPerHour: 5,
      notifyOnRecovery: true,
    },
    coordination: {
      mode: COORDINATION_MODES.EXTERNAL_PRIMARY_SILENT,
      guardReadAuthorized: false,
      standaloneAutoPushLocked: true,
      externalSenderLabel: "现有 resource-guard（唯一主发 / 未接入）",
      dedupNamespace: PLUGIN_ID,
      bucketSeconds: 300,
    },
    ui: {
      theme: "light",
      rankTab: "rss",
      chartType: "line",
    },
  };
}

export function sanitizeConfigWithMigration(rawConfig) {
  const defaults = createDefaultConfig();
  if (!rawConfig || typeof rawConfig !== "object") {
    return {
      config: defaults,
      migratedFromLegacyStandalone: false,
      migrationReason: null,
    };
  }

  const clampInt = (value, min, max, fallback) => {
    const n = Number(value);
    if (!Number.isFinite(n)) return fallback;
    return Math.min(max, Math.max(min, Math.round(n)));
  };

  const clampNum = (value, min, max, fallback) => {
    const n = Number(value);
    if (!Number.isFinite(n)) return fallback;
    return Math.min(max, Math.max(min, Number(n.toFixed(2))));
  };

  const isLegacy010 =
    !rawConfig.schemaVersion || Number(rawConfig.schemaVersion) < SCHEMA_VERSION;
  const isDifferentCandidatePolicy =
    !isLegacy010 && rawConfig.policyVersion !== CANDIDATE_POLICY_VERSION;

  const t = rawConfig.thresholds && typeof rawConfig.thresholds === "object" ? rawConfig.thresholds : {};
  const n = rawConfig.notifications && typeof rawConfig.notifications === "object" ? rawConfig.notifications : {};
  const c = rawConfig.coordination && typeof rawConfig.coordination === "object" ? rawConfig.coordination : {};
  const u = rawConfig.ui && typeof rawConfig.ui === "object" ? rawConfig.ui : {};

  const warningSwapGiB = clampNum(t.warningSwapGiB, 0.5, 64, defaults.thresholds.warningSwapGiB);
  const dangerSwapGiB = clampNum(
    t.dangerSwapGiB,
    Math.max(warningSwapGiB + 0.5, 1),
    128,
    defaults.thresholds.dangerSwapGiB,
  );
  const warningSwapUsagePct = clampInt(
    t.warningSwapUsagePct,
    50,
    98,
    defaults.thresholds.warningSwapUsagePct,
  );
  const warningCompressedGiB = clampNum(
    t.warningCompressedGiB,
    1,
    128,
    defaults.thresholds.warningCompressedGiB,
  );
  const dangerCompressedGiB = clampNum(
    t.dangerCompressedGiB,
    Math.max(warningCompressedGiB + 1, 2),
    256,
    defaults.thresholds.dangerCompressedGiB,
  );

  const validModes = new Set(Object.values(COORDINATION_MODES));
  let mode = validModes.has(c.mode) ? c.mode : defaults.coordination.mode;
  let guardReadAuthorized = c.guardReadAuthorized === true;
  let standaloneAutoPushLocked =
    typeof c.standaloneAutoPushLocked === "boolean"
      ? c.standaloneAutoPushLocked
      : true;

  let migratedFromLegacyStandalone = false;
  let migrationReason = null;

  if (isLegacy010 || isDifferentCandidatePolicy) {
    if (mode === COORDINATION_MODES.LOCAL_PRIMARY || !c.mode) {
      migratedFromLegacyStandalone = true;
      migrationReason =
        "检测到旧版独立告警配置，已自动安全迁移至 guard 唯一主发只读联动模式并锁定本地自动推送，防止升级后重复或无意自动发通知。";
    }
    mode = COORDINATION_MODES.EXTERNAL_PRIMARY_SILENT;
    standaloneAutoPushLocked = true;
    guardReadAuthorized = false;
  }

  const validThemes = new Set(["light", "dark", "auto"]);
  const theme = validThemes.has(u.theme) ? u.theme : defaults.ui.theme;
  const validRankTabs = new Set(["rss", "growth"]);
  const rankTab = validRankTabs.has(u.rankTab) ? u.rankTab : defaults.ui.rankTab;
  const validChartTypes = new Set(["line", "bar"]);
  const chartType = validChartTypes.has(u.chartType) ? u.chartType : defaults.ui.chartType;

  const safeLabel =
    typeof c.externalSenderLabel === "string" && c.externalSenderLabel.trim()
      ? c.externalSenderLabel.trim().slice(0, 48)
      : defaults.coordination.externalSenderLabel;

  const safeNamespace =
    typeof c.dedupNamespace === "string" && /^[a-z0-9][a-z0-9._-]{1,39}$/.test(c.dedupNamespace.trim())
      ? c.dedupNamespace.trim()
      : defaults.coordination.dedupNamespace;

  const intervalMs = clampInt(
    rawConfig.intervalMs,
    LIMITS.MIN_INTERVAL_MS,
    LIMITS.MAX_INTERVAL_MS,
    defaults.intervalMs,
  );
  const fastProbeIntervalMs = clampInt(
    rawConfig.fastProbeIntervalMs,
    LIMITS.MIN_INTERVAL_MS,
    60000,
    defaults.fastProbeIntervalMs,
  );
  const fullSampleClosedIntervalMs = clampInt(
    rawConfig.fullSampleClosedIntervalMs,
    fastProbeIntervalMs,
    LIMITS.MAX_INTERVAL_MS,
    defaults.fullSampleClosedIntervalMs,
  );
  const staleThresholdMs = clampInt(
    rawConfig.staleThresholdMs,
    Math.max(15000, fastProbeIntervalMs * 2),
    600000,
    defaults.staleThresholdMs,
  );

  return {
    config: {
      schemaVersion: SCHEMA_VERSION,
      policyVersion: CANDIDATE_POLICY_VERSION,
      paused: Boolean(rawConfig.paused),
      intervalMs,
      fastProbeIntervalMs,
      fullSampleClosedIntervalMs,
      staleThresholdMs,
      thresholds: {
        ramBusyPct: clampInt(t.ramBusyPct, 70, 98, defaults.thresholds.ramBusyPct),
        pressureRefBusyPct: clampInt(t.pressureRefBusyPct, 50, 90, defaults.thresholds.pressureRefBusyPct),
        pressureRefStrainedPct: clampInt(t.pressureRefStrainedPct, 60, 95, defaults.thresholds.pressureRefStrainedPct),
        pressureRefCriticalPct: clampInt(t.pressureRefCriticalPct, 75, 99, defaults.thresholds.pressureRefCriticalPct),
        warningSwapGiB,
        dangerSwapGiB,
        warningSwapUsagePct,
        warningCompressedGiB,
        dangerCompressedGiB,
        warningSwapRateMiBPerMin: clampInt(
          t.warningSwapRateMiBPerMin,
          64,
          8192,
          defaults.thresholds.warningSwapRateMiBPerMin,
        ),
        dangerSwapRateMiBPerMin: clampInt(
          t.dangerSwapRateMiBPerMin,
          128,
          16384,
          defaults.thresholds.dangerSwapRateMiBPerMin,
        ),
        warningGrowthMiBPerMin: clampInt(
          t.warningGrowthMiBPerMin,
          128,
          16384,
          defaults.thresholds.warningGrowthMiBPerMin,
        ),
      },
      notifications: {
        debounceSamples: clampInt(n.debounceSamples, 1, 10, defaults.notifications.debounceSamples),
        dangerDebounceSamples: clampInt(
          n.dangerDebounceSamples,
          1,
          5,
          defaults.notifications.dangerDebounceSamples,
        ),
        recoveryDebounceSamples: clampInt(
          n.recoveryDebounceSamples,
          1,
          10,
          defaults.notifications.recoveryDebounceSamples,
        ),
        recoveryRearmDurationMs: clampInt(
          n.recoveryRearmDurationMs,
          0,
          30 * 60 * 1000,
          defaults.notifications.recoveryRearmDurationMs,
        ),
        cooldownMs: clampInt(n.cooldownMs, 60 * 1000, 120 * 60 * 1000, defaults.notifications.cooldownMs),
        criticalReminderIntervalMs: clampInt(
          n.criticalReminderIntervalMs,
          60 * 1000,
          120 * 60 * 1000,
          defaults.notifications.criticalReminderIntervalMs,
        ),
        restartDedupWindowMs: clampInt(
          n.restartDedupWindowMs,
          60 * 1000,
          120 * 60 * 1000,
          defaults.notifications.restartDedupWindowMs,
        ),
        maxNotificationsPerHour: clampInt(
          n.maxNotificationsPerHour,
          1,
          30,
          defaults.notifications.maxNotificationsPerHour,
        ),
        maxWarningPerHour: clampInt(
          n.maxWarningPerHour,
          1,
          20,
          defaults.notifications.maxWarningPerHour,
        ),
        maxCriticalPerHour: clampInt(
          n.maxCriticalPerHour,
          1,
          20,
          defaults.notifications.maxCriticalPerHour,
        ),
        notifyOnRecovery:
          typeof n.notifyOnRecovery === "boolean"
            ? n.notifyOnRecovery
            : defaults.notifications.notifyOnRecovery,
      },
      coordination: {
        mode,
        guardReadAuthorized,
        standaloneAutoPushLocked,
        externalSenderLabel: safeLabel,
        dedupNamespace: safeNamespace,
        bucketSeconds: clampInt(c.bucketSeconds, 60, 3600, defaults.coordination.bucketSeconds),
      },
      ui: {
        theme,
        rankTab,
        chartType,
      },
    },
    migratedFromLegacyStandalone,
    migrationReason,
  };
}

export function sanitizeConfig(rawConfig) {
  return sanitizeConfigWithMigration(rawConfig).config;
}
