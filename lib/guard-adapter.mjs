/**
 * External resource-guard read-only adapter & guard.v1 dual-channel JSONL parser (orca-hardfire 0.1.2-rc.1).
 *
 * Strict Security, Honesty & Dual-Channel Rules:
 * - Fixed path ONLY: ~/.local/share/resource-guard/alerts.jsonl (never accepts arbitrary paths).
 * - First start NEVER reads any file (`authorizedByUser` defaults to false).
 * - Strictly read-only, rejects symlinks (`lstat` + `O_NOFOLLOW`), caps tail bytes/lines,
 *   rejects corrupted lines, non-allowlisted fields, and sensitive fields/values.
 * - Explicitly separates Desktop channel and Zongban/HQ channel delivery facts:
 *   - Desktop shown/delivered NEVER implies human has read it (`humanReadConfirmed: false`).
 *   - Zongban `not_received` or `no_active_sender_terminal` or missing `message_id` NEVER counts as success!
 *   - Unknown values NEVER count as success or recovery.
 *   - 60m triage cooldown NEVER counts as successful delivery or recovery.
 * - Same `event_id` retries update the original entry in place (never duplicate);
 *   out-of-order stale receipts never overwrite newer state; escalation/recovery use new `seq`;
 *   `memory` and `disk` resources are strictly isolated.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export const GUARD_CONTRACT_STATUS = Object.freeze({
  CODE: "proposed_unreleased",
  LABEL: "未接入 / 拟议只读适配",
  FIXED_DISPLAY_PATH: "~/.local/share/resource-guard/alerts.jsonl",
  DETAIL:
    "默认以现有 guard 为唯一主发；首次启动不读取任何文件，仅在您明确授权后只读解析固定匿名日志与桌面/总办双渠道事实，绝不补发。",
});

export const GUARD_LIMITS = Object.freeze({
  MAX_READ_BYTES: 256 * 1024,
  MAX_LINE_BYTES: 2048,
  MAX_LINES_PER_POLL: 500,
  MAX_EVENTS_RETAINED: 60,
  MAX_EVENTS_PER_RESOURCE: 30,
  MAX_RECEIPT_HISTORY_PER_EVENT: 10,
  MAX_FIELD_LEN: 96,
});

// Strict 7-field top-level allowlist per proposed guard.v1 anonymous JSONL schema
export const GUARD_ALLOWED_FIELDS = Object.freeze([
  "event_id",
  "resource",
  "phase",
  "severity",
  "ts",
  "source",
  "delivery",
]);

const ALLOWED_FIELD_SET = new Set(GUARD_ALLOWED_FIELDS);

// Sensitive key rejection (top-level and inside delivery; message_id is explicitly allowlisted separately)
const SENSITIVE_FIELD_REGEX =
  /(cmd|cmdline|command|args|argv|env|environ|path|filepath|cwd|dir|home|user|username|account|email|host|hostname|ip|token|secret|password|passwd|auth|cookie|session|tty|stdout|stderr|stack|trace|crash|panic|jetsam|ips|repo|device|serial|uuid_hw|raw|payload|body|detail)/i;

// Strict event ID format: guard.v1:<memory|disk>:<episode_id>:<seq>
const EVENT_ID_REGEX = /^guard\.v1:(memory|disk):([A-Za-z0-9_-]{1,64}):([1-9]\d{0,8})$/;
const ANON_MESSAGE_ID_REGEX = /^[A-Za-z0-9._:-]{3,64}$/;

const VALID_RESOURCES = new Set(["memory", "disk"]);

const PHASE_MAP = Object.freeze({
  alert: { code: "alert", label: "异常触发", isRecovered: false },
  trigger: { code: "alert", label: "异常触发", isRecovered: false },
  escalate: { code: "escalation", label: "告警升级", isRecovered: false },
  escalation: { code: "escalation", label: "告警升级", isRecovered: false },
  update: { code: "update", label: "持续更新", isRecovered: false },
  reminder: { code: "reminder", label: "持续提醒", isRecovered: false },
  recover: { code: "recovery", label: "已恢复", isRecovered: true },
  recovery: { code: "recovery", label: "已恢复", isRecovered: true },
  resolved: { code: "recovery", label: "已恢复", isRecovered: true },
  triage_cooldown: { code: "triage_cooldown", label: "分诊冷却(60m)", isRecovered: false },
});

const SEVERITY_MAP = Object.freeze({
  normal: { code: "normal", label: "正常", rank: 0 },
  info: { code: "normal", label: "信息", rank: 0 },
  elevated: { code: "elevated", label: "关注", rank: 1 },
  warn: { code: "warning", label: "警告", rank: 2 },
  warning: { code: "warning", label: "警告", rank: 2 },
  critical: { code: "danger", label: "严重", rank: 3 },
  danger: { code: "danger", label: "严重", rank: 3 },
});

const DESKTOP_STATE_MAP = Object.freeze({
  shown: { code: "shown", label: "桌面已展示（不代表本人已读）", isSuccess: true, precedence: 4 },
  displayed: { code: "shown", label: "桌面已展示（不代表本人已读）", isSuccess: true, precedence: 4 },
  delivered: { code: "delivered", label: "桌面已提交（不代表本人已读）", isSuccess: true, precedence: 4 },
  sent: { code: "delivered", label: "桌面已提交（不代表本人已读）", isSuccess: true, precedence: 4 },
  undelivered: { code: "undelivered", label: "桌面未送达（插件不补发）", isSuccess: false, precedence: 3 },
  failed: { code: "failed", label: "桌面失败（插件不补发）", isSuccess: false, precedence: 3 },
  error: { code: "failed", label: "桌面失败（插件不补发）", isSuccess: false, precedence: 3 },
  retrying: { code: "retrying", label: "桌面重试中（同 ID）", isSuccess: false, precedence: 2 },
  pending: { code: "pending", label: "桌面投递中", isSuccess: false, precedence: 1 },
  triage_cooldown: { code: "triage_cooldown", label: "60m分诊冷却（非成功/非恢复）", isSuccess: false, precedence: 2 },
  cooldown: { code: "triage_cooldown", label: "60m分诊冷却（非成功/非恢复）", isSuccess: false, precedence: 2 },
  suppressed: { code: "suppressed", label: "桌面已抑制（非成功）", isSuccess: false, precedence: 2 },
  skipped: { code: "suppressed", label: "桌面已跳过（非成功）", isSuccess: false, precedence: 2 },
});

const ZONGBAN_STATE_MAP = Object.freeze({
  delivered: { code: "delivered", label: "总办已送达", isCandidateSuccess: true, precedence: 5 },
  sent: { code: "delivered", label: "总办已送达", isCandidateSuccess: true, precedence: 5 },
  received: { code: "delivered", label: "总办已接收", isCandidateSuccess: true, precedence: 5 },
  not_received: { code: "not_received", label: "总办未收到", isCandidateSuccess: false, precedence: 3 },
  no_active_sender_terminal: {
    code: "no_active_sender_terminal",
    label: "总办未送达（无活跃发送终端）",
    isCandidateSuccess: false,
    precedence: 3,
  },
  undelivered: { code: "undelivered", label: "总办未送达", isCandidateSuccess: false, precedence: 3 },
  failed: { code: "failed", label: "总办发送失败", isCandidateSuccess: false, precedence: 3 },
  error: { code: "failed", label: "总办发送失败", isCandidateSuccess: false, precedence: 3 },
  retrying: { code: "retrying", label: "总办重试中（同 ID）", isCandidateSuccess: false, precedence: 2 },
  pending: { code: "pending", label: "总办投递中", isCandidateSuccess: false, precedence: 1 },
  triage_cooldown: { code: "triage_cooldown", label: "60m分诊冷却（非成功/非恢复）", isCandidateSuccess: false, precedence: 2 },
  cooldown: { code: "triage_cooldown", label: "60m分诊冷却（非成功/非恢复）", isCandidateSuccess: false, precedence: 2 },
  suppressed: { code: "suppressed", label: "总办已抑制（非成功）", isCandidateSuccess: false, precedence: 2 },
});

const ALLOWED_DELIVERY_OBJECT_KEYS = new Set([
  "status",
  "state",
  "channel",
  "primary",
  "zongban",
  "hq",
  "desktop",
  "desktop_status",
  "zongban_status",
  "primary_status",
  "reason",
  "zongban_reason",
  "primary_reason",
  "message_id",
  "zongban_message_id",
  "primary_message_id",
  "background_attempt",
  "attempt",
  "triage_cooldown_min",
]);

const KNOWN_CHANNELS = new Set([
  "hq",
  "zongban",
  "primary",
  "desktop",
  "hq_and_desktop",
  "zongban_and_desktop",
  "background",
  "none",
]);

const KNOWN_REASONS = new Set([
  "no_active_sender_terminal",
  "not_received",
  "missing_message_id",
  "permission_denied",
  "focus_mode",
  "triage_cooldown",
  "timeout",
  "channel_unavailable",
]);

function hasDisallowedStringContent(val) {
  if (typeof val !== "string") return false;
  if (val.length > GUARD_LIMITS.MAX_FIELD_LEN) return true;
  if (/[\x00-\x1f\x7f]/.test(val)) return true;
  if (/(?:\/Users\/|\/home\/|\/Library\/|\/var\/|https?:\/\/|\bBearer\s+\S+|\bsk-[A-Za-z0-9]{12,})/i.test(val)) {
    return true;
  }
  return false;
}

export function parseGuardEventId(eventId) {
  if (typeof eventId !== "string") return null;
  const m = eventId.match(EVENT_ID_REGEX);
  if (!m) return null;
  return {
    eventId,
    resource: m[1],
    episodeId: m[2],
    seq: Number(m[3]),
  };
}

function parseTimestampMs(ts) {
  if (typeof ts === "number" && Number.isFinite(ts)) {
    if (ts >= 1e12 && ts < 1e15) return Math.round(ts);
    if (ts >= 1e9 && ts < 1e12) return Math.round(ts * 1000);
    return null;
  }
  if (typeof ts === "string" && ts.trim() && ts.length <= 40) {
    const parsed = Date.parse(ts.trim());
    return Number.isFinite(parsed) ? parsed : null;
  }
  return null;
}

function sanitizeMessageId(raw) {
  if (raw === null || raw === undefined || raw === "") return { value: null, invalid: false };
  if (typeof raw !== "string") return { value: null, invalid: true };
  const trimmed = raw.trim();
  if (!trimmed) return { value: null, invalid: false };
  if (hasDisallowedStringContent(trimmed) || !ANON_MESSAGE_ID_REGEX.test(trimmed)) {
    return { value: null, invalid: true };
  }
  return { value: trimmed, invalid: false };
}

function normalizeDesktopChannel(rawStatus) {
  if (typeof rawStatus !== "string" || !rawStatus.trim()) {
    return {
      status: "unknown",
      label: "桌面状态未知（不假定成功）",
      isSuccess: false,
      humanReadConfirmed: false,
      precedence: 0,
      hasUnknown: true,
      note: "缺少明确桌面状态，不可算成功，且绝不代表本人已读。",
    };
  }
  const key = rawStatus.trim().toLowerCase();
  const mapped = DESKTOP_STATE_MAP[key];
  if (!mapped) {
    return {
      status: "unknown",
      label: "桌面状态未知（不假定成功）",
      isSuccess: false,
      humanReadConfirmed: false,
      precedence: 0,
      hasUnknown: true,
      note: "未识别桌面状态值，按未知处理（绝不假定成功）。",
    };
  }
  return {
    status: mapped.code,
    label: mapped.label,
    isSuccess: mapped.isSuccess,
    humanReadConfirmed: false, // Desktop shown/delivered NEVER proves human read
    precedence: mapped.precedence,
    hasUnknown: false,
    note: mapped.isSuccess
      ? "桌面已展示/提交，但绝不代表本人已读。"
      : "桌面未确认送达，插件在联动模式下绝不自行补发。",
  };
}

function normalizeZongbanChannel(rawStatus, rawReason, rawMessageId) {
  const msgIdCheck = sanitizeMessageId(rawMessageId);
  const messageId = msgIdCheck.value;
  const hasMessageId = Boolean(messageId);

  let reason = null;
  let unknownReason = false;
  if (typeof rawReason === "string" && rawReason.trim()) {
    const rk = rawReason.trim().toLowerCase();
    if (KNOWN_REASONS.has(rk)) {
      reason = rk;
    } else {
      reason = "unknown_reason";
      unknownReason = true;
    }
  }

  // If status itself is omitted/unknown, check whether reason explicitly tells us no_active_sender_terminal
  let key = typeof rawStatus === "string" ? rawStatus.trim().toLowerCase() : "";
  if (!key && reason === "no_active_sender_terminal") {
    key = "no_active_sender_terminal";
  }

  const mapped = key ? ZONGBAN_STATE_MAP[key] : null;
  if (!mapped) {
    return {
      status: "unknown",
      label: "总办状态未知（不假定成功）",
      reason,
      messageId,
      hasMessageId,
      isSuccess: false,
      precedence: 0,
      hasUnknown: true,
      note: hasMessageId
        ? "总办状态未知，即使含 ID 也不假定送达成功。"
        : "总办状态未知且无消息 ID，绝不能算成功。",
    };
  }

  // Hard rule: no_active_sender_terminal OR missing message_id CANNOT count as zongban success!
  const blockedByNoTerminal =
    mapped.code === "no_active_sender_terminal" || reason === "no_active_sender_terminal";
  const isSuccess = mapped.isCandidateSuccess && !blockedByNoTerminal && hasMessageId;

  let label = mapped.label;
  let note = "";
  if (blockedByNoTerminal) {
    label = hasMessageId
      ? "总办未送达（no_active_sender_terminal）"
      : "总办未收到（no_active_sender_terminal · 无消息 ID）";
    note = "检测到 no_active_sender_terminal 且无确认回执，绝不可算成功，插件不自行补发。";
  } else if (mapped.isCandidateSuccess && !hasMessageId) {
    label = "总办缺少消息 ID（不视为已确认送达）";
    note = "虽标注送达但缺少有效消息 ID，保守判定为未确认成功。";
  } else if (isSuccess) {
    label = `总办已确认送达 (${messageId})`;
    note = "总办已返回明确送达状态与匿名消息 ID。";
  } else if (mapped.code === "triage_cooldown") {
    note = "既有 60 分钟为分诊冷却，不能当作成功通知或系统恢复。";
  } else {
    note = hasMessageId
      ? `总办未送达（${mapped.code}），插件不自行补发。`
      : `总办未送达且无消息 ID（${mapped.code}），绝不可算成功，插件不自行补发。`;
  }

  return {
    status: blockedByNoTerminal && mapped.code !== "not_received" ? "no_active_sender_terminal" : mapped.code,
    label,
    reason: reason || (blockedByNoTerminal ? "no_active_sender_terminal" : null),
    messageId,
    hasMessageId,
    isSuccess,
    precedence: isSuccess ? 5 : mapped.precedence,
    hasUnknown: unknownReason || msgIdCheck.invalid,
    note,
  };
}

function summarizeDualChannelDelivery({
  desktop,
  zongban,
  backgroundAttempt,
  rawStatusCode,
  channel,
  triageCooldownMin,
  hasUnknownFieldValue,
}) {
  const isTriageCooldown =
    rawStatusCode === "triage_cooldown" ||
    desktop.status === "triage_cooldown" ||
    zongban.status === "triage_cooldown";

  let code = "unknown";
  let label = "未知状态（不假定成功，插件不补发）";
  let overallStatus = "unknown";
  let overallSuccess = false;
  let precedence = Math.max(desktop.precedence, zongban.precedence);

  if (isTriageCooldown) {
    code = "triage_cooldown";
    overallStatus = "triage_cooldown";
    label = "60分钟分诊冷却（非成功通知/非恢复）";
    overallSuccess = false;
    precedence = 2;
  } else if (zongban.isSuccess && desktop.isSuccess) {
    code = "delivered";
    overallStatus = "confirmed_both";
    label = "总办已确认 · 桌面已展示（不代表本人已读）";
    overallSuccess = true;
    precedence = 6;
  } else if (zongban.isSuccess && !desktop.isSuccess) {
    code = "delivered";
    overallStatus = "zongban_only_confirmed";
    label = `总办已确认 · ${desktop.label}`;
    overallSuccess = true;
    precedence = 5;
  } else if (!zongban.isSuccess && desktop.isSuccess) {
    // Critical drill case: desktop shown, but zongban NOT received / no_active_sender_terminal / no message_id / unknown!
    code =
      zongban.status === "no_active_sender_terminal" || zongban.reason === "no_active_sender_terminal"
        ? "no_active_sender_terminal"
        : zongban.status === "not_received"
          ? "not_received"
          : zongban.status === "failed"
            ? "failed"
            : "partial_unconfirmed";
    overallStatus = "partial_desktop_only_zongban_unconfirmed";
    label = `桌面已展示（不代表已读），但${zongban.label}`;
    overallSuccess = false;
    precedence = 4;
  } else if (
    rawStatusCode === "retrying" ||
    desktop.status === "retrying" ||
    zongban.status === "retrying"
  ) {
    code = "retrying";
    overallStatus = "retrying";
    label = "guard 后台重试中（同 ID，插件不补发）";
    overallSuccess = false;
    precedence = 2;
  } else if (
    rawStatusCode === "pending" ||
    desktop.status === "pending" ||
    zongban.status === "pending"
  ) {
    code = "pending";
    overallStatus = "pending";
    label = "投递中（未确认成功）";
    overallSuccess = false;
    precedence = 1;
  } else if (
    rawStatusCode === "failed" ||
    rawStatusCode === "undelivered" ||
    desktop.status === "failed" ||
    desktop.status === "undelivered" ||
    zongban.status === "failed" ||
    zongban.status === "not_received" ||
    zongban.status === "no_active_sender_terminal"
  ) {
    code =
      zongban.status === "no_active_sender_terminal"
        ? "no_active_sender_terminal"
        : rawStatusCode === "undelivered" || desktop.status === "undelivered"
          ? "undelivered"
          : "failed";
    overallStatus = "failed";
    label = `未送达/失败（${zongban.label}；插件不补发）`;
    overallSuccess = false;
    precedence = 3;
  } else if (rawStatusCode === "suppressed") {
    code = "suppressed";
    overallStatus = "suppressed";
    label = "guard 已抑制（非成功通知）";
    overallSuccess = false;
    precedence = 2;
  }

  return {
    code,
    label,
    overallStatus,
    overallSuccess,
    isSuccessDelivery: overallSuccess,
    isTerminal: overallSuccess,
    isTriageCooldown,
    precedence,
    channel,
    desktopStatus: desktop.status,
    primaryStatus: zongban.status,
    channels: {
      desktop,
      zongban,
    },
    backgroundAttempt,
    attempt: backgroundAttempt.attemptCount,
    triageCooldownMin: isTriageCooldown ? triageCooldownMin || 60 : triageCooldownMin,
    hasUnknownFieldValue: Boolean(hasUnknownFieldValue || desktop.hasUnknown || zongban.hasUnknown),
    rejectedSensitive: false,
  };
}

function normalizeDelivery(rawDelivery) {
  const unknownDesktop = normalizeDesktopChannel(null);
  const unknownZongban = normalizeZongbanChannel(null, null, null);
  const unknownBase = summarizeDualChannelDelivery({
    desktop: unknownDesktop,
    zongban: unknownZongban,
    backgroundAttempt: { attempted: false, attemptCount: null, note: "未标注后台尝试信息" },
    rawStatusCode: "unknown",
    channel: "unknown",
    triageCooldownMin: null,
    hasUnknownFieldValue: true,
  });

  if (rawDelivery === null || rawDelivery === undefined) {
    return unknownBase;
  }

  if (typeof rawDelivery === "string") {
    if (hasDisallowedStringContent(rawDelivery)) {
      return { ...unknownBase, rejectedSensitive: true };
    }
    const key = rawDelivery.trim().toLowerCase();
    const isDesktopKnown = Boolean(DESKTOP_STATE_MAP[key]);
    const isZongbanKnown = Boolean(ZONGBAN_STATE_MAP[key]);
    if (!isDesktopKnown && !isZongbanKnown) {
      return unknownBase;
    }
    const desktop = normalizeDesktopChannel(isDesktopKnown ? key : null);
    // Simple string delivery never carries a verified zongban message_id, so zongban stays unconfirmed/unknown!
    const zongban = normalizeZongbanChannel(
      key === "triage_cooldown" || key === "cooldown" || key === "failed" || key === "undelivered" || key === "retrying" || key === "pending" || key === "no_active_sender_terminal" || key === "not_received"
        ? key
        : null,
      key === "no_active_sender_terminal" ? "no_active_sender_terminal" : null,
      null,
    );
    return summarizeDualChannelDelivery({
      desktop,
      zongban,
      backgroundAttempt: {
        attempted: key === "retrying" || key === "pending",
        attemptCount: null,
        note: "简化字符串回执，无独立渠道与消息 ID 明细",
      },
      rawStatusCode: key === "cooldown" ? "triage_cooldown" : key,
      channel: "unknown",
      triageCooldownMin: key === "triage_cooldown" || key === "cooldown" ? 60 : null,
      hasUnknownFieldValue: zongban.hasUnknown,
    });
  }

  if (typeof rawDelivery === "object" && !Array.isArray(rawDelivery)) {
    for (const k of Object.keys(rawDelivery)) {
      if (!ALLOWED_DELIVERY_OBJECT_KEYS.has(k)) {
        return { ...unknownBase, rejectedSensitive: true };
      }
      if (
        k !== "message_id" &&
        k !== "zongban_message_id" &&
        k !== "primary_message_id" &&
        k !== "zongban_reason" &&
        k !== "primary_reason" &&
        SENSITIVE_FIELD_REGEX.test(k)
      ) {
        return { ...unknownBase, rejectedSensitive: true };
      }
      const v = rawDelivery[k];
      if (typeof v === "string" && hasDisallowedStringContent(v)) {
        return { ...unknownBase, rejectedSensitive: true };
      }
      if (typeof v === "object" && v !== null) {
        return { ...unknownBase, rejectedSensitive: true };
      }
    }

    const rawStatus =
      typeof rawDelivery.status === "string"
        ? rawDelivery.status.trim().toLowerCase()
        : typeof rawDelivery.state === "string"
          ? rawDelivery.state.trim().toLowerCase()
          : "";

    const rawChannel =
      typeof rawDelivery.channel === "string" ? rawDelivery.channel.trim().toLowerCase() : "";
    const channel = KNOWN_CHANNELS.has(rawChannel) ? rawChannel : "unknown";

    const rawDesktop = rawDelivery.desktop ?? rawDelivery.desktop_status ?? (channel === "desktop" ? rawStatus : null);
    const rawZongban =
      rawDelivery.zongban ??
      rawDelivery.zongban_status ??
      rawDelivery.hq ??
      rawDelivery.primary ??
      rawDelivery.primary_status ??
      (channel === "hq" || channel === "zongban" || channel === "primary" ? rawStatus : null);

    const rawReason =
      rawDelivery.zongban_reason ?? rawDelivery.primary_reason ?? rawDelivery.reason ?? null;
    const rawMsgId =
      rawDelivery.zongban_message_id ??
      rawDelivery.primary_message_id ??
      rawDelivery.message_id ??
      null;

    // Validate message_id safety explicitly
    if (typeof rawMsgId === "string" && hasDisallowedStringContent(rawMsgId)) {
      return { ...unknownBase, rejectedSensitive: true };
    }

    const desktop = normalizeDesktopChannel(
      rawDesktop ?? (rawStatus === "triage_cooldown" || rawStatus === "cooldown" ? "triage_cooldown" : null),
    );
    const zongban = normalizeZongbanChannel(
      rawZongban ?? (rawStatus === "triage_cooldown" || rawStatus === "cooldown" ? "triage_cooldown" : null),
      rawReason,
      rawMsgId,
    );

    const attempt =
      typeof rawDelivery.attempt === "number" &&
      Number.isInteger(rawDelivery.attempt) &&
      rawDelivery.attempt >= 1 &&
      rawDelivery.attempt <= 99
        ? rawDelivery.attempt
        : null;

    const attempted =
      typeof rawDelivery.background_attempt === "boolean"
        ? rawDelivery.background_attempt
        : Boolean(attempt && attempt >= 1) || channel === "background";

    const backgroundAttempt = {
      attempted,
      attemptCount: attempt,
      note: attempted
        ? `guard 已在后台尝试投递${attempt ? `（第 ${attempt} 次）` : ""}，是否成功仍以两渠道回执与消息 ID 为准`
        : "未标记后台投递尝试",
    };

    const triageCooldownMin =
      typeof rawDelivery.triage_cooldown_min === "number" &&
      Number.isFinite(rawDelivery.triage_cooldown_min) &&
      rawDelivery.triage_cooldown_min > 0
        ? Math.round(rawDelivery.triage_cooldown_min)
        : null;

    const unknownStatusFlag =
      Boolean(rawStatus) && !DESKTOP_STATE_MAP[rawStatus] && !ZONGBAN_STATE_MAP[rawStatus];

    return summarizeDualChannelDelivery({
      desktop,
      zongban,
      backgroundAttempt,
      rawStatusCode: rawStatus === "cooldown" ? "triage_cooldown" : rawStatus || "unknown",
      channel,
      triageCooldownMin,
      hasUnknownFieldValue:
        unknownStatusFlag || (rawDelivery.channel !== undefined && channel === "unknown"),
    });
  }

  return unknownBase;
}

function utf8ByteLength(str) {
  if (typeof TextEncoder !== "undefined") {
    return new TextEncoder().encode(str).length;
  }
  return Buffer.byteLength(str, "utf8");
}

/**
 * Parses and strictly validates one JSONL line from proposed guard.v1 anonymous log.
 */
export function parseGuardJsonlLine(rawLine) {
  if (typeof rawLine !== "string") {
    return { ok: false, reason: "corrupted_json" };
  }
  const trimmed = rawLine.trim();
  if (!trimmed) {
    return { ok: false, reason: "empty_line" };
  }
  if (utf8ByteLength(trimmed) > GUARD_LIMITS.MAX_LINE_BYTES) {
    return { ok: false, reason: "line_too_long" };
  }

  let obj;
  try {
    obj = JSON.parse(trimmed);
  } catch {
    return { ok: false, reason: "corrupted_json" };
  }

  if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
    return { ok: false, reason: "corrupted_json" };
  }

  for (const key of Object.keys(obj)) {
    if (SENSITIVE_FIELD_REGEX.test(key)) {
      return { ok: false, reason: "sensitive_field_rejected", field: key };
    }
    if (!ALLOWED_FIELD_SET.has(key)) {
      return { ok: false, reason: "unexpected_field_rejected", field: key };
    }
    const val = obj[key];
    if (typeof val === "string" && hasDisallowedStringContent(val)) {
      return { ok: false, reason: "sensitive_value_rejected", field: key };
    }
  }

  const parsedId = parseGuardEventId(obj.event_id);
  if (!parsedId) {
    return { ok: false, reason: "invalid_event_id" };
  }

  const resource = typeof obj.resource === "string" ? obj.resource.trim().toLowerCase() : "";
  if (!VALID_RESOURCES.has(resource) || resource !== parsedId.resource) {
    return { ok: false, reason: "resource_mismatch" };
  }

  const ts = parseTimestampMs(obj.ts);
  if (ts === null) {
    return { ok: false, reason: "invalid_timestamp" };
  }

  const rawPhase = typeof obj.phase === "string" ? obj.phase.trim().toLowerCase() : "";
  const phaseMeta = PHASE_MAP[rawPhase] || {
    code: "unknown",
    label: "未知阶段（不假定恢复）",
    isRecovered: false,
  };
  const unknownPhase = !PHASE_MAP[rawPhase];

  const rawSev = typeof obj.severity === "string" ? obj.severity.trim().toLowerCase() : "";
  const sevMeta = SEVERITY_MAP[rawSev] || {
    code: "unknown",
    label: "未知",
    rank: -1,
  };
  const unknownSeverity = !SEVERITY_MAP[rawSev];

  const rawSource = typeof obj.source === "string" ? obj.source.trim() : "";
  const source =
    rawSource && /^[A-Za-z0-9._:-]{1,48}$/.test(rawSource) ? rawSource : "unknown";

  const delivery = normalizeDelivery(obj.delivery);
  if (delivery.rejectedSensitive) {
    return { ok: false, reason: "sensitive_field_rejected", field: "delivery" };
  }

  const isTriageCooldown =
    phaseMeta.code === "triage_cooldown" || delivery.isTriageCooldown;

  const normalizedDelivery = isTriageCooldown
    ? {
        ...delivery,
        code: "triage_cooldown",
        overallStatus: "triage_cooldown",
        overallSuccess: false,
        isSuccessDelivery: false,
        isTerminal: false,
        isTriageCooldown: true,
        label: "60分钟分诊冷却（非成功通知/非恢复）",
      }
    : delivery;

  return {
    ok: true,
    record: {
      eventId: parsedId.eventId,
      dedupId: parsedId.eventId,
      resource: parsedId.resource,
      episodeId: parsedId.episodeId,
      seq: parsedId.seq,
      phase: phaseMeta.code,
      phaseLabel: phaseMeta.label,
      isRecovered: phaseMeta.isRecovered && !isTriageCooldown,
      severity: sevMeta.code,
      severityLabel: sevMeta.label,
      severityRank: sevMeta.rank,
      ts,
      source,
      delivery: normalizedDelivery,
      hasUnknownValues:
        unknownPhase ||
        unknownSeverity ||
        source === "unknown" ||
        normalizedDelivery.hasUnknownFieldValue,
    },
  };
}

/**
 * Merges parsed guard.v1 records with idempotent deduplication, in-place receipt
 * updates for the same event_id, out-of-order protection, and strict memory/disk isolation.
 */
export function mergeGuardRecords(records, existingEventsMap = new Map()) {
  const byId = new Map();
  for (const [k, v] of existingEventsMap.entries()) {
    byId.set(k, structuredClone(v));
  }

  let duplicateSkipped = 0;
  let receiptUpdates = 0;
  let outOfOrderIgnored = 0;

  for (const rec of records) {
    const existing = byId.get(rec.eventId);
    if (!existing) {
      byId.set(rec.eventId, {
        eventId: rec.eventId,
        dedupId: rec.eventId,
        resource: rec.resource,
        episodeId: rec.episodeId,
        seq: rec.seq,
        phase: rec.phase,
        phaseLabel: rec.phaseLabel,
        isRecovered: rec.isRecovered,
        severity: rec.severity,
        severityLabel: rec.severityLabel,
        severityRank: rec.severityRank,
        source: rec.source,
        firstSeenTs: rec.ts,
        lastUpdatedTs: rec.ts,
        delivery: rec.delivery,
        hasUnknownValues: rec.hasUnknownValues,
        receiptCount: 1,
        retryCount:
          rec.delivery.code === "retrying" || (rec.delivery.attempt && rec.delivery.attempt > 1)
            ? 1
            : 0,
        receiptHistory: [
          {
            ts: rec.ts,
            code: rec.delivery.code,
            overallStatus: rec.delivery.overallStatus,
            desktopStatus: rec.delivery.channels.desktop.status,
            zongbanStatus: rec.delivery.channels.zongban.status,
            zongbanMessageId: rec.delivery.channels.zongban.messageId,
            label: rec.delivery.label,
            attempt: rec.delivery.attempt,
          },
        ],
      });
      continue;
    }

    const isExactDup =
      existing.lastUpdatedTs === rec.ts &&
      existing.delivery.code === rec.delivery.code &&
      existing.delivery.channels.desktop.status === rec.delivery.channels.desktop.status &&
      existing.delivery.channels.zongban.status === rec.delivery.channels.zongban.status &&
      existing.delivery.channels.zongban.messageId === rec.delivery.channels.zongban.messageId &&
      existing.phase === rec.phase &&
      existing.severity === rec.severity &&
      existing.delivery.attempt === rec.delivery.attempt;

    if (isExactDup) {
      duplicateSkipped += 1;
      continue;
    }

    // Out-of-order protection: stale receipt NEVER overwrites newer status
    if (rec.ts < existing.lastUpdatedTs) {
      existing.firstSeenTs = Math.min(existing.firstSeenTs, rec.ts);
      outOfOrderIgnored += 1;
      continue;
    }

    if (rec.ts === existing.lastUpdatedTs && rec.delivery.precedence < existing.delivery.precedence) {
      outOfOrderIgnored += 1;
      continue;
    }

    // Same event_id retry / subsequent receipt updates original entry IN PLACE
    existing.firstSeenTs = Math.min(existing.firstSeenTs, rec.ts);
    existing.lastUpdatedTs = rec.ts;
    existing.delivery = rec.delivery;
    existing.phase = rec.phase;
    existing.phaseLabel = rec.phaseLabel;
    existing.isRecovered = rec.isRecovered;
    existing.severity = rec.severity;
    existing.severityLabel = rec.severityLabel;
    existing.severityRank = rec.severityRank;
    existing.source = rec.source;
    existing.hasUnknownValues = rec.hasUnknownValues;
    existing.receiptCount += 1;
    const prevMaxAttempt = existing.receiptHistory.reduce(
      (max, r) => (typeof r.attempt === "number" ? Math.max(max, r.attempt) : max),
      1,
    );
    if (
      rec.delivery.code === "retrying" ||
      (typeof rec.delivery.attempt === "number" && rec.delivery.attempt > prevMaxAttempt)
    ) {
      existing.retryCount = Math.max(
        existing.retryCount + (rec.delivery.code === "retrying" ? 1 : 0),
        typeof rec.delivery.attempt === "number" ? rec.delivery.attempt - 1 : existing.retryCount + 1,
      );
    }

    existing.receiptHistory.push({
      ts: rec.ts,
      code: rec.delivery.code,
      overallStatus: rec.delivery.overallStatus,
      desktopStatus: rec.delivery.channels.desktop.status,
      zongbanStatus: rec.delivery.channels.zongban.status,
      zongbanMessageId: rec.delivery.channels.zongban.messageId,
      label: rec.delivery.label,
      attempt: rec.delivery.attempt,
    });
    if (existing.receiptHistory.length > GUARD_LIMITS.MAX_RECEIPT_HISTORY_PER_EVENT) {
      existing.receiptHistory.splice(
        0,
        existing.receiptHistory.length - GUARD_LIMITS.MAX_RECEIPT_HISTORY_PER_EVENT,
      );
    }

    receiptUpdates += 1;
  }

  const sortEvents = (list) =>
    list.sort((a, b) => b.lastUpdatedTs - a.lastUpdatedTs || b.seq - a.seq);

  const memoryEvents = sortEvents(
    [...byId.values()].filter((e) => e.resource === "memory"),
  ).slice(0, GUARD_LIMITS.MAX_EVENTS_PER_RESOURCE);

  const diskEvents = sortEvents(
    [...byId.values()].filter((e) => e.resource === "disk"),
  ).slice(0, GUARD_LIMITS.MAX_EVENTS_PER_RESOURCE);

  const boundedMap = new Map();
  for (const e of [...memoryEvents, ...diskEvents].slice(0, GUARD_LIMITS.MAX_EVENTS_RETAINED)) {
    boundedMap.set(e.eventId, e);
  }

  return {
    eventsMap: boundedMap,
    byResource: {
      memory: memoryEvents,
      disk: diskEvents,
    },
    stats: {
      totalUniqueEvents: boundedMap.size,
      memoryCount: memoryEvents.length,
      diskCount: diskEvents.length,
      duplicateSkipped,
      receiptUpdates,
      outOfOrderIgnored,
    },
  };
}

/**
 * Resolves the ONLY fixed path allowed for proposed guard read-only log reading.
 * Never accepts arbitrary user-supplied paths.
 */
export function resolveFixedGuardLogPath(homeDirProvider = () => os.homedir()) {
  const home = homeDirProvider();
  return path.join(home, ".local", "share", "resource-guard", "alerts.jsonl");
}

function createDefaultFileOps() {
  return {
    lstat: (p) => fs.promises.lstat(p),
    readTailBytes: async (p, maxBytes) => {
      const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
      const handle = await fs.promises.open(p, flags);
      try {
        const stat = await handle.stat();
        if (!stat.isFile()) {
          const err = new Error("Not a regular file");
          err.code = "ENOTFILE";
          throw err;
        }
        const totalSize = stat.size;
        const readLen = Math.min(totalSize, maxBytes);
        const startOffset = Math.max(0, totalSize - readLen);
        const buf = Buffer.alloc(readLen);
        if (readLen > 0) {
          await handle.read(buf, 0, readLen, startOffset);
        }
        return {
          text: buf.toString("utf8"),
          totalSize,
          truncatedTail: startOffset > 0,
        };
      } finally {
        await handle.close();
      }
    },
  };
}

export class GuardLogAdapter {
  constructor(options = {}) {
    this.homeDirProvider = options.homeDirProvider || (() => os.homedir());
    this.fileOps = options.fileOps || createDefaultFileOps();
    this.now = options.now || (() => Date.now());
    this.eventsMap = new Map();
    this.lastResult = null;
    this._generation = 0;
    this._pollSeq = 0;
  }

  invalidateInFlight() {
    this._generation += 1;
    return this._generation;
  }

  rehydrate(persistedEvents) {
    this.eventsMap = new Map();
    if (Array.isArray(persistedEvents)) {
      for (const item of persistedEvents.slice(0, GUARD_LIMITS.MAX_EVENTS_RETAINED)) {
        if (item && typeof item === "object" && typeof item.eventId === "string") {
          this.eventsMap.set(item.eventId, structuredClone(item));
        }
      }
    }
  }

  getPersistedEvents() {
    return [...this.eventsMap.values()].slice(0, GUARD_LIMITS.MAX_EVENTS_RETAINED);
  }

  /**
   * Reads the fixed path ONLY when guard mode is active AND user explicitly authorized it.
   * On first start (`authorizedByUser === false`), performs ZERO filesystem access.
   */
  async poll({ modeEnabled, authorizedByUser, shouldCommit } = {}) {
    const pollGen = this._generation;
    const pollSeq = ++this._pollSeq;
    const isBatchCurrent = () =>
      pollGen === this._generation &&
      pollSeq === this._pollSeq &&
      (typeof shouldCommit !== "function" || shouldCommit() === true);

    const checkedAt = this.now();
    const isAuthorized = authorizedByUser === true;
    const base = {
      contractStatus: GUARD_CONTRACT_STATUS,
      fixedPathDisplay: GUARD_CONTRACT_STATUS.FIXED_DISPLAY_PATH,
      checkedAt,
      modeEnabled: Boolean(modeEnabled),
      authorizedByUser: isAuthorized,
      isConnected: false,
      status: "disabled",
      statusLabel: "联动未启用",
      statusDetail: "当前未处于外部 guard 联动模式。",
      byResource: {
        memory: [...this.eventsMap.values()].filter((e) => e.resource === "memory"),
        disk: [...this.eventsMap.values()].filter((e) => e.resource === "disk"),
      },
      rejectedLines: {
        corruptedJson: 0,
        sensitiveField: 0,
        unexpectedField: 0,
        invalidEventId: 0,
        resourceMismatch: 0,
        lineTooLong: 0,
        total: 0,
      },
      mergeStats: {
        totalUniqueEvents: this.eventsMap.size,
        memoryCount: [...this.eventsMap.values()].filter((e) => e.resource === "memory").length,
        diskCount: [...this.eventsMap.values()].filter((e) => e.resource === "disk").length,
        duplicateSkipped: 0,
        receiptUpdates: 0,
        outOfOrderIgnored: 0,
      },
      truncatedTail: false,
      linesTruncated: false,
      bytesRead: 0,
    };

    if (!modeEnabled) {
      this.lastResult = base;
      return base;
    }

    if (!isAuthorized) {
      this.lastResult = {
        ...base,
        status: "not_authorized",
        statusLabel: "未接入 · 缺只读授权（首次不读文件）",
        statusDetail:
          "默认以现有 guard 为唯一主发；尚未获得您的固定路径只读授权，本次未读取任何文件，也不会自动发送桌面通知。",
      };
      return this.lastResult;
    }

    const fixedPath = resolveFixedGuardLogPath(this.homeDirProvider);
    const parentDir = path.dirname(fixedPath);

    try {
      const parentStat = await this.fileOps.lstat(parentDir);
      if (!isBatchCurrent()) return null;
      if (parentStat.isSymbolicLink() || !parentStat.isDirectory()) {
        this.lastResult = {
          ...base,
          status: "symlink_rejected",
          statusLabel: "安全拒绝：目录为链接或异常类型",
          statusDetail: "检测到 resource-guard 父目录为符号链接或非普通目录，已拒绝读取。",
        };
        return this.lastResult;
      }

      const fileStat = await this.fileOps.lstat(fixedPath);
      if (!isBatchCurrent()) return null;
      if (fileStat.isSymbolicLink() || !fileStat.isFile()) {
        this.lastResult = {
          ...base,
          status: "symlink_rejected",
          statusLabel: "安全拒绝：拒绝符号链接",
          statusDetail: "目标匿名日志文件为符号链接或非普通文件，已按安全边界拒绝读取。",
        };
        return this.lastResult;
      }
    } catch (err) {
      if (!isBatchCurrent()) return null;
      const code = err?.code || "";
      if (code === "ENOENT") {
        this.lastResult = {
          ...base,
          status: "file_missing",
          statusLabel: "未接入 · 日志文件缺失 (ENOENT)",
          statusDetail:
            "固定路径 ~/.local/share/resource-guard/alerts.jsonl 不存在；外部 guard 尚未接入或尚未落盘事件（插件绝不自行补发）。",
        };
        return this.lastResult;
      }
      if (code === "EACCES" || code === "EPERM") {
        this.lastResult = {
          ...base,
          status: "permission_denied",
          statusLabel: "未接入 · 权限被拒绝 (EACCES)",
          statusDetail:
            "宿主或系统拒绝读取 ~/.local/share/resource-guard/alerts.jsonl（EACCES/EPERM）；插件不额外申请宿主权限，绝不自行补发。",
        };
        return this.lastResult;
      }
      this.lastResult = {
        ...base,
        status: "read_error",
        statusLabel: "未接入 · 只读检查失败",
        statusDetail: `检查固定日志路径失败（${code || "IO_ERROR"}）；已保持只读隔离且不补发。`,
      };
      return this.lastResult;
    }

    let readResult;
    try {
      readResult = await this.fileOps.readTailBytes(fixedPath, GUARD_LIMITS.MAX_READ_BYTES);
    } catch (err) {
      if (!isBatchCurrent()) return null;
      const code = err?.code || "";
      if (code === "ELOOP" || code === "ENOTFILE") {
        this.lastResult = {
          ...base,
          status: "symlink_rejected",
          statusLabel: "安全拒绝：拒绝符号链接",
          statusDetail: "打开文件时触发 O_NOFOLLOW/非普通文件保护，已拒绝读取。",
        };
        return this.lastResult;
      }
      if (code === "EACCES" || code === "EPERM") {
        this.lastResult = {
          ...base,
          status: "permission_denied",
          statusLabel: "未接入 · 权限被拒绝 (EACCES)",
          statusDetail: "读取固定匿名日志时权限被拒绝（EACCES/EPERM）；插件不自行补发。",
        };
        return this.lastResult;
      }
      if (code === "ENOENT") {
        this.lastResult = {
          ...base,
          status: "file_missing",
          statusLabel: "未接入 · 日志文件缺失 (ENOENT)",
          statusDetail: "固定路径匿名日志文件已不存在；插件不自行补发。",
        };
        return this.lastResult;
      }
      this.lastResult = {
        ...base,
        status: "read_error",
        statusLabel: "未接入 · 只读读取异常",
        statusDetail: `读取匿名日志失败（${code || "IO_ERROR"}）。`,
      };
      return this.lastResult;
    }

    if (!isBatchCurrent()) return null;

    const rawText = String(readResult?.text || "");
    let lines = rawText.split(/\r?\n/);
    if (readResult?.truncatedTail && lines.length > 0) {
      lines = lines.slice(1);
    }

    let linesTruncated = false;
    if (lines.length > GUARD_LIMITS.MAX_LINES_PER_POLL) {
      lines = lines.slice(-GUARD_LIMITS.MAX_LINES_PER_POLL);
      linesTruncated = true;
    }

    const rejected = {
      corruptedJson: 0,
      sensitiveField: 0,
      unexpectedField: 0,
      invalidEventId: 0,
      resourceMismatch: 0,
      lineTooLong: 0,
      total: 0,
    };

    const validRecords = [];
    for (const line of lines) {
      if (!line.trim()) continue;
      const parsed = parseGuardJsonlLine(line);
      if (parsed.ok) {
        validRecords.push(parsed.record);
      } else {
        rejected.total += 1;
        if (parsed.reason === "corrupted_json" || parsed.reason === "invalid_timestamp") {
          rejected.corruptedJson += 1;
        } else if (
          parsed.reason === "sensitive_field_rejected" ||
          parsed.reason === "sensitive_value_rejected"
        ) {
          rejected.sensitiveField += 1;
        } else if (parsed.reason === "unexpected_field_rejected") {
          rejected.unexpectedField += 1;
        } else if (parsed.reason === "invalid_event_id") {
          rejected.invalidEventId += 1;
        } else if (parsed.reason === "resource_mismatch") {
          rejected.resourceMismatch += 1;
        } else if (parsed.reason === "line_too_long") {
          rejected.lineTooLong += 1;
        }
      }
    }

    if (!isBatchCurrent()) return null;

    const merged = mergeGuardRecords(validRecords, this.eventsMap);
    this.eventsMap = merged.eventsMap;

    this.lastResult = {
      ...base,
      isConnected: true,
      status: "ready",
      statusLabel:
        merged.stats.totalUniqueEvents > 0
          ? `已授权只读（内存 ${merged.stats.memoryCount} · 磁盘 ${merged.stats.diskCount}）`
          : "已授权只读（暂无有效事件）",
      statusDetail:
        "仅展示外部 guard 事实与桌面/总办双渠道送达状态；遇未送达/无活跃发送终端/无消息 ID/失败/未知/重试绝不补发。",
      byResource: merged.byResource,
      rejectedLines: rejected,
      mergeStats: merged.stats,
      truncatedTail: Boolean(readResult?.truncatedTail),
      linesTruncated,
      bytesRead: utf8ByteLength(rawText),
    };

    return this.lastResult;
  }

  getLastResult() {
    return this.lastResult;
  }
}
