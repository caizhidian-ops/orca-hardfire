/**
 * Safe click-to-open / focus panel handler for statusBar command `mac-mem-watch.openPanel`
 * (orca-hardfire 0.1.2-rc.1+hardfire).
 *
 * Security & Orca 1.4.320 Contract Guarantees:
 * - Triggered ONLY by explicit user click routed through:
 *   statusBarItems.command -> contributes.commands -> worker orca.commands.register.
 * - Does NOT request `workspace:write` or any additional manifest capability.
 * - NEVER fakes panel open by toggling the whole right sidebar or playing mock animation.
 * - `panels.open` is NOT a confirmed Orca 1.4.320 host RPC:
 *   1. Uses `orca.panels.open` / `reveal` / `focus` ONLY if explicitly exposed by host.
 *   2. Uses `orca.host.call("panels.open", ...)` ONLY if host explicitly declares support
 *      (`options.hostSupportsPanelsOpen === true` or `orca.host.supportedMethods` includes `"panels.open"`).
 *   3. Crucially: if a host panel-open call is absent OR throws ANY exception (regardless of error wording)
 *      or returns `{ ok: false }`, it NEVER interrupts the authorized user-click fallback to the verified
 *      fixed-arg local CLI (`orca plugin open local.mac-mem-watch --panel memory-panel --json`, `shell: false`)!
 *   4. Only fails honestly when no available path succeeds (never fabricates ok: true).
 *
 * NOTE: Cloud tests verify simulated host & DOM wiring only; real macOS Orca 1.4.320 click
 * behavior MUST be separately verified on an actual Mac.
 */

import { execFile } from "node:child_process";
import { readFileSync } from "node:fs";
import { LIMITS, OPEN_PANEL_COMMAND_ID, PANEL_ID, PLUGIN_ID } from "./constants.mjs";

const SAFE_IDENT_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/i;
const SAFE_PLUGIN_KEY_RE = /^[a-z0-9][a-z0-9._-]{0,63}\.[a-z0-9][a-z0-9._-]{0,63}$/i;

export function resolveTrustedPluginKey(manifestOverride = null) {
  let manifest = manifestOverride;
  if (!manifest || typeof manifest !== "object") {
    try {
      manifest = JSON.parse(readFileSync(new URL("../orca-plugin.json", import.meta.url), "utf8"));
    } catch {
      manifest = null;
    }
  }
  const rawId = typeof manifest?.id === "string" ? manifest.id.trim() : "";
  const id = SAFE_IDENT_RE.test(rawId) ? rawId : PLUGIN_ID;
  const rawPub = typeof manifest?.publisher === "string" ? manifest.publisher.trim() : "";
  const scope = SAFE_IDENT_RE.test(rawPub) ? rawPub : "local";
  return `${scope}.${id}`;
}

export const DEFAULT_PLUGIN_KEY = resolveTrustedPluginKey();

export function buildOpenPanelCliArgs(pluginKey = DEFAULT_PLUGIN_KEY) {
  const key =
    typeof pluginKey === "string" && SAFE_PLUGIN_KEY_RE.test(pluginKey.trim())
      ? pluginKey.trim()
      : DEFAULT_PLUGIN_KEY;
  return ["plugin", "open", key, "--panel", PANEL_ID, "--json"];
}

export const ORCA_CLI_OPEN_PANEL_SPEC = Object.freeze({
  bin: "orca",
  args: Object.freeze(buildOpenPanelCliArgs(DEFAULT_PLUGIN_KEY)),
});

export function defaultOpenPanelCliRunner(bin, args, options = {}) {
  const timeoutMs = options.timeoutMs ?? LIMITS.OPEN_PANEL_TIMEOUT_MS;
  return new Promise((resolve, reject) => {
    execFile(
      bin,
      args,
      {
        shell: false,
        timeout: timeoutMs,
        maxBuffer: 256 * 1024,
        killSignal: "SIGTERM",
        windowsHide: true,
      },
      (error, stdout, stderr) => {
        if (error) {
          if (error.killed && error.signal === "SIGTERM") {
            error.timedOut = true;
          }
          reject(error);
          return;
        }
        resolve({ stdout: String(stdout ?? ""), stderr: String(stderr ?? "") });
      },
    );
  });
}

export async function openPluginPanel({
  orca,
  cliRunner = defaultOpenPanelCliRunner,
  allowCliFallback = true,
  hostSupportsPanelsOpen = false,
  pluginKey = null,
  now = () => Date.now(),
  timeoutMs = LIMITS.OPEN_PANEL_TIMEOUT_MS,
} = {}) {
  const startedAt = now();
  const targetPluginKey =
    typeof pluginKey === "string" && SAFE_PLUGIN_KEY_RE.test(pluginKey.trim())
      ? pluginKey.trim()
      : DEFAULT_PLUGIN_KEY;
  let hostAttemptError = null;
  let hostRpcAttempted = false;

  // Path 1: Host-provided direct panel function (open / reveal / focus) if explicitly exposed
  const nativeFnName =
    typeof orca?.panels?.open === "function"
      ? "open"
      : typeof orca?.panels?.reveal === "function"
        ? "reveal"
        : typeof orca?.panels?.focus === "function"
          ? "focus"
          : null;

  if (nativeFnName) {
    try {
      const res = await orca.panels[nativeFnName](PANEL_ID);
      if (!res || res.ok !== false) {
        return {
          ok: true,
          commandId: OPEN_PANEL_COMMAND_ID,
          panelId: PANEL_ID,
          method: `orca.panels.${nativeFnName}`,
          durationMs: Math.max(0, now() - startedAt),
          errorCode: null,
          hostRpcAttempted,
          hostAttemptError: null,
          userMessage: `已通过宿主直达接口展开/聚焦自有面板（orca.panels.${nativeFnName}）。`,
        };
      }
      hostAttemptError = String(res.error || "HOST_PANEL_OPEN_RETURNED_FALSE");
    } catch (err) {
      hostAttemptError = String(err?.code || err?.message || "HOST_PANEL_OPEN_FAILED");
    }
    // NEVER abort authorized user-click fallback if allowCliFallback is enabled!
    if (!allowCliFallback) {
      return {
        ok: false,
        commandId: OPEN_PANEL_COMMAND_ID,
        panelId: PANEL_ID,
        method: `orca.panels.${nativeFnName}`,
        durationMs: Math.max(0, now() - startedAt),
        errorCode: hostAttemptError,
        hostRpcAttempted,
        hostAttemptError,
        userMessage: `宿主直达面板失败（${hostAttemptError}），请手动打开“Hardfire for Orca”。`,
      };
    }
  }

  // Path 2: Unconfirmed Orca 1.4.320 host RPC `panels.open` — ONLY called when host explicitly
  // declares support! If it throws ANY error or returns ok:false, NEVER interrupt CLI fallback!
  const declaredHostRpcSupport =
    hostSupportsPanelsOpen === true ||
    (Array.isArray(orca?.host?.supportedMethods) &&
      orca.host.supportedMethods.includes("panels.open")) ||
    (orca?.host?.capabilities && orca.host.capabilities.panelsOpen === true);

  if (declaredHostRpcSupport && typeof orca?.host?.call === "function") {
    hostRpcAttempted = true;
    try {
      const rpcRes = await orca.host.call("panels.open", { id: PANEL_ID });
      if (rpcRes && rpcRes.ok !== false) {
        return {
          ok: true,
          commandId: OPEN_PANEL_COMMAND_ID,
          panelId: PANEL_ID,
          method: "host.call:panels.open",
          durationMs: Math.max(0, now() - startedAt),
          errorCode: null,
          hostRpcAttempted: true,
          hostAttemptError: null,
          userMessage: "已通过宿主显式支持的 RPC（panels.open）展开/聚焦自有面板。",
        };
      }
      hostAttemptError = String(rpcRes?.error || "HOST_RPC_PANELS_OPEN_NOT_OK");
    } catch (err) {
      // Catch ALL exceptions without letting unknown error strings interrupt authorized fallback!
      hostAttemptError = String(err?.code || err?.message || "HOST_RPC_PANELS_OPEN_THREW");
    }
    if (!allowCliFallback) {
      return {
        ok: false,
        commandId: OPEN_PANEL_COMMAND_ID,
        panelId: PANEL_ID,
        method: "host.call:panels.open",
        durationMs: Math.max(0, now() - startedAt),
        errorCode: hostAttemptError,
        hostRpcAttempted: true,
        hostAttemptError,
        userMessage: `宿主 RPC panels.open 不可用（${hostAttemptError}），请手动打开“Hardfire for Orca”。`,
      };
    }
  }

  if (!allowCliFallback) {
    return {
      ok: false,
      commandId: OPEN_PANEL_COMMAND_ID,
      panelId: PANEL_ID,
      method: "unavailable",
      durationMs: Math.max(0, now() - startedAt),
      errorCode: "NO_HOST_OPEN_API",
      hostRpcAttempted,
      hostAttemptError,
      userMessage: "当前宿主未暴露直接打开面板 API，请从插件栏手动打开“Hardfire for Orca”。",
    };
  }

  // Path 3: Authorized user-click fixed-arg local Orca CLI fallback targeting ONLY this package's trusted pluginKey
  try {
    const res = await cliRunner(
      ORCA_CLI_OPEN_PANEL_SPEC.bin,
      buildOpenPanelCliArgs(targetPluginKey),
      { timeoutMs },
    );
    const rawOut = String(res?.stdout || "").trim();
    if (rawOut) {
      try {
        const parsed = JSON.parse(rawOut);
        if (parsed && parsed.ok === false) {
          const reason = parsed.error || parsed.message || "cli_returned_not_ok";
          return {
            ok: false,
            commandId: OPEN_PANEL_COMMAND_ID,
            panelId: PANEL_ID,
            method: "orca_cli",
            durationMs: Math.max(0, now() - startedAt),
            errorCode: String(reason),
            hostRpcAttempted,
            hostAttemptError,
            userMessage: `直达打开面板失败（CLI 返回：${reason}），请手动打开“Hardfire for Orca”。`,
          };
        }
      } catch {
        // Exit code 0 with non-JSON stdout accepted
      }
    }

    return {
      ok: true,
      commandId: OPEN_PANEL_COMMAND_ID,
      panelId: PANEL_ID,
      method: "orca_cli",
      durationMs: Math.max(0, now() - startedAt),
      errorCode: null,
      hostRpcAttempted,
      hostAttemptError,
      userMessage: hostAttemptError
        ? "宿主面板接口未就绪，已自动安全回退至本机 orca CLI 展开/聚焦“Hardfire for Orca”面板。"
        : "已通过本机 orca CLI 直达展开/聚焦“Hardfire for Orca”面板。",
    };
  } catch (err) {
    const code =
      err?.timedOut || err?.code === "ETIMEDOUT"
        ? "ETIMEDOUT"
        : String(err?.code || "CLI_EXEC_FAILED");
    const reasonText =
      code === "ENOENT"
        ? "未找到本机 orca CLI"
        : code === "ETIMEDOUT"
          ? `调用 orca CLI 超时（>${timeoutMs}ms）`
          : err?.message || code;
    return {
      ok: false,
      commandId: OPEN_PANEL_COMMAND_ID,
      panelId: PANEL_ID,
      method: "orca_cli",
      durationMs: Math.max(0, now() - startedAt),
      errorCode: code,
      hostRpcAttempted,
      hostAttemptError,
      userMessage: `无法直达打开“Hardfire for Orca”面板（${reasonText}），请手动打开本插件。`,
    };
  }
}
